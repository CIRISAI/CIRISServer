//! **What an agent decides once for all the places it runs in** (0.7.11;
//! CIRISAgent#840): its wakeup and its shutdown.
//!
//! Places that share a database agree through it. Places with stores of their
//! own agree through a record of the agent's, which crosses between them as what
//! it knows does ([`crate::agent_state`]). A place that is asked writes that it
//! is deciding and waits until what another wrote before it can have come: the
//! earliest decides. The others ask again until they read what it came to.
//!
//! This is no lock. Two places that do not reach each other both decide, and so
//! does one that has waited [`LASTS`] for another, so only what may be decided
//! twice is decided this way. Where no other place can be reached nobody waits,
//! and what was decided is written all the same: a place that is started later
//! reads it. Where anything here fails the place that was asked decides.

use std::time::Duration;

use ciris_persist::ask::agent_records::Version;
use ciris_persist::federation::edition2::names::RowId;
use serde::{Deserialize, Serialize};

use crate::agent_state::AgentState;
use crate::auth::ownership;

/// How long a place waits for what others wrote before it wrote. Two linked
/// nodes read each other's rows after about two seconds
/// (`tests/agent_places_v62.rs`).
const SETTLES: Duration = Duration::from_secs(4);
/// How long after its own start a node waits to be linked to another of its
/// owner's, before it holds that this place is alone. Two that are started
/// together need five seconds or so: the first try fails where the other does not
/// listen yet.
const LINKS: Duration = Duration::from_secs(15);
/// How often it looks meanwhile.
const LOOKS: Duration = Duration::from_millis(250);
/// How long a place that is deciding is waited for.
const LASTS: Duration = Duration::from_secs(5 * 60);
/// How long what the agent agreed to in one place holds for another that is
/// asked later, as for places that share a database (CIRISAgent,
/// `is_shared_task_completed(…, within_hours=1)`).
const HOLDS: Duration = Duration::from_secs(60 * 60);
/// What came of a decision that holds for later as well. Any other answers those
/// alone who were waiting for it.
pub const COMPLETED: &str = "completed";
/// How much of a reason is told, in characters: a record is one row.
const WHY_CHARS: usize = 2_000;
/// How often a word is put again over one that came in between.
const ATTEMPTS: usize = 5;

/// Who decides, for a place that was asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "who", rename_all = "snake_case")]
pub enum Who {
    /// This place does. It says what it came to with
    /// [`AgentState::has_decided`].
    Here,
    /// Another place is deciding: ask again.
    Elsewhere {
        /// Its key.
        place: String,
        /// Since when, POSIX ms.
        at_ms: i64,
    },
    /// It is decided.
    Decided {
        /// The key of the place that did.
        place: String,
        /// When, POSIX ms.
        at_ms: i64,
        /// What it came to, in the brain's word for it.
        outcome: String,
        /// The agent's reason, where it gave one.
        #[serde(skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
}

/// What a version of the record says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "says", rename_all = "snake_case")]
enum Says {
    /// The place that wrote it is deciding.
    Deciding,
    /// It has.
    Decided {
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
    /// It could not, so that another place does.
    GaveUp,
}

/// One place's word in a decision.
#[derive(Clone, Debug)]
struct Word {
    at_ms: i64,
    row: RowId,
    place: String,
    says: Says,
}

/// The words that count, the earliest first.
fn words(heads: &[Version]) -> Vec<Word> {
    let mut out: Vec<Word> = heads
        .iter()
        .filter_map(|v| {
            let says = serde_json::from_slice(&v.content).ok()?;
            Some(Word { at_ms: v.asserted_at_ms, row: v.row, place: v.signer.clone(), says })
        })
        .collect();
    out.sort_by_key(|w| (w.at_ms, w.row));
    out
}

/// Who decides by the words held, for the place `me` that was asked at
/// `asked_ms`. `None`: nobody yet.
///
/// The clocks of two devices are never quite the same, and one can be far off:
/// a word from a time that is far from now, on either side, counts for nothing.
fn who_by(words: &[Word], me: &str, asked_ms: i64, now_ms: i64) -> Option<Who> {
    let within = |at_ms: i64, d: Duration| u128::from(now_ms.abs_diff(at_ms)) < d.as_millis();
    let decided = words.iter().find_map(|w| {
        let Says::Decided { outcome, why } = w.says.clone() else { return None };
        // A place that was started again wakes up again.
        let holds = outcome == COMPLETED && w.place != me;
        (within(w.at_ms, HOLDS) && (holds || w.at_ms >= asked_ms))
            .then(|| Who::Decided { place: w.place.clone(), at_ms: w.at_ms, outcome, why })
    });
    decided.or_else(|| {
        // What this place said before it was asked is of another question: it
        // may have been stopped in the middle of that one.
        let waits = |w: &Word| if w.place == me { w.at_ms >= asked_ms } else { within(asked_ms, LASTS) };
        let deciding = words.iter().find(|w| w.says == Says::Deciding && within(w.at_ms, LASTS) && waits(w))?;
        Some(if deciding.place == me {
            Who::Here
        } else {
            Who::Elsewhere { place: deciding.place.clone(), at_ms: deciding.at_ms }
        })
    })
}

fn record_of(what: &str) -> String {
    format!("decides/{what}")
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

impl AgentState {
    /// **Who decides `what`** (`wakeup`, `shutdown`), which this place was asked
    /// at `asked_ms`: the same time at every call about the same question.
    /// Takes [`SETTLES`] where this place is the first to say that it does, and
    /// after a start as long as it takes to be linked, [`LINKS`] at the most.
    pub async fn who_decides(&self, what: &str, asked_ms: i64) -> Who {
        match self.ask_who_decides(what, asked_ms).await {
            Ok(who) => {
                tracing::info!(what, who = ?who, "agent decision: who decides");
                who
            }
            Err(e) => {
                tracing::warn!(what, error = %format!("{e:#}"), "agent decision: it cannot be told who decides, so this place does");
                Who::Here
            }
        }
    }

    /// Tell the agent's other places what this one has decided of what it was
    /// asked at `asked_ms`, and `why`. `outcome` is `None` where it could not
    /// decide: another place does then. To say it again changes nothing.
    pub async fn has_decided(&self, what: &str, asked_ms: i64, outcome: Option<&str>, why: Option<&str>) {
        let says = match outcome {
            Some(outcome) => Says::Decided {
                outcome: outcome.to_owned(),
                why: why.map(|w| w.chars().take(WHY_CHARS).collect()),
            },
            None => Says::GaveUp,
        };
        match self.say_decided(what, asked_ms, &says).await {
            Ok(said) => tracing::info!(what, outcome, said, "agent decision: decided here"),
            Err(e) => tracing::warn!(what, outcome, error = %format!("{e:#}"),
                "agent decision: the other places are not told what was decided here"),
        }
    }

    async fn ask_who_decides(&self, what: &str, asked_ms: i64) -> anyhow::Result<Who> {
        if self.runs_here_alone().await? {
            return Ok(Who::Here);
        }
        let (me, name) = (self.engine.local_derived_key_id().await?, record_of(what));
        for _ in 0..ATTEMPTS {
            let held = self.engine.agent_record_read(&name).await?;
            let who = who_by(&words(&held.heads), &me, asked_ms, now_ms());
            // Another place has a say only where it can be heard.
            let known = matches!(who, Some(Who::Here | Who::Decided { .. }));
            if !known && !self.in_company().await? {
                return Ok(Who::Here);
            }
            if let Some(who) = who {
                return Ok(who);
            }
            let says = serde_json::to_vec(&Says::Deciding)?;
            match self.engine.agent_record_put(&name, &says, &held.head_ids()).await {
                Ok(_) => tokio::time::sleep(SETTLES).await,
                Err(e) if e.is_conflict() => {}
                Err(e) => return Err(e.into()),
            }
            self.sync(false).await?;
        }
        Ok(Who::Here)
    }

    /// Whether anything was written: nothing is where the agent runs here alone,
    /// nor where it is said already, nor that a place gives up which never said
    /// that it was deciding.
    async fn say_decided(&self, what: &str, asked_ms: i64, says: &Says) -> anyhow::Result<bool> {
        if self.runs_here_alone().await? {
            return Ok(false);
        }
        let (me, name) = (self.engine.local_derived_key_id().await?, record_of(what));
        let content = serde_json::to_vec(says)?;
        for _ in 0..ATTEMPTS {
            let held = self.engine.agent_record_read(&name).await?;
            let mine: Vec<Word> = words(&held.heads).into_iter().filter(|w| w.place == me).collect();
            let waited_for = mine.iter().any(|w| w.says == Says::Deciding);
            let said = mine.iter().any(|w| w.says == *says && w.at_ms >= asked_ms);
            if said || (*says == Says::GaveUp && !waited_for) {
                return Ok(false);
            }
            match self.engine.agent_record_put(&name, &content, &held.head_ids()).await {
                Ok(_) => return Ok(true),
                Err(e) if e.is_conflict() => {}
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("other places kept writing in between")
    }

    /// Whether the agent has no other place, by its rows as they are now. With no
    /// agent, or none that keeps records, there is none.
    async fn runs_here_alone(&self) -> anyhow::Result<bool> {
        let now = self.sync(false).await?;
        match now.places {
            Some(places) => Ok(places < 2),
            None if now.not_ready.is_some() => Ok(true),
            None => anyhow::bail!("the agent's keys were not read"),
        }
    }

    /// Whether another node of the owner's, where the agent can run too, is linked
    /// to this one. Just after a start it is waited for.
    async fn in_company(&self) -> anyhow::Result<bool> {
        let Some(mesh) = &self.mesh else { return Ok(false) };
        let dir = self.engine.federation_directory();
        let Some(owner) = ownership::owner_of(dir.as_ref(), &self.node).await? else {
            return Ok(false);
        };
        let mut nodes = ownership::nodes_owned_by(dir.as_ref(), &owner).await?;
        nodes.retain(|n| *n != self.node);
        while !nodes.iter().any(|n| mesh.knows_peer(n)) {
            if nodes.is_empty() || self.begun.elapsed() >= LINKS {
                return Ok(false);
            }
            tokio::time::sleep(LOOKS).await;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60_000;
    const NOW: i64 = 1_800_000_000_000;

    fn word(place: &str, at_ms: i64, outcome: Option<&str>) -> Word {
        let says = match outcome {
            None => Says::Deciding,
            Some("") => Says::GaveUp,
            Some(outcome) => Says::Decided { outcome: outcome.into(), why: None },
        };
        Word { at_ms, row: RowId([place.as_bytes()[0]; 32]), place: place.into(), says }
    }

    fn decided(place: &str, at_ms: i64, outcome: &str) -> Option<Who> {
        Some(Who::Decided { place: place.into(), at_ms, outcome: outcome.into(), why: None })
    }

    /// The earliest decides, on both sides alike, and one that is waited for too
    /// long is not waited for any more.
    #[test]
    fn the_earliest_decides_and_is_waited_for_so_long() {
        assert_eq!(who_by(&[], "a", NOW, NOW), None);
        let both = [word("b", NOW - 2_000, None), word("a", NOW - 1_000, None)];
        assert_eq!(who_by(&both, "b", NOW - 3_000, NOW), Some(Who::Here));
        let there = Some(Who::Elsewhere { place: "b".into(), at_ms: NOW - 2_000 });
        assert_eq!(who_by(&both, "a", NOW - 3_000, NOW), there);

        // `b` never came back: `a`, asked later, does not wait for it at all, and
        // where it had said that it would decide it does.
        let gone = [word("b", NOW - 5 * MIN, None)];
        assert_eq!(who_by(&gone, "a", NOW, NOW), None);
        let gone = [word("b", NOW - 5 * MIN, None), word("a", NOW - 4 * MIN, None)];
        assert_eq!(who_by(&gone, "a", NOW - 4 * MIN, NOW), Some(Who::Here));
        // `a` was stopped while it was deciding, and is asked anew.
        assert_eq!(who_by(&[word("a", NOW - MIN, None)], "a", NOW, NOW), None);
        let there = Some(Who::Elsewhere { place: "b".into(), at_ms: NOW - 2_000 });
        assert_eq!(who_by(&[word("a", NOW - MIN, None), word("b", NOW - 2_000, None)], "a", NOW, NOW), there);
        // By `b`'s clock it has just begun, and `a` has waited long enough.
        assert_eq!(who_by(&[word("b", NOW, None)], "a", NOW - 5 * MIN, NOW), None);
        // `b` could not decide, so `a` does.
        assert_eq!(who_by(&[word("b", NOW - MIN, Some(""))], "a", NOW - 2 * MIN, NOW), None);
    }

    /// What the agent agreed to elsewhere holds for an hour. What it refused
    /// answers those who had been asked by then and nobody later.
    #[test]
    fn what_was_decided_elsewhere_answers_whoever_was_asked_by_then() {
        let agreed = [word("b", NOW - 30 * MIN, Some(COMPLETED))];
        assert_eq!(who_by(&agreed, "a", NOW, NOW), decided("b", NOW - 30 * MIN, COMPLETED));
        assert_eq!(who_by(&[word("b", NOW - 60 * MIN, Some(COMPLETED))], "a", NOW, NOW), None);
        assert_eq!(who_by(&agreed, "b", NOW, NOW), None, "a place that was started again wakes up again");

        let refused = [word("b", NOW - MIN, Some("rejected"))];
        assert_eq!(who_by(&refused, "a", NOW - 2 * MIN, NOW), decided("b", NOW - MIN, "rejected"));
        assert_eq!(who_by(&refused, "a", NOW, NOW), None);
    }

    /// A device whose clock is far off does not settle anything for years.
    #[test]
    fn a_word_from_a_far_off_time_counts_for_nothing() {
        let day = 24 * 60 * MIN;
        for at_ms in [NOW - day, NOW + day] {
            assert_eq!(who_by(&[word("b", at_ms, Some(COMPLETED))], "a", NOW, NOW), None);
            assert_eq!(who_by(&[word("b", at_ms, None)], "a", NOW, NOW), None);
        }
    }
}
