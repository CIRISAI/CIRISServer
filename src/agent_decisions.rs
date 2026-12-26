//! **What an agent decides once for all the places it runs in** (0.7.11;
//! CIRISAgent#840): its wakeup and its shutdown.
//!
//! Places that share a database agree through it. Places with stores of their
//! own agree through a record of the agent's, which crosses between them as what
//! it knows does ([`crate::agent_state`]). A place that is asked writes that it
//! is deciding: the earliest decides, and the others ask again until they know
//! what it came to.
//!
//! Rows take seconds to cross, longer right after a start, when each place
//! writes a lot. So a place also tells its word to every node of its owner's that
//! is linked, and is answered with that one's ([`DECIDES_KIND`]): of two that
//! were asked at the same time at least one hears of the other before it is told
//! that it decides. What was told counts until the row must have come. A node
//! that is linked and does not answer is waited for as long as a row takes.
//!
//! This is no lock. Two places that do not reach each other both decide, and so
//! does one that has waited [`LASTS`] for another, so only what may be decided
//! twice is decided this way. Where no other place can be reached nobody waits,
//! and what was decided is written all the same: a place that is started later
//! reads it. Where anything here fails the place that was asked decides.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use ciris_edge::mesh::frame::Status;
use ciris_edge::mesh::node::{IncomingRequest, RequestHandler, NO_HANDLER};
use ciris_persist::ask::agent_records::{Version, Versions};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::agent_state::AgentState;
use crate::auth::ownership;

/// The request by which one place tells another its word and asks for its own:
/// a [`Told`] each way, as JSON.
pub(crate) const DECIDES_KIND: u32 = 0x4144_4543;
/// The most of them one node sends in a minute: a few for each question.
pub(crate) const TOLD_PER_MINUTE: u32 = 30;
/// How long a linked node is waited for to answer.
const ANSWERS: Duration = Duration::from_secs(8);
/// How long a place waits, after it wrote, for what others wrote before it,
/// where a linked node gave no answer. Rows cross in about two seconds
/// (`tests/agent_places_v62.rs`).
const SETTLES: Duration = Duration::from_secs(4);
/// How long what was told counts. The row that says the same is here by then,
/// and what replaces it later is written as a row in any case.
const TOLD_COUNTS: Duration = Duration::from_secs(30);
/// How long after its own start a node waits to be linked to another of its
/// owner's, before it holds that this place is alone. Two that are started
/// together need five seconds or so: the first try fails where the other does not
/// listen yet.
const LINKS: Duration = Duration::from_secs(15);
/// How often it looks meanwhile.
const LOOKS: Duration = Duration::from_millis(250);
/// How long a place that is deciding is waited for, in ms.
const LASTS: i64 = 5 * 60_000;
/// How long what the agent agreed to in one place holds for another that is
/// asked later, as for places that share a database (CIRISAgent,
/// `is_shared_task_completed(…, within_hours=1)`), in ms.
const HOLDS: i64 = 60 * 60_000;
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

/// The content of a version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Said {
    #[serde(flatten)]
    says: Says,
    /// The time of the last decision before this one that its place knew of,
    /// where that is not long ago. Whatever was said before it is answered. A
    /// place that is asked anew replaces its own decision with this version, and
    /// the word that the decision answered may come later than either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answered_ms: Option<i64>,
}

/// One place's word in a decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Word {
    at_ms: i64,
    place: String,
    #[serde(flatten)]
    said: Said,
    /// The place was told that it decides. One that hears of it only now does
    /// not, though its own word be the earlier by its clock.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    sure: bool,
}

impl Word {
    fn of(v: &Version) -> Option<Self> {
        let said = serde_json::from_slice(&v.content).ok()?;
        Some(Self { at_ms: v.asserted_at_ms, place: v.signer.clone(), said, sure: false })
    }

    fn is_deciding(&self) -> bool {
        self.said.says == Says::Deciding
    }

    /// Whatever was said before this time is answered.
    fn answers_until(&self) -> Option<i64> {
        match self.said.says {
            Says::Decided { .. } => Some(self.at_ms),
            Says::Deciding | Says::GaveUp => self.said.answered_ms,
        }
    }
}

/// What one place tells another, and is answered with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Told {
    /// Whose place it is.
    agent: String,
    /// What is decided.
    what: String,
    /// The word of the place that says this. An answer has none where that place
    /// has no part in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    word: Option<Word>,
}

/// What a place knows of decisions that is in no row of its own.
#[derive(Default)]
pub(crate) struct Heard {
    /// What other places told, and when.
    told: Vec<(Instant, Told)>,
    /// What this place was told that it decides, and has not decided yet, with
    /// the time of its word.
    here: HashMap<String, i64>,
}

impl Heard {
    /// Note what another place told.
    fn note(&mut self, new: Told) {
        self.told.retain(|(at, _)| at.elapsed() < TOLD_COUNTS);
        if new.word.is_some() {
            self.told.push((Instant::now(), new));
        }
    }

    /// The words that count of `what`: of the record's `heads` and of what was
    /// told.
    fn words(&self, agent: &str, what: &str, heads: &[Version]) -> Words {
        let told = self.told.iter().filter(|(at, t)| at.elapsed() < TOLD_COUNTS && t.agent == agent && t.what == what);
        Words::of(heads.iter().filter_map(Word::of).chain(told.filter_map(|(_, t)| t.word.clone())), now_ms())
    }
}

/// What the places say of one thing, as far as it is known here.
#[derive(Debug)]
struct Words {
    /// The last word of each place, the earliest first, without those of places
    /// that are deciding and have their answer.
    last: Vec<Word>,
    /// Whatever was said before this time is answered.
    answered_ms: Option<i64>,
}

impl Words {
    fn of(all: impl Iterator<Item = Word>, now_ms: i64) -> Self {
        let (mut last, mut answered_ms) = (Vec::<Word>::new(), None);
        for w in all {
            // By a clock that is ahead it would answer what is said from now on.
            answered_ms = answered_ms.max(w.answers_until().filter(|at_ms| *at_ms <= now_ms));
            match last.iter_mut().find(|l| l.place == w.place) {
                Some(l) if l.at_ms <= w.at_ms => *l = w,
                Some(_) => {}
                None => last.push(w),
            }
        }
        last.retain(|w| !w.is_deciding() || Some(w.at_ms) > answered_ms);
        last.sort_by(|a, b| (a.at_ms, &a.place).cmp(&(b.at_ms, &b.place)));
        Self { last, answered_ms }
    }
}

/// Who decides by the words known, for the place `me` that was asked at
/// `asked_ms`. `None`: nobody yet.
///
/// The clocks of two devices are never quite the same, and one can be far off:
/// a word from a time that is far from now, on either side, counts for nothing.
fn who_by(words: &[Word], me: &str, asked_ms: i64, now_ms: i64) -> Option<Who> {
    let within = |at_ms: i64, lasts: i64| within(at_ms, lasts, now_ms);
    let decided = words.iter().find_map(|w| {
        let Says::Decided { outcome, why } = w.said.says.clone() else { return None };
        // A place that was started again wakes up again.
        let holds = outcome == COMPLETED && w.place != me;
        (within(w.at_ms, HOLDS) && (holds || w.at_ms >= asked_ms))
            .then(|| Who::Decided { place: w.place.clone(), at_ms: w.at_ms, outcome, why })
    });
    decided.or_else(|| {
        // What this place said before it was asked is of another question: it
        // may have been stopped in the middle of that one.
        let waits = |w: &Word| if w.place == me { w.at_ms >= asked_ms } else { within(asked_ms, LASTS) };
        let deciding = words.iter().filter(|w| w.is_deciding() && within(w.at_ms, LASTS) && waits(w));
        let first = deciding.min_by_key(|w| !w.sure)?;
        Some(if first.place == me {
            Who::Here
        } else {
            Who::Elsewhere { place: first.place.clone(), at_ms: first.at_ms }
        })
    })
}

/// Whether less than `lasts` has gone by since `at_ms`, or it is ahead of now by
/// a few minutes at the most.
fn within(at_ms: i64, lasts: i64, now_ms: i64) -> bool {
    (1 - LASTS..lasts).contains(&now_ms.saturating_sub(at_ms))
}

fn record_of(what: &str) -> String {
    format!("decides/{what}")
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// A question, as this place was asked it.
struct Question<'a> {
    what: &'a str,
    asked_ms: i64,
    agent: String,
    /// This place's key.
    me: String,
}

impl AgentState {
    /// **Who decides `what`** (`wakeup`, `shutdown`), which this place was asked
    /// at `asked_ms`: the same time at every call about the same question.
    /// Takes as long as the linked nodes of the owner's need to answer, and after
    /// a start as long as it takes to be linked, [`LINKS`] at the most.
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
        match self.say_decided(what, asked_ms, says).await {
            Ok(said) => tracing::info!(what, outcome, said, "agent decision: decided here"),
            Err(e) => tracing::warn!(what, outcome, error = %format!("{e:#}"),
                "agent decision: the other places are not told what was decided here"),
        }
    }

    async fn ask_who_decides(&self, what: &str, asked_ms: i64) -> anyhow::Result<Who> {
        let Some(q) = self.question(what, asked_ms).await? else { return Ok(Who::Here) };
        for _ in 0..ATTEMPTS {
            let elsewhere = match self.who_now(&q).await? {
                Some(who @ Who::Elsewhere { .. }) => Some(who),
                Some(known) => return Ok(known),
                None => None,
            };
            // Another place has a say only where it can be heard.
            let company = self.company(LINKS).await?;
            if company.is_empty() {
                self.heard.lock().await.here.insert(what.to_owned(), now_ms());
                return Ok(Who::Here);
            }
            if let Some(who) = elsewhere {
                return Ok(who);
            }
            let begun = Instant::now();
            let Some(word) = self.is_deciding(&q).await? else { continue };
            if !self.tell(&company, &q, word).await {
                tokio::time::sleep(SETTLES.saturating_sub(begun.elapsed())).await;
            }
            self.sync(false).await?;
        }
        Ok(Who::Here)
    }

    /// `None` where the agent has no other place, by its rows as they are now.
    /// With no agent, or none that keeps records, there is none.
    async fn question<'a>(&self, what: &'a str, asked_ms: i64) -> anyhow::Result<Option<Question<'a>>> {
        let now = self.sync(false).await?;
        let alone = match now.places {
            Some(places) => places < 2,
            None if now.not_ready.is_some() => true,
            None => anyhow::bail!("the agent's keys were not read"),
        };
        let Some(agent) = now.agent.filter(|_| !alone) else { return Ok(None) };
        let me = self.engine.local_derived_key_id().await?;
        Ok(Some(Question { what, asked_ms, agent, me }))
    }

    /// Who decides by what is known now. Once it is this place it stays this
    /// place: whoever asks it from then on is told so.
    async fn who_now(&self, q: &Question<'_>) -> anyhow::Result<Option<Who>> {
        let mut heard = self.heard.lock().await;
        match heard.here.get(q.what) {
            Some(at_ms) if *at_ms >= q.asked_ms => return Ok(Some(Who::Here)),
            Some(_) => {
                heard.here.remove(q.what);
            }
            None => {}
        }
        let held = self.engine.agent_record_read(&record_of(q.what)).await?;
        let words = heard.words(&q.agent, q.what, &held.heads).last;
        let who = who_by(&words, &q.me, q.asked_ms, now_ms());
        if who == Some(Who::Here) {
            let at_ms = words.iter().find(|w| w.place == q.me).map_or_else(now_ms, |w| w.at_ms);
            heard.here.insert(q.what.to_owned(), at_ms);
        }
        Ok(who)
    }

    /// This place writes that it is deciding: its word, or `None` where somebody
    /// else said so by now.
    async fn is_deciding(&self, q: &Question<'_>) -> anyhow::Result<Option<Word>> {
        // Held until it is written: whoever tells this place its own word
        // meanwhile is answered with this one, or this one is not written.
        let heard = self.heard.lock().await;
        let held = self.engine.agent_record_read(&record_of(q.what)).await?;
        let words = heard.words(&q.agent, q.what, &held.heads);
        if who_by(&words.last, &q.me, q.asked_ms, now_ms()).is_some() {
            return Ok(None);
        }
        self.write(q, Says::Deciding, &words, &held).await
    }

    /// Write what this place says over what was read. `None` where something else
    /// is held by now.
    async fn write(&self, q: &Question<'_>, says: Says, known: &Words, held: &Versions) -> anyhow::Result<Option<Word>> {
        let name = record_of(q.what);
        // What was said longer ago counts for nothing in any case.
        let answered_ms = known.answered_ms.filter(|at_ms| within(*at_ms, LASTS, now_ms()));
        let said = Said { says, answered_ms };
        let row = match self.engine.agent_record_put(&name, &serde_json::to_vec(&said)?, &held.head_ids()).await {
            Ok(row) => row,
            Err(e) if e.is_conflict() => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let held = self.engine.agent_record_read(&name).await?;
        Ok(held.heads.iter().find(|v| v.row == row).and_then(Word::of))
    }

    /// Whether anything was written: nothing is where the agent runs here alone,
    /// nor where it is said already, nor that a place gives up which never said
    /// that it was deciding.
    async fn say_decided(&self, what: &str, asked_ms: i64, says: Says) -> anyhow::Result<bool> {
        let q = self.question(what, asked_ms).await;
        let mut heard = self.heard.lock().await;
        let was_here = heard.here.remove(what).is_some();
        let Some(q) = q? else { return Ok(false) };
        for _ in 0..ATTEMPTS {
            let held = self.engine.agent_record_read(&record_of(what)).await?;
            let words = heard.words(&q.agent, what, &held.heads);
            let mine = words.last.iter().find(|w| w.place == q.me);
            let said = mine.is_some_and(|w| w.at_ms >= asked_ms && w.said.says == says);
            if said || (says == Says::GaveUp && !was_here && !mine.is_some_and(Word::is_deciding)) {
                return Ok(false);
            }
            let Some(word) = self.write(&q, says.clone(), &words, &held).await? else { continue };
            drop(heard);
            // This place may be about to stop: the row can be on its way still.
            let company = self.company(Duration::ZERO).await?;
            self.tell(&company, &q, word).await;
            return Ok(true);
        }
        anyhow::bail!("other places kept writing in between")
    }

    /// The other nodes of the owner's, where the agent can run too, that are
    /// linked to this one. Until `waits` after its start one is waited for.
    async fn company(&self, waits: Duration) -> anyhow::Result<Vec<String>> {
        let Some(mesh) = &self.mesh else { return Ok(Vec::new()) };
        let dir = self.engine.federation_directory();
        let Some(owner) = ownership::owner_of(dir.as_ref(), &self.node).await? else {
            return Ok(Vec::new());
        };
        let mut nodes = ownership::nodes_owned_by(dir.as_ref(), &owner).await?;
        nodes.retain(|n| *n != self.node);
        loop {
            let linked: Vec<String> = nodes.iter().filter(|n| mesh.knows_peer(n)).cloned().collect();
            if !linked.is_empty() || nodes.is_empty() || self.begun.elapsed() >= waits {
                return Ok(linked);
            }
            tokio::time::sleep(LOOKS).await;
        }
    }

    /// Tell each of `nodes` this place's word and note what it answers. Whether
    /// each of them did.
    async fn tell(&self, nodes: &[String], q: &Question<'_>, word: Word) -> bool {
        let Some(mesh) = &self.mesh else { return false };
        let told = Told { agent: q.agent.clone(), what: q.what.to_owned(), word: Some(word) };
        let Ok(told) = serde_json::to_vec(&told) else { return false };
        let asked = nodes.iter().map(|n| mesh.ask_linked(n, DECIDES_KIND, told.clone(), ANSWERS));
        let answers = futures_util::future::join_all(asked).await;
        let mut heard = self.heard.lock().await;
        let mut all = true;
        for (node, answer) in nodes.iter().zip(answers) {
            let answered = match answer {
                Some((Status::Ok, said)) => serde_json::from_slice(&said).map(|said| heard.note(said)).is_ok(),
                // No agent runs there, so nobody there decides anything.
                Some((Status::Refused(why), _)) => why == NO_HANDLER,
                Some((Status::Busy, _)) | None => false,
            };
            if !answered {
                tracing::info!(node = %node, what = q.what, "agent decision: a linked node of the owner's gave no answer");
            }
            all &= answered;
        }
        all
    }

    /// Another place tells this one its word. The answer is this place's; `None`
    /// where the node that tells it is not the same owner's.
    async fn is_told(&self, sender: &str, told: Told) -> anyhow::Result<Option<Told>> {
        let dir = self.engine.federation_directory();
        let owner = ownership::owner_of(dir.as_ref(), &self.node).await?;
        if owner.is_none() || ownership::owner_of(dir.as_ref(), sender).await? != owner {
            return Ok(None);
        }
        let me = self.engine.local_derived_key_id().await?;
        let mut heard = self.heard.lock().await;
        let mut ours = Told { word: None, ..told.clone() };
        heard.note(told);
        // The first sync may not have ended yet: what was told is kept for then.
        if self.about().agent.as_ref() != Some(&ours.agent) {
            return Ok(Some(ours));
        }
        ours.word = if let Some(at_ms) = heard.here.get(&ours.what) {
            let said = Said { says: Says::Deciding, answered_ms: None };
            Some(Word { at_ms: *at_ms, place: me, said, sure: true })
        } else {
            let held = self.engine.agent_record_read(&record_of(&ours.what)).await?;
            heard.words(&ours.agent, &ours.what, &held.heads).last.into_iter().find(|w| w.place == me)
        };
        Ok(Some(ours))
    }

    /// Hear what other places tell this one, as long as the mesh runs.
    pub(crate) async fn hear_others(self: &Arc<Self>) {
        let Some(mesh) = &self.mesh else { return };
        if let Some(mesh) = mesh.handle().await.as_ref() {
            mesh.on_request(DECIDES_KIND, Arc::new(Ear(Arc::downgrade(self))));
        }
    }
}

/// Edge's handler for [`DECIDES_KIND`].
struct Ear(Weak<AgentState>);

#[async_trait]
impl RequestHandler for Ear {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let refused = |why: &str| (Status::Refused(why.to_owned()), Vec::new());
        let Some(place) = self.0.upgrade() else { return refused(NO_HANDLER) };
        let Ok(told) = serde_json::from_slice(&req.payload) else { return refused("not_understood") };
        match place.is_told(&req.sender_key_id, told).await {
            Ok(Some(ours)) => serde_json::to_vec(&ours).map_or_else(|_| refused("failed"), |ours| (Status::Ok, ours)),
            Ok(None) => refused("not_the_owners"),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "agent decision: another place was not answered");
                refused("failed")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MIN: i64 = 60_000;
    const NOW: i64 = 1_800_000_000_000;

    fn word(place: &str, at_ms: i64, outcome: Option<&str>) -> Word {
        let says = match outcome {
            None => Says::Deciding,
            Some("") => Says::GaveUp,
            Some(outcome) => Says::Decided { outcome: outcome.into(), why: None },
        };
        Word { at_ms, place: place.into(), said: Said { says, answered_ms: None }, sure: false }
    }

    /// `word`, of a place that knew of a decision at `answered_ms`.
    fn knowing(word: Word, answered_ms: i64) -> Word {
        Word { said: Said { answered_ms: Some(answered_ms), ..word.said }, ..word }
    }

    fn last<const N: usize>(words: [&Word; N]) -> Vec<Word> {
        Words::of(words.into_iter().cloned(), NOW).last
    }

    fn told(what: &str, word: Word) -> Told {
        Told { agent: "the agent".into(), what: what.into(), word: Some(word) }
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

    /// Two places whose clocks differ: `b` was told that it decides and heard of
    /// `a` only then, whose own word is the earlier by its clock.
    #[test]
    fn a_place_that_was_told_that_it_decides_goes_before_an_earlier_word() {
        let sure = Word { sure: true, ..word("b", NOW - 1_000, None) };
        let there = Some(Who::Elsewhere { place: "b".into(), at_ms: NOW - 1_000 });
        assert_eq!(who_by(&[word("a", NOW - 2_000, None), sure.clone()], "a", NOW - 3_000, NOW), there);
        // The row, which cannot say so, does not take that back.
        let known = last([&word("a", NOW - 2_000, None), &word("b", NOW - 1_000, None), &sure]);
        assert_eq!(who_by(&known, "a", NOW - 3_000, NOW), there);
    }

    /// Of each place its last word counts, whichever way it came.
    #[test]
    fn the_last_word_of_a_place_counts() {
        let (began, refused) = (word("a", NOW - 9_000, None), word("a", NOW - 3_000, Some("rejected")));
        assert_eq!(last([&began, &refused]), std::slice::from_ref(&refused));
        assert_eq!(last([&refused, &began]), [refused]);
    }

    /// Whoever waited for a decision has its answer, though its word comes later
    /// than the decision, and though the place that decided is asked anew by then.
    #[test]
    fn a_word_that_was_answered_does_not_count() {
        let (b, c) = (word("b", NOW - 8_000, None), word("c", NOW - 2_000, None));
        let a = word("a", NOW - 3_000, Some("rejected"));
        assert_eq!(last([&b, &a, &c]), [a.clone(), c], "`c` asks something new");
        let known = Words::of([b.clone(), a].into_iter(), NOW);
        assert_eq!(known.answered_ms, Some(NOW - 3_000));
        assert_eq!(who_by(&known.last, "a", NOW, NOW), None, "nobody decides what `a` is asked now");

        let anew = word("a", NOW - 1_000, None);
        assert_eq!(last([&b, &anew]), [b.clone(), anew.clone()], "not known: `b` would go first");
        let anew = knowing(anew, NOW - 3_000);
        assert_eq!(last([&b, &anew]), std::slice::from_ref(&anew));
        assert_eq!(last([&b, &knowing(word("a", NOW, Some("")), NOW - 3_000)]).len(), 1, "it gave up, and `b` does not wait");
        // By a clock that is a minute ahead it answers nothing that is said now.
        let ahead = knowing(word("a", NOW + 61_000, Some("")), NOW + 60_000);
        assert_eq!(last([&word("b", NOW, None), &ahead]).len(), 2);
    }

    /// What was told is of one agent and one question, and counts until the row
    /// must have come.
    #[test]
    fn what_was_told_counts_for_a_while() {
        let mut heard = Heard::default();
        let (b, c) = (word("b", now_ms(), None), word("c", now_ms(), None));
        heard.note(told("wakeup", b.clone()));
        heard.note(told("shutdown", c.clone()));
        heard.note(Told { word: None, ..told("wakeup", b.clone()) });
        assert_eq!(heard.words("the agent", "wakeup", &[]).last, [b]);
        assert_eq!(heard.words("the agent", "shutdown", &[]).last, std::slice::from_ref(&c));
        assert_eq!(heard.words("another", "wakeup", &[]).last, []);
        for (at, _) in &mut heard.told {
            *at -= TOLD_COUNTS;
        }
        assert_eq!(heard.words("the agent", "wakeup", &[]).last, []);
        heard.note(told("shutdown", c));
        assert_eq!(heard.told.len(), 1);
    }

    /// The form of a word, for a place on another version, and of a row.
    #[test]
    fn a_word_is_said_in_this_form() {
        for (word, form) in [
            (word("b", 5, None), json!({"at_ms": 5, "place": "b", "says": "deciding"})),
            (Word { sure: true, ..word("b", 5, None) }, json!({"at_ms": 5, "place": "b", "says": "deciding", "sure": true})),
            (
                knowing(word("b", 5, Some("rejected")), 3),
                json!({"at_ms": 5, "place": "b", "says": "decided", "outcome": "rejected", "answered_ms": 3}),
            ),
            (word("b", 5, Some("")), json!({"at_ms": 5, "place": "b", "says": "gave_up"})),
        ] {
            let form = json!({"agent": "the agent", "what": "wakeup", "word": form});
            assert_eq!(serde_json::to_value(told("wakeup", word.clone())).unwrap(), form);
            assert_eq!(serde_json::from_value::<Told>(form).unwrap(), told("wakeup", word));
        }
        assert_eq!(serde_json::to_value(word("b", 5, Some(COMPLETED)).said).unwrap(), json!({"says": "decided", "outcome": "completed"}));
    }

    /// A device whose clock is far off does not settle anything for years.
    #[test]
    fn a_word_from_a_far_off_time_counts_for_nothing() {
        let day = 24 * 60 * MIN;
        for at_ms in [NOW - day, NOW + day, NOW + 5 * MIN] {
            assert_eq!(who_by(&[word("b", at_ms, Some(COMPLETED))], "a", NOW, NOW), None);
            assert_eq!(who_by(&[word("b", at_ms, None)], "a", NOW, NOW), None);
        }
        let ahead = NOW + 4 * MIN;
        assert_eq!(who_by(&[word("b", ahead, Some(COMPLETED))], "a", NOW, NOW), decided("b", ahead, COMPLETED));
    }
}
