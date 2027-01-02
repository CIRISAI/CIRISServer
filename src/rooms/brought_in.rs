//! Who let somebody into a room brings them the decision (CIRISServer#1121).
//!
//! A newcomer is a member once enough of the others said yes. Each yes went to the
//! newcomer from the one who gave it, over a link those two don't have yet: on
//! 2027-01-02 the newcomer's own device learned last of all that it was in, up to 23 s
//! after the last yes. And whoever says yes and puts the phone away keeps it with
//! them. The one who let the newcomer in has a link to them since the invitation, and
//! hears of every yes as a member: that device sends them all the yeses once they are
//! enough. What it owes is kept in the sealed store, for a yes may come days later.
//!
//! The yeses alone say nothing to a newcomer. An invitation brings the founding, so to
//! their device the room is the one who founded it, and a yes from anybody else counts
//! for nothing until it holds how that person came in. That came only with the room's
//! rows, once the devices exchanged them: 15 s later in a room of eight. So how everybody
//! came in goes with the yeses. It goes only then: whoever the room has not let in yet is
//! not told who is in it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{anyhow, Result};
use ciris_persist::ask::rows;
use serde::{Deserialize, Serialize};

use super::let_in::WIDENING_DIMENSION;
use super::{family_of_dimension, now_ms, row_hex, row_of_hex, text_of, RoomsHost, RowId, Voices};

const PREFIX: &str = "brings_in/";
/// How long a decision is waited for.
const WAITS_MS: u64 = 90 * 24 * 3600 * 1000;

/// The most statements sent along. What a room of more than thirty stands on comes with
/// the room's rows, as all of it did before.
const SENT_MOST: usize = 400;

/// `names` (each row with the rows it names) in an order in which every row comes after
/// those it names. A name that is not among them is passed over.
fn oldest_first(names: &BTreeMap<RowId, BTreeSet<RowId>>) -> Vec<RowId> {
    let mut left: BTreeMap<RowId, usize> =
        names.iter().map(|(id, n)| (*id, n.iter().filter(|x| *x != id && names.contains_key(x)).count())).collect();
    let mut named_by: BTreeMap<RowId, Vec<RowId>> = BTreeMap::new();
    for (id, n) in names {
        for x in n.iter().filter(|x| *x != id && names.contains_key(x)) {
            named_by.entry(*x).or_default().push(*id);
        }
    }
    let mut next: VecDeque<RowId> = left.iter().filter(|(_, n)| **n == 0).map(|(id, _)| *id).collect();
    let mut out = Vec::with_capacity(names.len());
    while let Some(id) = next.pop_front() {
        out.push(id);
        for by in named_by.remove(&id).unwrap_or_default() {
            if let Some(n) = left.get_mut(&by) {
                *n -= 1;
                if *n == 0 {
                    next.push_back(by);
                }
            }
        }
    }
    out
}

/// Somebody let in from here whose admission the room had not decided yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Newcomer {
    room: String,
    /// Their room key.
    key: String,
    /// The row that seats them, in hex.
    row: String,
    since_ms: u64,
}

impl Newcomer {
    fn place(&self) -> String {
        format!("{PREFIX}{}/{}", self.room, self.row)
    }

    fn is_over(&self, now: u64) -> bool {
        now.saturating_sub(self.since_ms) > WAITS_MS
    }
}

impl Voices {
    async fn put_newcomer(&self, n: &Newcomer) -> Result<()> {
        self.kv.put(n.place().as_bytes(), &serde_json::to_vec(n)?).await.map_err(|e| anyhow!("{e}"))
    }

    async fn newcomers(&self) -> Result<Vec<Newcomer>> {
        let rows = self.kv.list(PREFIX.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows.into_iter().filter_map(|(_, v)| serde_json::from_slice(&v).ok()).collect())
    }

    async fn drop_newcomer(&self, n: &Newcomer) -> Result<()> {
        self.kv.delete(n.place().as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }
}

impl RoomsHost {
    /// `key` was let into `room` by `row`, signed here. Where the others have yet to
    /// say yes, this device owes the newcomer their decision.
    pub(super) async fn brings_in(&self, room: &str, key: &str, row: &RowId) {
        if matches!(self.view(room).await, Ok(Some(r)) if r.roster.iter().any(|k| k == key)) {
            return;
        }
        let Ok(voices) = self.voices().await else { return };
        let n = Newcomer { room: room.to_owned(), key: key.to_owned(), row: row_hex(row), since_ms: now_ms() };
        if let Err(e) = voices.put_newcomer(&n).await {
            tracing::warn!(error = %e, "rooms: that a newcomer is owed the room's decision is not kept; they learn of it from the others");
        }
    }

    /// Every statement held of the row that seats somebody and of all it rests on, back
    /// to the founding, each after those it names; the yeses to that seat come last.
    async fn seat_and_what_it_stands_on(&self, row: &RowId) -> Result<Vec<Vec<u8>>> {
        let dir = self.engine.federation_directory();
        let past = rows::past(dir.as_ref(), &BTreeSet::from([*row])).await.map_err(|e| anyhow!("{e}"))?;
        let ids: Vec<RowId> = past.into_iter().collect();
        let names = rows::heads(dir.as_ref(), &ids).await.map_err(|e| anyhow!("{e}"))?.into_iter().map(|(id, h)| (id, h.names.clone())).collect();
        let yeses = dir.edition2_voices(row).await.map_err(|e| anyhow!("{e}"))?;
        let mut out = Vec::new();
        for id in oldest_first(&names).iter().filter(|id| *id != row) {
            out.extend(dir.edition2_voices(id).await.map_err(|e| anyhow!("{e}"))?);
            if out.len() + yeses.len() > SENT_MOST {
                tracing::info!(rows = ids.len(), "rooms: the newcomer's seat stands on more than is sent along; the rest comes with the room's rows");
                out.clear();
                break;
            }
        }
        out.extend(yeses);
        Ok(out)
    }

    /// The rows that seat `key`, or would: every counted widening held that names it.
    async fn seats_of(&self, key: &str) -> BTreeSet<RowId> {
        let dir = self.engine.federation_directory();
        let Some(family) = family_of_dimension(WIDENING_DIMENSION) else { return BTreeSet::new() };
        // The family holds proposals and acceptances too.
        let seats = |st: &Vec<u8>| rows::decode_statement(st).is_ok_and(|r| text_of(&r.payload, "dimension").as_deref() == Some(WIDENING_DIMENSION));
        let held = dir.edition2_statements_about(&family, key).await.unwrap_or_default();
        held.iter().filter(|st| seats(st)).filter_map(|st| RowId::of_statement(st)).collect()
    }

    /// For tests: what goes to `key` once the room let them in by what is held here.
    #[doc(hidden)]
    pub async fn sent_to_a_newcomer(&self, key: &str) -> Vec<Vec<u8>> {
        let Some(row) = self.seats_of(key).await.into_iter().next() else { return Vec::new() };
        self.seat_and_what_it_stands_on(&row).await.unwrap_or_default()
    }

    /// Send every yes to each newcomer whose admission is decided by now.
    pub(super) async fn bring_decisions(&self) {
        let Ok(voices) = self.voices().await else { return };
        for n in voices.newcomers().await.unwrap_or_default() {
            let decided = matches!(self.view(&n.room).await, Ok(Some(r)) if r.roster.contains(&n.key));
            if !decided && !n.is_over(now_ms()) {
                continue;
            }
            if let Some(row) = row_of_hex(&n.row).filter(|_| decided) {
                // Read again at the next row that comes where it can't be read now.
                let Ok(said) = self.seat_and_what_it_stands_on(&row).await else { continue };
                tracing::info!(room = %n.room, statements = said.len(), after_ms = now_ms().saturating_sub(n.since_ms), "rooms: the newcomer is told that they are in, and how everybody else came in");
                self.carry_to(&n.room, std::slice::from_ref(&n.key), &said).await;
                self.carried.decision_brought();
            }
            let _ = voices.drop_newcomer(&n).await;
        }
    }
}

impl RoomsHost {
    /// Say in the log how far this device's own seat is in each room it said yes to:
    /// how many of the yeses held here come from somebody it counts as a member. One
    /// whose voice it can't place counts for nothing, and a seat decided everywhere
    /// else stays open here.
    pub(super) async fn seats_waited_for(&self) {
        let Ok(voices) = self.voices().await else { return };
        let dir = self.engine.federation_directory();
        for v in voices.all().await.unwrap_or_default() {
            if !matches!(voices.accepted(&v.group).await, Ok(Some(_))) {
                continue;
            }
            let Ok(key) = v.iss().await else { continue };
            let roster = self.view(&v.group).await.ok().flatten().map(|r| r.roster).unwrap_or_default();
            if roster.contains(&key) {
                continue;
            }
            for row in self.seats_of(&key).await {
                let said: BTreeSet<String> = dir
                    .edition2_voices(&row)
                    .await
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|s| rows::decode_statement(s).ok().map(|r| r.iss))
                    .collect();
                let counted = said.iter().filter(|k| roster.contains(k)).count();
                tracing::info!(room = %v.group, yeses = said.len(), counted, members_here = roster.len(), "rooms: this device's seat is not decided here yet");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_newcomer_has_a_place_of_their_own_and_is_waited_for_for_a_while() {
        let n = Newcomer { room: "group-a".into(), key: "k".into(), row: "aa".into(), since_ms: 1_000 };
        let other = Newcomer { row: "bb".into(), ..n.clone() };
        assert_ne!(n.place(), other.place());
        assert!(n.place().starts_with(PREFIX));
        assert!(!n.is_over(1_000 + WAITS_MS) && n.is_over(1_001 + WAITS_MS));
        // A clock that was set back ends nothing.
        assert!(!n.is_over(0));
    }

    #[test]
    fn what_a_seat_stands_on_is_sent_oldest_first() {
        let id = |n: u8| RowId([n; 32]);
        // 9 founds; 5 and 7 stand on it; 1 stands on both, and names itself and a row
        // that is not held.
        let names = BTreeMap::from([
            (id(1), BTreeSet::from([id(5), id(7), id(1), id(200)])),
            (id(5), BTreeSet::from([id(9)])),
            (id(7), BTreeSet::from([id(5), id(9)])),
            (id(9), BTreeSet::new()),
        ]);
        assert_eq!(oldest_first(&names), [id(9), id(5), id(7), id(1)]);
        assert!(oldest_first(&BTreeMap::new()).is_empty());
    }
}
