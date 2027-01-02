//! Who let somebody into a room brings them the decision (CIRISServer#1121).
//!
//! A newcomer is a member once enough of the others said yes. Each yes went to the
//! newcomer from the one who gave it, over a link those two don't have yet: on
//! 2027-01-02 the newcomer's own device learned last of all that it was in, up to 23 s
//! after the last yes. And whoever says yes and puts the phone away keeps it with
//! them. The one who let the newcomer in has a link to them since the invitation, and
//! hears of every yes as a member: that device sends them all the yeses once they are
//! enough. What it owes is kept in the sealed store, for a yes may come days later.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use super::{now_ms, row_hex, row_of_hex, RoomsHost, RowId, Voices};

const PREFIX: &str = "brings_in/";
/// How long a decision is waited for.
const WAITS_MS: u64 = 90 * 24 * 3600 * 1000;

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
                let Ok(said) = self.voices_of_row(&row).await else { continue };
                tracing::info!(room = %n.room, voices = said.len(), after_ms = now_ms().saturating_sub(n.since_ms), "rooms: the newcomer is told that they are in");
                self.carry_to(&n.room, std::slice::from_ref(&n.key), &said).await;
                self.carried.decision_brought();
            }
            let _ = voices.drop_newcomer(&n).await;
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
}
