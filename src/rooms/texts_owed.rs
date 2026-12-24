//! 0.7.8: **rows of a room that are here without their text.**
//!
//! A message, a name and a file's name travel as a row and, beside it, the
//! disclosures that open it (CC 2.6.1.10). Persist keeps a set handed over
//! with a row only where the node that hands it over is in the row's audience
//! HERE. On a device that was let into a room a moment ago it often is not
//! yet: the rows of the chat come first and the first device's proof that it
//! is in the room seconds later. The set is then dropped, and edge asks for it
//! again after two minutes at the earliest, then after four, eight, fifteen.
//! Until then the whole old chat was there without a word of it, from somebody
//! without a name (Agent, 2026-12-24, on the real app).
//!
//! So this node asks itself, for the rows of its rooms and soon
//! ([`AFTER`]), and again as soon as a new link stands: the one who has the
//! text may have been away.
//!
//! TWO RULES of the asking:
//!
//! * Edge never asks a peer again for a row whose set Persist did not keep
//!   (v47.7.1, `note_refused`), also where the only reason was that the peer's
//!   proof was still on its way. So nobody is asked before Persist says HERE
//!   that a linked node may have the row; and for the first
//!   [`OWN_DEVICES_FIRST`] every linked device of the person's own must be read
//!   so, because it is the one that has the old chat.
//! * Edge has at most four requests out on a link: the rows that found no place
//!   beside others that did are next in a moment. Where nobody can be asked at
//!   all, that counts as a try: a phone whose other device is off asks less and
//!   less often, and rests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ciris_persist::ask::audience::{may_receive_many, MayReceive};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::erasable;
use tokio::sync::{watch, Notify};

use super::{first_statement, rows, text_of, RoomsHost, NAME_DIMENSION};

/// How long after a row was found without its text it is asked for, and how
/// long after each try the next one follows. The last of them is used up to
/// [`TRIES`] in all; then the row rests until a new link stands.
const AFTER: [Duration; 7] = [
    Duration::from_millis(1_500),
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
const TRIES: usize = 16;

/// How long an own device whose proof is still missing holds a row back.
const OWN_DEVICES_FIRST: Duration = Duration::from_secs(20);

/// How soon after a request it is looked whether the text came.
const LOOK_AFTER: Duration = Duration::from_millis(400);

/// Rows looked at in one pass.
const BATCH: usize = 8;

/// Linked nodes asked about in one pass, the person's own devices first.
const PEERS: usize = 12;

/// Rows remembered. A chat longer than this shows its end first and the rest
/// comes as it is read.
const MAX: usize = 2_048;

#[derive(Debug)]
struct Owed {
    /// The author's instant: what was written last is asked for first.
    at_ms: u64,
    since: Instant,
    tries: usize,
    /// When it is looked at again. `None`: it rests until a new link stands.
    next: Option<Instant>,
}

impl Owed {
    fn wait_after(tries: usize) -> Duration {
        AFTER[tries.min(AFTER.len() - 1)]
    }

    fn after(&mut self, turn: Turn, now: Instant) {
        match turn {
            Turn::Tried => self.step(now),
            Turn::NoPlace => self.next = Some(now + LOOK_AFTER),
            Turn::OwnDeviceSoon => self.next = Some(now + Duration::from_secs(1)),
        }
    }

    /// A try was made, or could not help: when the next one is due.
    fn step(&mut self, now: Instant) {
        self.tries += 1;
        self.next = (self.tries < TRIES).then(|| now + Self::wait_after(self.tries));
    }
}

/// How a row's turn ended.
#[derive(Clone, Copy)]
enum Turn {
    /// It was asked for, or nobody can be asked.
    Tried,
    /// Others took the places there are: in a moment.
    NoPlace,
    /// The person's own device is linked and its proof is on its way: at most
    /// for [`OWN_DEVICES_FIRST`].
    OwnDeviceSoon,
}

#[derive(Debug, Default)]
struct List {
    rows: BTreeMap<RowId, Owed>,
    linked: BTreeSet<String>,
}

/// What this node still lacks the text of ([module](self)).
#[derive(Debug, Default)]
pub(super) struct Texts {
    list: Mutex<List>,
    wake: Notify,
}

impl List {
    fn note(&mut self, row: RowId, at_ms: u64, now: Instant) -> bool {
        if self.rows.contains_key(&row) {
            return false;
        }
        if self.rows.len() >= MAX {
            // A resting row goes first, then the oldest message.
            let Some(out) = self.rows.iter().min_by_key(|(_, o)| (o.next.is_some(), o.at_ms)).map(|(r, _)| *r) else {
                return false;
            };
            self.rows.remove(&out);
        }
        self.rows.insert(row, Owed { at_ms, since: now, tries: 0, next: Some(now + AFTER[0]) });
        true
    }

    /// A node that was not linked at the last look is linked now: every row is
    /// due again soon, from the start of its waits.
    fn links(&mut self, linked: &BTreeSet<String>, now: Instant) {
        if linked.iter().any(|n| !self.linked.contains(n)) {
            let soon = now + AFTER[0];
            for o in self.rows.values_mut() {
                o.tries = 0;
                o.since = now;
                o.next = Some(o.next.map_or(soon, |n| n.min(soon)));
            }
        }
        self.linked.clone_from(linked);
    }

    /// The rows due now, what was written last first.
    fn due(&self, now: Instant) -> Vec<RowId> {
        let mut due: Vec<(&RowId, &Owed)> = self.rows.iter().filter(|(_, o)| o.next.is_some_and(|n| n <= now)).collect();
        due.sort_by_key(|(_, o)| std::cmp::Reverse(o.at_ms));
        due.into_iter().take(BATCH).map(|(r, _)| *r).collect()
    }

    /// How long nothing is due. While rows are on the list the links are looked
    /// at every few seconds.
    fn wait(&self, now: Instant) -> Option<Duration> {
        if self.rows.is_empty() {
            return None;
        }
        let next = self.rows.values().filter_map(|o| o.next).min();
        Some(next.map_or(Duration::from_secs(3), |n| n.saturating_duration_since(now)).clamp(Duration::from_millis(100), Duration::from_secs(3)))
    }
}

/// What a row on the list turned out to be.
enum Look {
    /// Its text is here, or the row is not.
    Done,
    /// The text is missing and this node may have it.
    Wanted,
    /// Missing, and not to be asked for now: withdrawn, erased, or this node is
    /// not read as a member of the room yet.
    NotNow,
}

impl RoomsHost {
    fn texts(&self) -> MutexGuard<'_, List> {
        self.texts_owed.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `row` was read, or came in, and lacks a part that opens it.
    pub(super) fn text_is_owed(&self, row: &RowId, at_ms: u64) {
        if self.texts().note(*row, at_ms, Instant::now()) {
            self.texts_owed.wake.notify_one();
        }
    }

    async fn look_for_text(&self, me: &String, row: &RowId) -> Look {
        let Ok(held) = first_statement(&self.engine, row).await else { return Look::NotNow };
        let Some(r) = held.and_then(|st| rows::decode_statement(&st).ok()) else { return Look::Done };
        match self.engine.row_payload_opened(row).await {
            Ok(Some(p)) if erasable::is_erasable(&p) => {}
            Ok(Some(p)) => {
                // Mostly it came with its row. Where it came later no row says so:
                // what was read without it is read again.
                if self.texts().rows.get(row).is_none_or(|o| o.tries == 0) {
                    return Look::Done;
                }
                crate::shared_read::changed();
                if text_of(&p, ciris_persist::federation::envelope::paths::DIMENSION).as_deref() == Some(NAME_DIMENSION) {
                    if let Some(room) = text_of(&p, "community_id") {
                        self.names_seen_in(&room);
                        crate::room_mail::wake();
                    }
                }
                return Look::Done;
            }
            // Held, and who wrote it is not known here yet.
            Ok(None) | Err(_) => return Look::NotNow,
        }
        // Whether it is wanted is persist's own answer (a tombstone, a held
        // withdrawal, this node's own place in the room). It is given as a page
        // of statements: the page of one that begins at this row's.
        match self.engine.disclosures_wanted_since(me, before(r.statement_id).as_ref(), 1).await {
            Ok((wanted, _)) if wanted.contains(row) => Look::Wanted,
            _ => Look::NotNow,
        }
    }

    /// One look at what is due. How long until the next; `None`: nothing is owed.
    async fn texts_pass(&self) -> Option<Duration> {
        let now = Instant::now();
        let linked = self.linked_nodes();
        let due = {
            let mut list = self.texts();
            list.links(&linked, now);
            list.due(now)
        };
        if due.is_empty() {
            return self.texts().wait(now);
        }
        let Some(mesh) = self.mesh() else { return Some(Duration::from_secs(3)) };
        let me = mesh.key_id().to_owned();
        let mut open = Vec::new();
        for row in due {
            match self.look_for_text(&me, &row).await {
                Look::Done => {
                    self.texts().rows.remove(&row);
                }
                Look::Wanted => open.push(row),
                Look::NotNow => {
                    if let Some(o) = self.texts().rows.get_mut(&row) {
                        o.step(now);
                    }
                }
            }
        }
        if open.is_empty() {
            return self.texts().wait(Instant::now());
        }
        let own: BTreeSet<String> = match crate::auth::ownership::node_owner(&self.engine, &me).await {
            Ok(Some(person)) => self.own_other_devices(&person).await.into_iter().filter(|n| linked.contains(n)).collect(),
            _ => BTreeSet::new(),
        };
        let dir = self.engine.federation_directory();
        let (mut known, mut held_back) = (BTreeSet::new(), BTreeSet::new());
        for peer in own.iter().chain(linked.iter().filter(|n| !own.contains(*n))).take(PEERS) {
            if !own.contains(peer) && known.len() == open.len() {
                break;
            }
            let Ok(answers) = may_receive_many(dir.as_ref(), &open, peer).await else { continue };
            for (row, may) in answers {
                if may == MayReceive::Yes {
                    known.insert(row);
                } else if own.contains(peer) {
                    held_back.insert(row);
                }
            }
        }
        let (mut asked, mut full) = (0u32, false);
        for row in open {
            let waits_for_own = {
                let list = self.texts();
                let Some(o) = list.rows.get(&row) else { continue };
                held_back.contains(&row) && o.since.elapsed() < OWN_DEVICES_FIRST
            };
            let may_ask = known.contains(&row) && !waits_for_own;
            let sent = if may_ask && !full { mesh.fetch_text(row.0).await } else { 0 };
            full |= may_ask && sent == 0;
            asked += u32::from(sent > 0);
            let turn = match (sent > 0, may_ask) {
                (true, _) => Turn::Tried,
                (false, _) if waits_for_own => Turn::OwnDeviceSoon,
                (false, true) if asked > 0 => Turn::NoPlace,
                (false, _) => Turn::Tried,
            };
            if let Some(o) = self.texts().rows.get_mut(&row) {
                o.after(turn, Instant::now());
            }
        }
        if asked > 0 {
            tracing::info!(rows = asked, owed = self.texts().rows.len(), "rooms: rows are here without their text; it is asked for");
            return Some(LOOK_AFTER);
        }
        self.texts().wait(Instant::now())
    }

    /// Rows asked for a moment ago whose text came: said at once, not at their
    /// next turn.
    async fn texts_arrived(&self) {
        let waiting: Vec<RowId> = {
            let list = self.texts();
            list.rows.iter().filter(|(_, o)| o.tries > 0 && o.next.is_some()).map(|(r, _)| *r).take(4 * BATCH).collect()
        };
        for row in waiting {
            if let Ok(Some(p)) = self.engine.row_payload_opened(&row).await {
                if !erasable::is_erasable(&p) {
                    if let Some(o) = self.texts().rows.get_mut(&row) {
                        o.next = Some(Instant::now());
                    }
                }
            }
        }
    }

    /// The task behind [`Self::text_is_owed`]; it ends with the mail loop.
    pub(crate) async fn texts_loop(self, mut stop: watch::Receiver<bool>) {
        loop {
            let wait = self.texts_pass().await;
            tokio::select! {
                () = tokio::time::sleep(wait.unwrap_or(Duration::from_secs(3_600))) => {}
                () = self.texts_owed.wake.notified() => {}
                r = stop.changed() => if r.is_err() || *stop.borrow() { return },
            }
            if wait == Some(LOOK_AFTER) {
                self.texts_arrived().await;
            }
        }
    }
}

/// The id just before `id`; `None` for the first of all.
fn before(id: [u8; 32]) -> Option<[u8; 32]> {
    let mut out = id;
    for b in out.iter_mut().rev() {
        let (v, borrow) = b.overflowing_sub(1);
        *b = v;
        if !borrow {
            return Some(out);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u8) -> RowId {
        RowId([n; 32])
    }

    #[test]
    fn the_page_of_one_begins_at_the_row() {
        assert_eq!(before([0; 32]), None);
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(before(one), Some([0; 32]));
        let mut carry = [0u8; 32];
        carry[30] = 1;
        let mut want = [0u8; 32];
        want[31] = 255;
        assert_eq!(before(carry), Some(want));
    }

    #[test]
    fn what_was_written_last_is_asked_for_first_and_a_new_link_wakes_what_rests() {
        let t0 = Instant::now();
        let mut l = List::default();
        assert!(l.note(row(1), 10, t0) && l.note(row(2), 20, t0));
        assert!(!l.note(row(1), 10, t0), "once");
        assert!(l.due(t0).is_empty(), "the text is mostly a moment behind its row");
        let t1 = t0 + AFTER[0];
        assert_eq!(l.due(t1), [row(2), row(1)]);
        for o in l.rows.values_mut() {
            for _ in 0..TRIES {
                o.step(t1);
            }
            assert_eq!(o.next, None, "it rests");
        }
        let day = t1 + Duration::from_secs(86_400);
        assert!(l.due(day).is_empty());
        l.links(&BTreeSet::from(["a".to_owned()]), day);
        assert_eq!(l.due(day + AFTER[0]).len(), 2, "somebody came who may have it");
        for o in l.rows.values_mut() {
            o.next = None;
        }
        l.links(&BTreeSet::from(["a".to_owned()]), day);
        assert!(l.due(day + AFTER[0]).is_empty(), "the same link is no news");
    }

    /// A phone whose other device is off all day must not ask all day.
    #[test]
    fn where_nobody_can_be_asked_it_gets_rarer_and_then_rests() {
        let t0 = Instant::now();
        let mut l = List::default();
        l.note(row(1), 10, t0);
        let (mut now, mut turns) = (t0, 0);
        while let Some(next) = l.rows[&row(1)].next {
            now = next;
            turns += 1;
            assert!(turns <= TRIES);
            l.rows.get_mut(&row(1)).expect("held").after(Turn::Tried, now);
        }
        assert_eq!(turns, TRIES);
        assert!(now - t0 < Duration::from_secs(12 * 60), "{:?}", now - t0);
        assert_eq!(l.wait(now), Some(Duration::from_secs(3)), "only the links are looked at");
    }

    #[test]
    fn a_full_list_lets_go_of_what_rests() {
        let t0 = Instant::now();
        let mut l = List::default();
        for n in 0..MAX {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            l.note(RowId(id), 1_000 + n as u64, t0);
        }
        let mut resting = [0u8; 32];
        resting[..8].copy_from_slice(&500u64.to_be_bytes());
        l.rows.get_mut(&RowId(resting)).expect("held").next = None;
        assert!(l.note(row(0xff), 1, t0));
        assert_eq!(l.rows.len(), MAX);
        assert!(!l.rows.contains_key(&RowId(resting)));
    }
}
