//! 0.7.7: which held content row is of which room.
//!
//! Persist finds rows by family, by author and by subject, and not by the room
//! they are placed in, so a reading of one room's content went through every
//! message, name and call row of every room held here. The room list asks each
//! room for its live call: with 1,000 of a person's own messages in four rooms
//! it read 4,000 statements to answer `null` four times.
//!
//! What a row says about itself never changes (its id is the hash of what it
//! says), so each row is read for it once per process ([`Facts`]). Which rows
//! are held does change: that list is asked of the store again after every
//! change of a statement, so a row that was withdrawn and dropped is gone from
//! here with it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use super::{family_of_dimension, first_statement, ref_of, rows, store, text_of, Refusal, RoomsHost, RowId};
use super::{CHAT_DIMENSION, FILE_DIMENSION};
use crate::shared_read::KeptReadings;

/// What a content row says about itself, as far as a reading picks by it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Facts {
    /// The room it is placed in (`community_id`). `None`: in none, or the row
    /// does not decode; it is read for no room.
    room: Option<Arc<str>>,
    row_type: Option<Arc<str>>,
    dimension: Option<Arc<str>>,
    /// Its author's instant.
    pub(super) at_ms: u64,
    /// The row it is about (`refs.target`).
    target: Option<RowId>,
    /// Who wrote it.
    author: Option<Arc<str>>,
}

impl Facts {
    /// Whether it is a first row of `dimension` (no edit and no withdrawal).
    pub(super) fn is(&self, dimension: &str) -> bool {
        self.row_type.as_deref() == Some("scores") && self.dimension.as_deref() == Some(dimension)
    }

    /// The row it withdraws.
    pub(super) fn withdraws(&self) -> Option<RowId> {
        self.target.filter(|_| self.row_type.as_deref() == Some("withdraws"))
    }
}

/// The held rows of one family by room, each room's in the order of their ids.
pub(super) type ByRoom = HashMap<Arc<str>, Vec<(RowId, Arc<Facts>)>>;

/// The instant of the newest message or file among `rows` (of one room) that its
/// author has not taken back. An edit is not a new message.
///
/// The instant is the author's own word. One that lies after `now_ms` counts as
/// now, so that nobody keeps a chat at the top of the list by a date to come.
fn newest(rows: &[(RowId, Arc<Facts>)], now_ms: u64) -> Option<u64> {
    let taken_back: HashSet<(RowId, Option<&str>)> =
        rows.iter().filter_map(|(_, f)| f.withdraws().map(|t| (t, f.author.as_deref()))).collect();
    rows.iter()
        .filter(|(_, f)| f.is(CHAT_DIMENSION) || f.is(FILE_DIMENSION))
        .filter(|(id, f)| !taken_back.contains(&(*id, f.author.as_deref())))
        .map(|(_, f)| f.at_ms.min(now_ms))
        .max()
}

/// The most rows remembered (about 150 bytes each). A row past it is read
/// again each time, as every row was before.
const REMEMBERED_MAX: usize = 100_000;

#[derive(Default)]
struct Remembered {
    facts: HashMap<RowId, Arc<Facts>>,
    /// Room ids, row types and dimensions, each held once.
    words: BTreeSet<Arc<str>>,
}

impl Remembered {
    fn word(&mut self, w: String) -> Arc<str> {
        if let Some(known) = self.words.get(w.as_str()) {
            return Arc::clone(known);
        }
        let w: Arc<str> = w.into();
        self.words.insert(Arc::clone(&w));
        w
    }

    fn learn(&mut self, id: RowId, statement: &[u8]) -> Arc<Facts> {
        let facts = match rows::decode_statement(statement) {
            Ok(r) => Facts {
                room: text_of(&r.payload, "community_id").map(|w| self.word(w)),
                dimension: text_of(&r.payload, ciris_persist::federation::envelope::paths::DIMENSION).map(|w| self.word(w)),
                at_ms: r.asserted_at_ms,
                target: ref_of(&r.payload, "target"),
                author: r.author.map(|w| self.word(w)),
                row_type: Some(self.word(r.row_type)),
            },
            Err(_) => Facts::default(),
        };
        let facts = Arc::new(facts);
        if self.facts.len() < REMEMBERED_MAX {
            self.facts.insert(id, Arc::clone(&facts));
        }
        facts
    }
}

/// What is remembered of the content rows, one per host.
#[derive(Default)]
pub(super) struct Content {
    remembered: Mutex<Remembered>,
    /// By family, while no statement of the store changes.
    of_rooms: KeptReadings<Arc<ByRoom>>,
}

impl Content {
    fn remembered(&self) -> MutexGuard<'_, Remembered> {
        self.remembered.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn known(&self, id: &RowId) -> Option<Arc<Facts>> {
        self.remembered().facts.get(id).cloned()
    }
}

impl RoomsHost {
    /// The held rows of `family` by the room they are placed in.
    pub(super) async fn content_of(&self, family: &str) -> Result<Arc<ByRoom>, Refusal> {
        let dir = self.engine.federation_directory();
        self.content.of_rooms.get(dir.as_ref(), family, self.read_content_of(family)).await
    }

    /// When the last message or file came into one of `groups` (the rooms that
    /// are shown as one chat), in milliseconds since the epoch. `None`: there
    /// is none, or the rows do not read now.
    ///
    /// Told from what the rows say about themselves, which is kept: no message
    /// is opened for it. A message a moderator holds back counts, as the chat
    /// shows that something is there.
    pub(crate) async fn last_message_at(&self, groups: &[&str]) -> Option<u64> {
        let mut families: Vec<String> = [CHAT_DIMENSION, FILE_DIMENSION].into_iter().filter_map(family_of_dimension).collect();
        families.dedup();
        let now = super::now_ms();
        let mut last = None;
        for family in families {
            match self.content_of(&family).await {
                Ok(of_rooms) => {
                    for g in groups {
                        last = last.max(of_rooms.get(*g).and_then(|rows| newest(rows, now)));
                    }
                }
                Err(e) => tracing::debug!(refusal = %e, %family, "rooms: the time of the last message is not told"),
            }
        }
        last
    }

    async fn read_content_of(&self, family: &str) -> Result<Arc<ByRoom>, Refusal> {
        let dir = self.engine.federation_directory();
        let mut out = ByRoom::new();
        for id in rows::rows_by_family(dir.as_ref(), family).await.map_err(store)? {
            let facts = match self.content.known(&id) {
                Some(f) => f,
                None => {
                    let Some(st) = first_statement(&self.engine, &id).await? else { continue };
                    self.content.remembered().learn(id, &st)
                }
            };
            if let Some(room) = facts.room.clone() {
                out.entry(room).or_default().push((id, facts));
            }
        }
        Ok(Arc::new(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(row_type: &str, dimension: Option<&str>, target: Option<RowId>) -> Facts {
        Facts {
            room: Some("group-a".into()),
            row_type: Some(row_type.into()),
            dimension: dimension.map(Into::into),
            at_ms: 1,
            target,
            author: Some("ada".into()),
        }
    }

    /// The newest that still stands: no edit, no name and no call moves a chat
    /// up, what its author took back counts no more, and what somebody else
    /// claims to take back does.
    #[test]
    fn the_newest_message_is_the_last_one_that_stands() {
        let id = |n: u8| RowId([n; 32]);
        let row = |n: u8, at_ms: u64, f: Facts| (id(n), Arc::new(Facts { at_ms, ..f }));
        let mut rows = vec![
            row(1, 100, said("scores", Some(CHAT_DIMENSION), None)),
            row(2, 200, said("scores", Some(FILE_DIMENSION), None)),
            row(3, 300, said("supersedes", Some(CHAT_DIMENSION), Some(id(1)))),
            row(4, 400, said("scores", Some("chat:name:v1"), None)),
            row(5, 500, said("scores", Some("chat:call:v1"), None)),
        ];
        assert_eq!(newest(&rows, 1_000), Some(200));
        rows.push(row(6, 600, Facts { author: Some("eve".into()), ..said("withdraws", None, Some(id(2))) }));
        assert_eq!(newest(&rows, 1_000), Some(200), "only its author takes a file back");
        rows.push(row(7, 700, said("withdraws", None, Some(id(2)))));
        assert_eq!(newest(&rows, 1_000), Some(100));
        rows.push(row(8, 9_999, said("scores", Some(CHAT_DIMENSION), None)));
        assert_eq!(newest(&rows, 1_000), Some(1_000), "a date to come counts as now");
        assert_eq!(newest(&[], 1_000), None);
    }

    #[test]
    fn a_first_row_of_a_dimension_is_told_from_its_edit_and_its_withdrawal() {
        let row = RowId([7; 32]);
        assert!(said("scores", Some("chat:call:v1"), None).is("chat:call:v1"));
        assert!(!said("scores", Some("chat:message:v1"), None).is("chat:call:v1"));
        assert!(!said("supersedes", Some("chat:call:v1"), Some(row)).is("chat:call:v1"));
        assert_eq!(said("withdraws", None, Some(row)).withdraws(), Some(row));
        assert_eq!(said("supersedes", Some("chat:call:v1"), Some(row)).withdraws(), None);
        assert_eq!(said("scores", Some("chat:message:v1"), Some(row)).withdraws(), None, "an answer withdraws nothing");
    }

    #[test]
    fn a_row_that_does_not_decode_is_of_no_room_and_is_not_read_again() {
        let mut r = Remembered::default();
        let facts = r.learn(RowId([1; 32]), b"not a statement");
        assert_eq!(*facts, Facts::default());
        assert!(r.facts.contains_key(&RowId([1; 32])));
    }

    #[test]
    fn a_room_id_is_held_once() {
        let mut r = Remembered::default();
        let (a, b) = (r.word("group-a".to_owned()), r.word("group-a".to_owned()));
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(r.words.len(), 1);
    }
}
