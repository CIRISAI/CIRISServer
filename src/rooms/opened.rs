//! 0.7.7: the rows of a room as last read and opened on this device.
//!
//! An app with a chat open asks for the whole room every five seconds, and each
//! time every row was read, its sealed words fetched and opened, and the
//! answer was the one of five seconds before.
//!
//! Only what cannot change is kept: what a row says (its id is the hash of it)
//! and the words its sealed body holds. Everything else an answer rests on is
//! asked again each time:
//!
//! * which rows the room has (`super::content`): a new one is read, one that
//!   was dropped is gone, and what was kept of it goes with it;
//! * whether the words of a row were erased here since: a withdrawal or a
//!   takedown cuts them at a moment of its own, and the store's generation
//!   does not move with it. The erasure leaves a tombstone for each digest
//!   first of all ([`Kept::stands_on`]);
//! * whether this device still holds the key the words were opened with.
//!
//! A row whose words are missing, or whose key is, is never kept: it is read
//! again until it opens. Who reads, and what is withheld from them, is decided
//! after this and never kept.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use ciris_persist::federation::erasable;
use ciris_persist::federation::steward_purge::PurgePlane;

use super::{bytes_of, cde, family_of_dimension, first_statement, rows, store, text_of, Held, Refusal, RoomView, RoomsHost, RowId, Value};
use super::{RoomId, CHAT_DIMENSION, FILE_DIMENSION};

/// The rooms kept, the last read first: an app shows one chat at a time.
const ROOMS_MAX: usize = 4;
/// The most kept in all, by [`Kept::weight`].
const WEIGHT_MAX: usize = 16 << 20;

/// A room key by its minter and epoch.
type Key = (String, u64);

/// One content row, read, with its sealed members put back in place.
pub(super) struct Kept {
    held: Held,
    /// The digests of the members that were put back.
    digests: Vec<[u8; 32]>,
    /// None of them was missing.
    whole: bool,
    /// The key the body was opened with, and what it holds.
    words: OnceLock<(Key, Value)>,
    weight: usize,
}

impl std::ops::Deref for Kept {
    type Target = Held;
    fn deref(&self) -> &Held {
        &self.held
    }
}

impl Kept {
    fn of(mut held: Held, digests: Vec<[u8; 32]>) -> Self {
        // The statement's own bytes are the store's to keep.
        held.row.bytes = Vec::new();
        let whole = erasable::digests(&held.row.payload).is_empty();
        // The payload, and as much again for the words opened out of it.
        let weight = 1_024 + 2 * cde::encode(&held.row.payload).len();
        Self { held, digests, whole, words: OnceLock::new(), weight }
    }

    /// The key the sealed body names.
    fn key(&self) -> Option<Key> {
        let body = self.held.row.payload.get_text("body")?;
        bytes_of(body, "sealed")?;
        Some((text_of(body, "minter")?, body.get_text("epoch").and_then(Value::as_u64)?))
    }

    /// The words, where they were opened and the key is one of `keys` still.
    fn words(&self, keys: &HashSet<Key>) -> Option<&Value> {
        self.words.get().filter(|(k, _)| keys.contains(k)).map(|(_, v)| v)
    }

    fn keep_words(&self, words: &Value) {
        if let (true, Some(key)) = (self.whole, self.key()) {
            let _ = self.words.set((key, words.clone()));
        }
    }

    /// Whether everything it was put together from stands, given whether a
    /// tombstone stands for a digest (`None`: the store did not say).
    fn stands_on(&self, erased: &[Option<bool>]) -> bool {
        self.whole && erased.len() == self.digests.len() && erased.iter().all(|e| *e == Some(false))
    }
}

type RoomRows = Arc<HashMap<RowId, Arc<Kept>>>;

/// The rooms last read, one per host.
#[derive(Default)]
pub(super) struct Opened(Mutex<Vec<(String, RoomRows)>>);

impl Opened {
    fn rooms(&self) -> std::sync::MutexGuard<'_, Vec<(String, RoomRows)>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn of(&self, group: &str) -> RoomRows {
        self.rooms().iter().find(|(g, _)| g == group).map(|(_, r)| Arc::clone(r)).unwrap_or_default()
    }

    /// Keep `all` as the rows of `group`, and nothing else of it.
    fn keep(&self, group: &str, all: &[Arc<Kept>]) {
        let mut weight = 0;
        let mut kept = HashMap::with_capacity(all.len());
        // The newest first: they are what an app shows.
        for k in all.iter().rev().filter(|k| k.whole) {
            weight += k.weight;
            if weight > WEIGHT_MAX {
                break;
            }
            kept.insert(k.held.row.row_id, Arc::clone(k));
        }
        let mut rooms = self.rooms();
        rooms.retain(|(g, _)| g != group);
        rooms.insert(0, (group.to_owned(), Arc::new(kept)));
        rooms.truncate(ROOMS_MAX);
        let mut sum = 0;
        rooms.retain(|(_, r)| {
            sum += r.values().map(|k| k.weight).sum::<usize>();
            sum <= WEIGHT_MAX
        });
    }

    /// Keep nothing of `group` (it was left on this device).
    pub(super) fn forget(&self, group: &str) {
        self.rooms().retain(|(g, _)| g != group);
    }
}

impl RoomsHost {
    /// Every message and file row held in `group`, in the order of the instants
    /// they state, then of their ids. Only rows that are new here, or were not
    /// whole, are read.
    pub(super) async fn rows_of_room(&self, group: &str) -> Result<Vec<Arc<Kept>>, Refusal> {
        let mut ids: Vec<RowId> = Vec::new();
        for dimension in [CHAT_DIMENSION, FILE_DIMENSION] {
            let Some(family) = family_of_dimension(dimension) else { continue };
            let of_rooms = self.content_of(&family).await?;
            ids.extend(of_rooms.get(group).into_iter().flatten().map(|(id, _)| *id));
        }
        let was = self.opened.of(group);
        let mut all = Vec::with_capacity(ids.len());
        for id in ids {
            match was.get(&id) {
                Some(k) if self.stands(k).await => all.push(Arc::clone(k)),
                _ => all.extend(self.read_row(&id).await?.map(Arc::new)),
            }
        }
        // Replication delivers a SET, not a sequence: the order is each row's
        // own signed instant, then its row id, never arrival (0.6 rev 11).
        all.sort_by_key(|k| (k.row.asserted_at_ms, k.row.row_id));
        self.opened.keep(group, &all);
        Ok(all)
    }

    async fn read_row(&self, id: &RowId) -> Result<Option<Kept>, Refusal> {
        let Some(st) = first_statement(&self.engine, id).await? else { return Ok(None) };
        let Ok(mut row) = rows::decode_statement(&st) else { return Ok(None) };
        let digests = erasable::digests(&row.payload);
        self.disclosed(id, row.asserted_at_ms, &mut row.payload).await;
        Ok(Some(Kept::of(Held { row }, digests)))
    }

    async fn stands(&self, k: &Kept) -> bool {
        let dir = self.engine.federation_directory();
        let mut erased = Vec::with_capacity(k.digests.len());
        for d in &k.digests {
            erased.push(dir.purge_tombstoned(PurgePlane::Blob.as_str(), &hex::encode(d)).await.ok().map(|by| by.is_some()));
        }
        k.stands_on(&erased)
    }

    /// The room keys this device holds in `room`, by minter and epoch; none in
    /// a public room, and none where the keys do not read now (each row is then
    /// opened as before, and says so).
    pub(super) async fn keys_held(&self, room: &RoomView) -> HashSet<Key> {
        if !room.private {
            return HashSet::new();
        }
        let Ok(g) = self.keys().await else { return HashSet::new() };
        let id = RoomId(room.group.clone());
        if g.k().ensure_loaded(&id).await.is_err() {
            return HashSet::new();
        }
        g.k().keys_of(&id).into_iter().map(|(n, _)| (n.minter, n.epoch)).collect()
    }

    /// [`Self::open`], once per row for as long as its key is one of `keys`.
    pub(super) async fn open_once(
        &self,
        room: &RoomView,
        k: &Kept,
        keys: &HashSet<Key>,
    ) -> Result<(Option<Value>, Option<&'static str>), Refusal> {
        if let Some(words) = k.words(keys) {
            return Ok((Some(words.clone()), None));
        }
        let opened = self.open(room, k).await?;
        if let (true, Some(words), None) = (room.private, &opened.0, opened.1) {
            k.keep_words(words);
        }
        Ok(opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_persist::federation::edition2::door::AdmittedRow;

    fn t(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    fn row(id: u8, digests: &[[u8; 32]], sealed: bool) -> Kept {
        let mut body = vec![(t("minter"), t("bob-in-a")), (t("epoch"), Value::Uint(2))];
        if sealed {
            body.push((t("sealed"), Value::Bytes(vec![9; 40])));
        }
        Kept::of(
            Held {
                row: AdmittedRow {
                    row_id: RowId([id; 32]),
                    statement_id: [id; 32],
                    kid: [0; 32],
                    iss: "bob-in-a".to_owned(),
                    sub: "bob-in-a".to_owned(),
                    row_type: "scores".to_owned(),
                    family: "chat".to_owned(),
                    author: Some("bob-in-a".to_owned()),
                    asserted_at_ms: u64::from(id),
                    payload: Value::Map(vec![(t("body"), Value::Map(body))]),
                    names: Vec::new(),
                    role: None,
                    bytes: vec![1; 500],
                },
            },
            digests.to_vec(),
        )
    }

    fn keys(epoch: u64) -> HashSet<Key> {
        HashSet::from([("bob-in-a".to_owned(), epoch)])
    }

    #[test]
    fn erased_words_are_not_shown_from_memory() {
        let k = row(1, &[[7; 32]], true);
        assert!(k.stands_on(&[Some(false)]));
        assert!(!k.stands_on(&[Some(true)]), "a tombstone stands for them");
        assert!(!k.stands_on(&[None]), "a store that does not say is no yes");
        assert!(!k.stands_on(&[]), "each digest is asked");
        assert!(row(2, &[], true).stands_on(&[]), "a row that seals nothing has nothing to lose");
    }

    #[test]
    fn words_go_with_the_key_that_opened_them() {
        let k = row(1, &[], true);
        assert!(k.words(&keys(2)).is_none(), "never opened");
        k.keep_words(&t("hello"));
        assert_eq!(k.words(&keys(2)), Some(&t("hello")));
        assert!(k.words(&keys(3)).is_none(), "the key is held no more");
        assert!(k.words(&HashSet::new()).is_none(), "the keys do not read now");
        // A body with no sealed words names no key to keep them by.
        let bare = row(2, &[], false);
        bare.keep_words(&t("hello"));
        assert!(bare.words(&keys(2)).is_none());
    }

    #[test]
    fn a_room_keeps_what_its_last_reading_used_and_a_few_rooms_are_kept() {
        let o = Opened::default();
        let (a, b) = (Arc::new(row(1, &[], true)), Arc::new(row(2, &[], true)));
        o.keep("group-a", &[Arc::clone(&a), Arc::clone(&b)]);
        assert_eq!(o.of("group-a").len(), 2);
        o.keep("group-a", &[a]);
        assert_eq!(o.of("group-a").len(), 1, "a row that is gone is not kept");
        for i in 0..ROOMS_MAX {
            o.keep(&format!("group-{i}"), &[Arc::clone(&b)]);
        }
        assert!(o.of("group-a").is_empty(), "the room read longest ago went");
        o.forget("group-0");
        assert!(o.of("group-0").is_empty());
        assert_eq!(o.of("group-1").len(), 1);
    }
}
