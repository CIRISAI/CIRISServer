//! 0.7.7: rows that change nothing in the rooms of this device.
//!
//! A person's public introduction (their key records, their devices, the nodes
//! they own) reaches every node that takes public rows, and a phone holds
//! thousands of strangers' ones. Two loops look at the rows that arrived and,
//! at anything that is not room content, read every room again: its members,
//! its members' keys and its roster's heads, and the reach of every room key.
//! One stranger's key record cost that for all the rooms. The catch-up pass
//! did it every 20 seconds, rows or no rows.
//!
//! Such a row can matter to a room only if it names the room, or somebody in
//! it. One that names neither is no reason to look at once. It is still a
//! reason to look within [`LATER`]: what this device knows of its rooms may
//! lack the one name that would have told, and a slow look misses nothing.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_verify_core::cde::Value;

use super::{family_of_dimension, rows, RoomsHost, StatementCursor, CHAT_DIMENSION, FILE_DIMENSION, KEY_GRANT_DIMENSION};

/// How long a look at every room may wait when only strangers' introductions
/// arrived. Short: should a row that mattered ever be taken for a stranger's,
/// this is all it costs.
pub(super) const LATER: Duration = Duration::from_secs(30);

/// How long the catch-up pass goes without a look when nothing arrived at all.
const AT_LEAST: Duration = Duration::from_secs(300);

/// What rows that arrived mean for the rooms, the strongest last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Arrived {
    /// Room content and key grants only, or nothing.
    Nothing,
    /// Introductions that name no room of this device and nobody in one.
    Strangers,
    /// A row that may change a room: look now.
    Ours,
}

/// The families of a person's public introduction.
fn introductions() -> &'static [String; 3] {
    static F: std::sync::LazyLock<[String; 3]> = std::sync::LazyLock::new(|| {
        use ciris_verify_core::namespace_match::family_id;
        [family_id("key:record"), family_id("identity:occurrence"), family_id(crate::auth::ownership::OWNERSHIP_FAMILY)]
    });
    &F
}

/// The families of what is written in a room: none of them changes a roster.
fn content() -> &'static BTreeSet<String> {
    static F: std::sync::LazyLock<BTreeSet<String>> =
        std::sync::LazyLock::new(|| [CHAT_DIMENSION, FILE_DIMENSION].iter().filter_map(|d| family_of_dimension(d)).collect());
    &F
}

/// The family of the room keys' grants.
fn key_grants() -> Option<&'static str> {
    static F: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| family_of_dimension(KEY_GRANT_DIMENSION));
    F.as_deref()
}

/// What a key grant that arrived is to the one who asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Grants {
    /// It changes no roster.
    ChangeNothing,
    /// The key it brings may be owed to another device of this person.
    AreLookedAt,
}

/// Whether `v` has one of `names` anywhere in it.
fn says(v: &Value, names: &BTreeSet<String>) -> bool {
    match v {
        Value::Text(t) => names.contains(t),
        Value::Array(all) => all.iter().any(|x| says(x, names)),
        Value::Map(all) => all.iter().any(|(k, x)| says(k, names) || says(x, names)),
        Value::Tag(_, x) => says(x, names),
        _ => false,
    }
}

/// A statement that arrived, read as a row, when it is neither room content
/// nor a key grant (0.7.8: what the names of a room may wait for,
/// `names_owed`). Bytes that do not read as a row are none.
pub(super) fn not_content(statement: &[u8]) -> Option<AdmittedRow> {
    let r = rows::decode_statement(statement).ok()?;
    (!content().contains(&r.family) && key_grants() != Some(r.family.as_str())).then_some(r)
}

/// Whether the row names one of `names`: as who signed it, as who it is
/// about, or anywhere in what it says.
pub(super) fn names_one(r: &AdmittedRow, names: &BTreeSet<String>) -> bool {
    names.contains(&r.iss) || names.contains(&r.sub) || says(&r.payload, names)
}

/// The room of `rooms` the row is placed in, when it is in one of them.
pub(super) fn placed_in(r: &AdmittedRow, rooms: &BTreeSet<String>) -> Option<String> {
    let room = r.payload.get_text("community_id").and_then(|v| v.as_text())?;
    rooms.contains(room).then(|| room.to_owned())
}

/// What one statement that arrived means for rooms that go by `names`.
fn read(statement: &[u8], names: &BTreeSet<String>, grants: Grants) -> Arrived {
    // A signed object that is no row, and bytes that do not read, are not told
    // to be a stranger's: neither was looked at for a roster before.
    let Ok(r) = rows::decode_statement(statement) else { return Arrived::Nothing };
    if content().contains(&r.family) || (grants == Grants::ChangeNothing && key_grants() == Some(r.family.as_str())) {
        return Arrived::Nothing;
    }
    if !introductions().contains(&r.family) {
        return Arrived::Ours;
    }
    if names.contains(&r.iss) || names.contains(&r.sub) || says(&r.payload, names) {
        Arrived::Ours
    } else {
        Arrived::Strangers
    }
}

/// The strongest meaning of the statements of a page.
pub(super) fn arrived<'a>(statements: impl IntoIterator<Item = &'a [u8]>, names: &BTreeSet<String>, grants: Grants) -> Arrived {
    let mut all = Arrived::Nothing;
    for st in statements {
        all = all.max(read(st, names, grants));
        if all == Arrived::Ours {
            break;
        }
    }
    all
}

/// Whether to look at the rooms, given what arrived; `since` holds when the
/// first arrival that did not lead to a look came.
pub(super) fn look(arrived: Arrived, since: &mut Option<Instant>, now: Instant) -> bool {
    let due = match arrived {
        Arrived::Ours => true,
        Arrived::Strangers => now.duration_since(*since.get_or_insert(now)) >= LATER,
        Arrived::Nothing => since.is_some_and(|at| now.duration_since(at) >= LATER),
    };
    if due {
        *since = None;
    }
    due
}

/// Where a reader of what arrived stands, and when it last looked.
#[derive(Default)]
pub(crate) struct Mark {
    cursor: Option<StatementCursor>,
    owed: Option<Instant>,
    looked: Option<Instant>,
}

/// One page of the store's feed, and the most pages read in one go.
const PAGE: u32 = 500;
const MAX_PAGES: usize = 20;

impl RoomsHost {
    /// What the statements taken in since `cursor`, which moves on, mean for
    /// the rooms of this device and for whoever goes by a name in `more`.
    pub(super) async fn arrived_since(&self, cursor: &mut StatementCursor, more: &BTreeSet<String>, grants: Grants) -> Arrived {
        let dir = self.engine.federation_directory();
        let mut all = Arrived::Nothing;
        let mut names: Option<BTreeSet<String>> = None;
        for _ in 0..MAX_PAGES {
            let Ok(page) = dir.edition2_statements_since(Some(cursor), PAGE).await else { return Arrived::Ours };
            let Some(last) = page.last() else { break };
            *cursor = last.cursor;
            if names.is_none() {
                let mut n = self.room_names().await;
                n.extend(more.iter().cloned());
                names = Some(n);
            }
            if let Some(names) = &names {
                all = all.max(arrived(page.iter().map(|s| &s.bytes[..]), names, grants));
            }
            if page.len() < PAGE as usize {
                break;
            }
        }
        all
    }

    /// Whether what arrived since `mark` calls for a look at what this device
    /// owes in its rooms and to everybody in `more`: a row that names one of
    /// them did, or a stranger's did [`LATER`] ago, or none was taken for
    /// [`AT_LEAST`] (the first time, always).
    pub(crate) async fn calls_for_a_look(&self, mark: &mut Mark, more: &BTreeSet<String>) -> bool {
        let now = Instant::now();
        let look = match &mut mark.cursor {
            Some(cursor) => {
                let came = self.arrived_since(cursor, more, Grants::AreLookedAt).await;
                look(came, &mut mark.owed, now) || mark.looked.is_none_or(|at| now.duration_since(at) >= AT_LEAST)
            }
            // From here on: what is held already is covered by this look.
            None => {
                mark.cursor =
                    Some(StatementCursor { admitted_us: chrono::Utc::now().timestamp_micros(), statement_id: [0; 32] });
                true
            }
        };
        if look {
            mark.looked = Some(now);
        }
        look
    }

    /// What the rooms of this device go by: their ids, the persons this device
    /// holds a room key of, and everybody last seen in them, by voice and by
    /// key ([`super::group_seats`]).
    pub(super) async fn room_names(&self) -> BTreeSet<String> {
        let mut names = self.group_seats.names.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Ok(voices) = self.voices().await {
            for v in voices.all().await.unwrap_or_default() {
                names.extend(v.iss().await);
                names.insert(v.person);
                names.insert(v.group);
            }
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> BTreeSet<String> {
        ["group-a", "alice-in-a", "alice"].map(str::to_owned).into()
    }

    fn t(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    #[test]
    fn a_name_is_found_wherever_it_stands() {
        assert!(says(&Value::Map(vec![(t("room"), t("group-a"))]), &names()), "a further room key's record names the room");
        assert!(says(&Value::Map(vec![(t("scope"), Value::Array(vec![t("x"), t("alice")]))]), &names()));
        assert!(says(&Value::Tag(1, Box::new(t("alice-in-a"))), &names()));
        assert!(!says(&Value::Map(vec![(t("identity_key_id"), t("carol")), (t("n"), Value::Uint(3))]), &names()));
    }

    #[test]
    fn what_does_not_read_as_a_row_leads_to_no_look() {
        assert_eq!(arrived([b"no statement".as_slice()], &names(), Grants::AreLookedAt), Arrived::Nothing);
        assert_eq!(arrived([], &names(), Grants::AreLookedAt), Arrived::Nothing);
    }

    #[test]
    fn strangers_are_looked_at_later_and_ours_at_once() {
        let (mut since, t0) = (None, Instant::now());
        assert!(!look(Arrived::Nothing, &mut since, t0));
        assert!(!look(Arrived::Strangers, &mut since, t0));
        assert!(!look(Arrived::Strangers, &mut since, t0 + LATER / 2), "a stream of them does not move the time");
        assert!(look(Arrived::Nothing, &mut since, t0 + LATER), "and it comes when nothing more arrives");
        assert!(!look(Arrived::Nothing, &mut since, t0 + LATER * 2), "once");
        assert!(look(Arrived::Ours, &mut since, t0));
    }
}
