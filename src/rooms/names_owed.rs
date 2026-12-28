//! 0.7.8: the rooms whose name rows are still to be read, and the person
//! behind a room key that this device never exchanged a binding with.
//!
//! WHAT WAS WRONG (0.7.7, found in the field on 2026-12-23). On a person's
//! second device, minutes after it joined, every contact had no name. The
//! person tapped around to find somebody and invited a wrong person that
//! way. The contact's name row and the room's key were on the device. What
//! it lacked was the person behind the contact's room key:
//!
//! * A later device exchanges no binding with the other members (that is
//!   between an inviter and a joiner only). So since 0.6.11 the name reader
//!   went from the room key to its node, by the key's in-room owner binding,
//!   and from the node to its owner. But the node was taken only from a note
//!   that an ENVELOPE leaves (`note_in_room_binding`). A later device gets
//!   that binding as a ROW, by replication from the person's other device,
//!   and a row left no note. The reader found no node, on every pass.
//! * It gave up. A room was read on 12 passes after its name row came in,
//!   and then never again, whatever arrived later.
//! * It began with nothing after a restart: which rooms still lacked a name
//!   was kept in memory only, and a phone's node restarts every day.
//!
//! SINCE 0.7.8:
//!
//! * The person is read from the rows this device holds
//!   ([`RoomsHost::person_by_held_binding`]). Only a binding that the room
//!   key and the node both signed counts, and the node is noted as an
//!   envelope would have noted it.
//! * A room whose names cannot be read yet stays on the list ([`NamesOwed`])
//!   with what its reading waits for ([`Unread`]). When its passes are used
//!   up it waits. It is read again at once when a row lands that names the
//!   room, the room key or the node it waits for, or when a key of the room
//!   is installed. Other rows that land get it one slow look, at most every
//!   [`SLOW_LOOK`] and sooner at first: what it waits for is not always a row
//!   that names it.
//!   While no row lands, a room that waits costs nothing.
//! * A room that waits is marked in the sealed store (`names_owed/{room}`),
//!   so it still waits after a restart. At the first pass after a start the
//!   marked rooms are read once, and so is every private room with a member
//!   whose person is not known here ([`RoomsHost::names_owed_at_start`]). A
//!   device that came to 0.7.8 with nameless contacts gets their names that
//!   way.
//!
//! SINCE 0.7.9 a name does not wait for the next mail pass
//! ([`RoomsHost::names_loop`]). The mail loop rests eight times as long as its
//! last pass took. On a new device the row that says whose node a contact's
//! room key is arrives a moment after the name, inside that rest, and the name
//! was read up to 23 s after everything was here (Agent's rounds, 2026-12-24;
//! longer where a pass is slow).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

use super::{strangers, RoomsHost, Voices};

/// How many passes in a row a room's name rows are read after a name row
/// came in, a binding opened there, or a row landed that it waited for (as
/// before 0.7.8). What a reading waits for is often on its way within the
/// same minute, and it comes in several rows.
const PASSES: u8 = 12;

/// How often, at most, every room that waits is read once more while rows
/// keep landing that name nothing it waits for. What a reading waits for is
/// not always a row that names the room: the key record of a member's node,
/// say, or of the person who owns that node. A slow look misses none of
/// them. Twenty rooms that never read cost twenty readings in five minutes.
const SLOW_LOOK: Duration = Duration::from_secs(300);

/// The first of a room's slow looks; each further one waits twice as long, up
/// to [`SLOW_LOOK`]. What is missing right after a contact arrived is mostly on
/// its way, and a name that takes minutes makes people press on somebody
/// nameless (Agent, 2026-12-24: 98 s, with everything in the store long before).
const FIRST_SLOW_LOOK: Duration = Duration::from_secs(5);

/// The shortest time between two looks of [`RoomsHost::names_loop`].
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// A look is followed by a rest this many times as long as it took: the loop
/// works a fifth of the time at most, also on a slow phone.
const LOOK_REST: u32 = 4;

/// How long the loop waits for a mesh where none runs.
const NO_MESH: Duration = Duration::from_secs(3);

/// What wakes the names loop, and what keeps two readings apart.
#[derive(Debug, Default)]
pub(super) struct NamesLook {
    wake: tokio::sync::Notify,
    pub(super) reading: tokio::sync::Mutex<()>,
}

/// What a reading of a room's name rows still waits for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Unread {
    /// The room, a room key whose person is not known here, a node whose
    /// owner does not read here: a row that names one of them may bring
    /// what is missing.
    pub(super) names: BTreeSet<String>,
    /// A name row did not open: a key of the room is not held.
    pub(super) key: bool,
}

impl Unread {
    /// Every name row was read and given to its person.
    pub(super) fn nothing(&self) -> bool {
        self.names.is_empty() && !self.key
    }

    /// The room itself does not read here.
    pub(super) fn room(group: &str) -> Self {
        Self { names: BTreeSet::from([group.to_owned()]), key: false }
    }
}

/// One room that is owed a reading.
#[derive(Debug, Default)]
struct Owed {
    /// The passes left. 0: it waits for a row.
    left: u8,
    /// Asked for since the last pass took the list: a row that came in
    /// while the room was being read is not lost with that reading.
    fresh: bool,
    /// What its last reading waited for.
    unread: Unread,
    /// It is marked in the sealed store as a room that waits.
    kept: bool,
    /// When it last got a slow look, and how long the next one waits.
    slow: Option<(Instant, Duration)>,
    /// Rows landed while that wait was on: the look is made up for when it is
    /// over ([`NamesOwed::late_looks`]).
    missed: bool,
}

impl Owed {
    /// At least `passes` more readings. A reading under way does not use
    /// them up.
    fn again(&mut self, passes: u8) {
        self.left = self.left.max(passes);
        self.fresh = true;
        if passes > 1 {
            // Something came that it may have waited for: soon again.
            self.slow = None;
        }
    }
}

/// The rooms whose `chat:name:v1` rows are still to be read. The list is in
/// memory; a room that waits is also marked in the sealed store, and is put
/// back on the list at a start.
#[derive(Default)]
pub(super) struct NamesOwed {
    rooms: BTreeMap<String, Owed>,
    started: bool,
}

impl NamesOwed {
    /// `true` once: the first names pass after a start.
    pub(super) fn start(&mut self) -> bool {
        !std::mem::replace(&mut self.started, true)
    }

    /// A name row was admitted in `group`, or a binding opened there: its
    /// name rows are read on the next passes.
    pub(super) fn seen(&mut self, group: &str) {
        self.rooms.entry(group.to_owned()).or_default().again(PASSES);
    }

    /// `group` is looked at once at a start. Its rows are here already:
    /// what is not read then waits for a row. `kept`: it is marked in the
    /// sealed store as a room that waited when this node stopped.
    pub(super) fn at_start(&mut self, group: &str, kept: bool) {
        let o = self.rooms.entry(group.to_owned()).or_default();
        o.kept |= kept;
        o.again(1);
    }

    /// A key of `group` was installed: a room that waited for a key is read
    /// again.
    pub(super) fn key_installed(&mut self, group: &str) {
        if let Some(o) = self.rooms.get_mut(group).filter(|o| o.unread.key) {
            o.again(PASSES);
        }
    }

    /// Every name the rooms on the list wait for.
    pub(super) fn waited_for(&self) -> BTreeSet<String> {
        self.rooms.values().flat_map(|o| o.unread.names.iter().cloned()).collect()
    }

    /// A row landed. `names_one` says whether it names one of a set of
    /// names: each room that waits for a name it names is read again.
    pub(super) fn row_landed(&mut self, names_one: impl Fn(&BTreeSet<String>) -> bool) {
        for o in self.rooms.values_mut() {
            if names_one(&o.unread.names) {
                o.again(PASSES);
            }
        }
    }

    /// Rows landed that are no room content, at `now`: each room that waits
    /// gets one reading, unless its last one was too short a time ago
    /// ([`FIRST_SLOW_LOOK`], growing to [`SLOW_LOOK`]).
    pub(super) fn rows_landed(&mut self, now: Instant) {
        for o in self.rooms.values_mut().filter(|o| o.left == 0) {
            let next = match o.slow {
                Some((at, wait)) if now.duration_since(at) < wait => {
                    o.missed = true;
                    continue;
                }
                Some((_, wait)) => (wait * 2).min(SLOW_LOOK),
                None => FIRST_SLOW_LOOK,
            };
            o.again(1);
            o.slow = Some((now, next));
            o.missed = false;
        }
    }

    /// When the first look is due that rows asked for too early.
    fn next_late_look(&self) -> Option<Instant> {
        self.rooms.values().filter(|o| o.missed && o.left == 0).filter_map(|o| o.slow).map(|(at, wait)| at + wait).min()
    }

    /// The looks that rows asked for too early and that are due at `now`. Until
    /// 0.7.11 such a look was refused and forgotten: where the last missing row
    /// came within those seconds and nothing after it, a contact on a new device
    /// had no name until somebody wrote (Agent, 2026-12-28).
    fn late_looks(&mut self, now: Instant) {
        for o in self.rooms.values_mut().filter(|o| o.missed && o.left == 0) {
            let Some((at, wait)) = o.slow else { continue };
            if now.duration_since(at) >= wait {
                o.again(1);
                o.slow = Some((now, (wait * 2).min(SLOW_LOOK)));
                o.missed = false;
            }
        }
    }

    /// Rows landed that are placed in `rooms` and are no content: each of them
    /// that is not on the list is looked at once. One that is waits for what it
    /// named ([`Self::row_landed`]). Answers whether a room was put on it.
    pub(super) fn rows_landed_in(&mut self, rooms: &BTreeSet<String>) -> bool {
        let mut new = false;
        for group in rooms {
            if !self.rooms.contains_key(group) {
                self.rooms.entry(group.clone()).or_default().again(1);
                new = true;
            }
        }
        new
    }

    /// No room is owed a reading.
    pub(super) fn is_empty(&self) -> bool {
        self.rooms.is_empty()
    }

    /// The rooms to read on this pass.
    pub(super) fn due(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        for (group, o) in &mut self.rooms {
            if o.left > 0 {
                o.fresh = false;
                out.push(group.clone());
            }
        }
        out
    }

    /// A room on the list has passes left.
    pub(super) fn any_due(&self) -> bool {
        self.rooms.values().any(|o| o.left > 0)
    }

    /// `group` was read by the names loop, between two passes. As
    /// [`Self::read`], but it uses up no pass: how long a room stays due is
    /// counted in mail passes, however many rows arrive meanwhile.
    pub(super) fn looked(&mut self, group: &str, unread: Unread) -> Option<bool> {
        let left = self.rooms.get(group)?.left;
        let mark = self.read(group, unread);
        if let Some(o) = self.rooms.get_mut(group) {
            o.left = left;
        }
        mark
    }

    /// `group` was read, and `unread` is what the reading still waits for.
    /// With nothing unread it leaves the list. Otherwise it has one pass
    /// less, and with none left it waits for a row: it is never dropped. A
    /// room asked for again while it was read keeps what that asked for.
    ///
    /// Answers what to do with the room's mark in the sealed store:
    /// `Some(true)` to set it (the room waits, and is not marked yet),
    /// `Some(false)` to take it away (the room left the list and was
    /// marked), `None` to leave it.
    pub(super) fn read(&mut self, group: &str, unread: Unread) -> Option<bool> {
        let o = self.rooms.get_mut(group)?;
        let nothing = unread.nothing();
        let done = nothing && !o.fresh;
        if !o.fresh {
            o.left = o.left.saturating_sub(1);
        }
        o.unread = unread;
        let mark = if done {
            o.kept.then_some(false)
        } else if !nothing && !o.kept {
            o.kept = true;
            Some(true)
        } else {
            None
        };
        if done {
            self.rooms.remove(group);
        }
        mark
    }
}

impl Voices {
    /// The rooms marked as waiting for their names.
    async fn names_owed_kept(&self) -> Result<Vec<String>> {
        let rows = self.kv.list(b"names_owed/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, _)| String::from_utf8(k).ok()?.strip_prefix("names_owed/").map(str::to_owned))
            .collect())
    }

    /// Mark `group` as waiting for its names, or take the mark away.
    async fn keep_names_owed(&self, group: &str, owed: bool) -> Result<()> {
        let k = format!("names_owed/{group}");
        if owed {
            self.kv.put(k.as_bytes(), b"1").await.map_err(|e| anyhow!("{e}"))
        } else {
            self.kv.delete(k.as_bytes()).await.map_err(|e| anyhow!("{e}"))
        }
    }
}

impl RoomsHost {
    /// The list of rooms that are owed a reading of their names.
    pub(super) fn names_owed(&self) -> std::sync::MutexGuard<'_, NamesOwed> {
        self.names_pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A name row was admitted in `group`, its text came, or a binding opened
    /// there: its name rows are read now, and on the next passes.
    pub(super) fn names_seen_in(&self, group: &str) {
        self.names_owed().seen(group);
        self.names_look.wake.notify_one();
    }

    /// Reads the names that are owed as soon as something came they may have
    /// waited for: a name row or its text, a binding, or any row by
    /// replication. Between two mail passes nothing else reads them. With
    /// nothing owed, a row that arrives costs one look at a list in memory.
    /// It ends with the mail loop.
    pub(crate) async fn names_loop(self, mut stop: tokio::sync::watch::Receiver<bool>) {
        let mut rows = None;
        loop {
            if rows.is_none() {
                if let Some(mesh) = self.mesh() {
                    rows = mesh.rows_admitted().await;
                }
            }
            let late = self.names_owed().next_late_look();
            tokio::select! {
                r = stop.changed() => if r.is_err() || *stop.borrow() { return },
                () = self.names_look.wake.notified() => {}
                () = row_came(&mut rows) => {}
                () = at_last(late) => {}
            }
            self.names_owed().late_looks(Instant::now());
            if !self.names_owed().any_due() {
                continue;
            }
            let began = Instant::now();
            self.read_names_owed(NamesOwed::looked).await;
            let rest = (began.elapsed() * LOOK_REST).max(LOOK_EVERY);
            tokio::select! {
                r = stop.changed() => if r.is_err() || *stop.borrow() { return },
                () = tokio::time::sleep(rest) => {}
            }
        }
    }

    /// Statements that this node took in: a room on the list is read again
    /// when one of them names what its reading waited for, and the rooms
    /// that wait get their slow look ([`NamesOwed::rows_landed`]). Room
    /// content and key grants are not looked at (a name row and a key say
    /// so themselves: `names_seen_in`, [`NamesOwed::key_installed`]).
    ///
    /// 0.7.9: a room of `rooms` that such a statement is placed in (somebody's
    /// seat, their in-room binding) is looked at once, so that an earlier
    /// member learns who a later one is. Until then only a name row or a
    /// binding opened here led to a look: a newcomer with no name stayed a
    /// piece of a key for everybody but the member who let them in, and a block
    /// could not be applied to them there (Client, 2026-12-25).
    ///
    /// With no room on the list and none in `rooms` nothing is read. Otherwise
    /// each statement is decoded once. No row of the store is read.
    pub(super) fn names_rows_landed<'a>(&self, statements: impl IntoIterator<Item = &'a [u8]>, rooms: Option<&BTreeSet<String>>) {
        let rooms = rooms.filter(|r| !r.is_empty());
        let mut owed = self.names_owed();
        if owed.is_empty() && rooms.is_none() {
            return;
        }
        let all = owed.waited_for();
        let mut landed = false;
        let mut placed_in: BTreeSet<String> = BTreeSet::new();
        for st in statements {
            let Some(row) = strangers::not_content(st) else { continue };
            landed = true;
            if strangers::names_one(&row, &all) {
                owed.row_landed(|names| strangers::names_one(&row, names));
            }
            if let Some(room) = rooms.and_then(|rooms| strangers::placed_in(&row, rooms)) {
                placed_in.insert(room);
            }
        }
        if landed {
            owed.rows_landed(Instant::now());
        }
        if owed.rows_landed_in(&placed_in) {
            self.names_look.wake.notify_one();
        }
    }

    /// Set (`owed`) or take away the mark that `group` waits for its names
    /// ([`NamesOwed::read`] says when). Not kept: the room is read at the
    /// next start only if a member's person is still not known then.
    pub(super) async fn keep_names_owed(&self, group: &str, owed: bool) {
        let Ok(voices) = self.voices().await else { return };
        if let Err(e) = voices.keep_names_owed(group, owed).await {
            tracing::debug!(room = %group, owed, error = %e, "names: the mark of a room that waits for its names was not written");
        }
    }

    /// The first names pass after a start. Read once, each:
    ///
    /// * the rooms marked as waiting when this node stopped;
    /// * every private room this person has a voice in, with a member whose
    ///   person is not known here (no binding of the member's room key was
    ///   opened on this device and no node is noted for it);
    /// * a room that does not read now: it then waits on the list for a row
    ///   that names it.
    ///
    /// Before 0.7.8 nothing was read at a start. A name that could not be
    /// read before the restart stayed unread until that person wrote a new
    /// name row.
    pub(super) async fn names_owed_at_start(&self) {
        let Ok(voices) = self.voices().await else { return };
        let Ok(all) = voices.all().await else { return };
        let here: BTreeSet<&str> = all.iter().map(|v| v.group.as_str()).collect();
        for group in voices.names_owed_kept().await.unwrap_or_default() {
            if here.contains(group.as_str()) {
                self.names_owed().at_start(&group, true);
                continue;
            }
            // A room this person left since: nothing is read for it again.
            if let Err(e) = voices.keep_names_owed(&group, false).await {
                tracing::debug!(room = %group, error = %e, "names: the mark of a room that was left was not taken away");
            }
        }
        for v in &all {
            if v.group.is_empty() {
                continue;
            }
            let owed = match self.view(&v.group).await {
                Ok(Some(room)) if !room.private => false,
                Ok(Some(room)) => {
                    let own = v.iss().await.ok();
                    room.roster.iter().any(|k| {
                        own.as_deref() != Some(k.as_str())
                            && self.person_behind(&room.group, k).is_none()
                            && self.bindings.noted_node(&room.group, k).is_none()
                    })
                }
                _ => true,
            };
            if owed {
                self.names_owed().at_start(&v.group, false);
            }
        }
    }

    /// **The person behind the room key `voice` in `room`, by the room's own
    /// rows**: the owner of a node that a held in-room owner binding of the
    /// room key names ([`crate::room_binding::held_bindings_of`]: persist
    /// concludes the row, and both the room key's and the node's statements
    /// are read as signed by them).
    ///
    /// The node is noted where none is, with the function an envelope's
    /// binding is noted with, so a call and the mail find it as they do
    /// after an envelope. A node that is noted already is left as it is.
    ///
    /// A note alone names nobody here. It is made from what a carried
    /// statement says, whatever the door answered to it, so through 0.7.7 a
    /// name row could be given to the owner of any node that somebody named
    /// in an envelope.
    ///
    /// # Errors
    /// The person is not known: the nodes the held bindings name, none of
    /// whose owner reads here yet. Empty: no such binding is held.
    pub(super) async fn person_by_held_binding(&self, room: &str, voice: &str) -> Result<String, Vec<String>> {
        let held = crate::room_binding::held_bindings_of(&self.engine, room, voice).await;
        let Some((node, statement)) = held.first() else { return Err(Vec::new()) };
        if self.bindings.noted_node(room, voice).is_none() {
            self.note_in_room_binding(statement);
            // Said once a room key: from then on its node is noted.
            self.note(format!(
                "names: the node of room key {voice} in {room} is {node}, read from its in-room owner binding held here as a row (no envelope carried it)"
            ));
            // And dialled at once: it is the one that can give this device the
            // room's keys. The pass that names every needed node runs once a
            // minute, so a device just switched on waited most of a minute for
            // the texts of a chat made while it was off (CIRISServer#1113, 17).
            self.want_member_node(room, voice, node).await;
        }
        for (node, _) in &held {
            match crate::auth::ownership::node_owner(&self.engine, node).await {
                Ok(Some(person)) => return Ok(person),
                Ok(None) => {}
                Err(e) => tracing::debug!(room = %room, node = %node, error = %e,
                    "names: the owner of a room key's node does not read yet"),
            }
        }
        Err(held.into_iter().map(|(node, _)| node).collect())
    }
}

/// Resolves at `when`, or never.
async fn at_last(when: Option<Instant>) {
    match when {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

/// Resolves when rows arrived. Without a mesh, or when it has stopped, after
/// [`NO_MESH`], and then it is looked for again.
async fn row_came(rows: &mut Option<tokio::sync::watch::Receiver<u64>>) {
    if let Some(rx) = rows.as_mut() {
        if rx.changed().await.is_ok() {
            return;
        }
        *rows = None;
    }
    tokio::time::sleep(NO_MESH).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A seat or a binding that lands in a room gets it one look; a room that
    /// waits already is left to what it waits for, and a room read with
    /// nothing missing leaves the list.
    #[test]
    fn a_row_placed_in_a_room_gets_it_one_look() {
        let mut o = NamesOwed::default();
        let here = |r: &[&str]| r.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
        assert!(!o.rows_landed_in(&here(&[])));
        assert!(o.rows_landed_in(&here(&["room-a"])));
        assert_eq!(o.due(), ["room-a"]);
        // Read while nobody was missing: it leaves the list, and the seat that
        // lands a moment later brings it back.
        assert_eq!(o.read("room-a", Unread::default()), None);
        assert!(o.is_empty());
        assert!(o.rows_landed_in(&here(&["room-a"])));
        assert_eq!(o.due(), ["room-a"]);
        // A member is not known yet: the room waits for the member's key.
        let waits = Unread { names: here(&["a-room-key"]), key: false };
        assert_eq!(o.read("room-a", waits), Some(true));
        assert!(!o.any_due(), "one look, not twelve");
        assert!(!o.rows_landed_in(&here(&["room-a"])), "it waits already");
        assert!(!o.any_due());
        o.row_landed(|names| names.contains("a-room-key"));
        assert_eq!(o.due(), ["room-a"], "the member's binding came");
    }
    use ciris_persist::ask::produce::{self as pr, BindingScope, Pen};
    use ciris_verify_core::edition2::identity_ref;

    const ROOM: &str = "room-a";

    /// A reading that could not tell whose a name row is.
    fn unknown(key: &str) -> Unread {
        Unread { names: BTreeSet::from([ROOM.to_owned(), key.to_owned()]), key: false }
    }

    /// A reading that could not open a name row.
    fn no_key() -> Unread {
        Unread { names: BTreeSet::new(), key: true }
    }

    fn names(all: &[&str]) -> impl Fn(&BTreeSet<String>) -> bool {
        let all: Vec<String> = all.iter().map(|s| (*s).to_owned()).collect();
        move |waited: &BTreeSet<String>| all.iter().any(|n| waited.contains(n))
    }

    /// The names loop reads between two passes and uses none of them up.
    #[test]
    fn a_look_between_two_passes_uses_up_no_pass() {
        let mut owed = NamesOwed::default();
        assert!(!owed.any_due());
        owed.seen(ROOM);
        for _ in 0..3 * PASSES {
            assert!(owed.any_due());
            assert_eq!(owed.due(), [ROOM]);
            owed.looked(ROOM, unknown("k"));
        }
        for _ in 0..PASSES {
            assert_eq!(owed.due(), [ROOM], "every pass is still there");
            owed.read(ROOM, unknown("k"));
        }
        assert!(!owed.any_due(), "now it waits for a row");
        owed.row_landed(names(&["k"]));
        assert!(owed.any_due());
        assert_eq!(owed.due(), [ROOM]);
        assert_eq!(owed.looked(ROOM, Unread::default()), Some(false), "read: off the list, and its mark goes");
        assert!(owed.is_empty());
    }

    /// Something came while the loop was reading: the room stays on the list.
    #[test]
    fn what_comes_during_a_look_is_not_lost() {
        let mut owed = NamesOwed::default();
        owed.seen(ROOM);
        assert_eq!(owed.due(), [ROOM]);
        owed.seen(ROOM);
        owed.looked(ROOM, Unread::default());
        assert_eq!(owed.due(), [ROOM]);
    }

    /// A stopped mesh is let go of, and does not turn the loop into a spin.
    #[tokio::test]
    async fn a_stopped_mesh_is_waited_out() {
        let soon = Duration::from_millis(200);
        let (tx, rx) = tokio::sync::watch::channel(0u64);
        let mut rows = Some(rx);
        assert!(tokio::time::timeout(soon, row_came(&mut rows)).await.is_err(), "no row, no look");
        tx.send_modify(|n| *n += 1);
        assert!(tokio::time::timeout(soon, row_came(&mut rows)).await.is_ok(), "a row wakes at once");
        assert!(rows.is_some());
        drop(tx);
        assert!(tokio::time::timeout(soon, row_came(&mut rows)).await.is_err(), "it is waited out");
        assert!(rows.is_none(), "and looked for again after that");
    }

    /// A room whose names cannot be read is read on its passes, and then
    /// waits. It is never dropped: a row that names what it waits for gets
    /// it read again. (Before 0.7.8 it was dropped after 12 passes.)
    #[test]
    fn a_room_that_cannot_be_read_waits_for_a_row_about_it() {
        let mut owed = NamesOwed::default();
        assert!(owed.due().is_empty());
        owed.seen(ROOM);
        for pass in 0..PASSES {
            assert_eq!(owed.due(), vec![ROOM.to_owned()], "pass {pass}");
            // It is marked in the sealed store once, at the first reading
            // that leaves something unread.
            assert_eq!(owed.read(ROOM, unknown("bo-key")), (pass == 0).then_some(true), "pass {pass}");
        }
        assert!(owed.due().is_empty(), "its passes are used up: it waits");
        assert!(owed.due().is_empty(), "and no pass reads it while nothing lands");
        assert_eq!(owed.waited_for(), BTreeSet::from([ROOM.to_owned(), "bo-key".to_owned()]));

        // A stranger's row lands: not a reading.
        owed.row_landed(names(&["a-stranger", "another-room"]));
        assert!(owed.due().is_empty());
        // A key of the room is installed, and no key was missing.
        owed.key_installed(ROOM);
        assert!(owed.due().is_empty());

        // A row that names the room key lands (its in-room binding, say).
        owed.row_landed(names(&["bo-key"]));
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);
        // Now the node is known and its owner is not: it waits for the node.
        owed.read(ROOM, unknown("bo-node"));
        for _ in 1..PASSES {
            assert_eq!(owed.due().len(), 1);
            owed.read(ROOM, unknown("bo-node"));
        }
        assert!(owed.due().is_empty());
        owed.row_landed(names(&["bo-key"]));
        assert!(owed.due().is_empty(), "what it waited for before is not what it waits for now");
        owed.row_landed(names(&["bo-node"]));
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);

        // Every name is read: the room leaves the list for good, and its
        // mark is taken away.
        assert_eq!(owed.read(ROOM, Unread::default()), Some(false));
        owed.row_landed(names(&["bo-node", ROOM]));
        owed.key_installed(ROOM);
        assert!(owed.due().is_empty());
        assert!(owed.waited_for().is_empty());
    }

    /// A name row that did not open waits for a key of its room, and for
    /// nothing else.
    #[test]
    fn a_room_that_lacks_a_key_is_read_when_one_is_installed() {
        let mut owed = NamesOwed::default();
        owed.seen(ROOM);
        for _ in 0..PASSES {
            owed.due();
            owed.read(ROOM, no_key());
        }
        assert!(owed.due().is_empty());
        owed.key_installed("another-room");
        owed.row_landed(names(&[ROOM]));
        assert!(owed.due().is_empty());
        owed.key_installed(ROOM);
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);
    }

    /// At a start a room is read once, not twelve times: its rows are here.
    #[test]
    fn a_room_is_read_once_at_a_start() {
        let mut owed = NamesOwed::default();
        assert!(owed.start(), "the first pass after a start");
        assert!(!owed.start(), "and no other");
        owed.at_start(ROOM, false);
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);
        assert_eq!(owed.read(ROOM, unknown("bo-key")), Some(true), "it waits from now on: marked");
        assert!(owed.due().is_empty(), "one reading");
        owed.row_landed(names(&[ROOM]));
        assert_eq!(owed.due(), vec![ROOM.to_owned()], "and it waits like any other");

        // A room that was marked when the node stopped is read once too.
        // Its mark is not written again, and it goes when the names are read.
        let mut owed = NamesOwed::default();
        owed.at_start("room-b", true);
        assert_eq!(owed.due(), vec!["room-b".to_owned()]);
        assert_eq!(owed.read("room-b", unknown("cy-key")), None, "marked already");
        owed.row_landed(names(&["cy-key"]));
        assert_eq!(owed.due(), vec!["room-b".to_owned()]);
        assert_eq!(owed.read("room-b", Unread::default()), Some(false));

        // A room that reads at once was never marked: nothing to take away.
        owed.at_start("room-c", false);
        owed.due();
        assert_eq!(owed.read("room-c", Unread::default()), None);
        assert!(owed.due().is_empty());
    }

    /// The missing row comes a moment after a slow look, and then nothing.
    #[test]
    fn a_look_asked_for_too_early_is_made_up_for() {
        let t0 = Instant::now();
        let waits = || Unread { names: BTreeSet::from(["bens-node".to_owned()]), key: false };
        let mut owed = NamesOwed::default();
        owed.at_start("room", false);
        assert_eq!(owed.due(), ["room"], "the look at the start");
        owed.read("room", waits());
        assert_eq!(owed.next_late_look(), None, "nothing landed");
        owed.rows_landed(t0);
        assert_eq!(owed.due(), ["room"], "the first slow look");
        owed.read("room", waits());
        let soon = t0 + Duration::from_millis(900);
        owed.rows_landed(soon);
        assert!(!owed.any_due(), "too early");
        assert_eq!(owed.next_late_look(), Some(t0 + FIRST_SLOW_LOOK));
        owed.late_looks(soon);
        assert!(!owed.any_due());
        owed.late_looks(t0 + FIRST_SLOW_LOOK);
        assert_eq!(owed.due(), ["room"], "with no further row");
        owed.read("room", waits());
        assert_eq!(owed.next_late_look(), None, "once");
        owed.late_looks(t0 + SLOW_LOOK * 9);
        assert!(!owed.any_due());
    }

    /// What a room waits for is not always a row that names it. While rows
    /// land, a room that waits gets one reading, soon at first and at last
    /// every [`SLOW_LOOK`]; a room on its passes gets none more.
    #[test]
    fn rows_that_name_nothing_get_a_waiting_room_a_slow_look() {
        let t0 = Instant::now();
        let mut owed = NamesOwed::default();
        owed.seen(ROOM);
        assert_eq!(owed.due().len(), 1);
        owed.read(ROOM, unknown("bo-key"));
        owed.rows_landed(t0);
        for _ in 1..PASSES {
            assert_eq!(owed.due().len(), 1);
            owed.read(ROOM, unknown("bo-key"));
        }
        assert!(owed.due().is_empty(), "twelve passes in all: rows that landed gave it none more");

        owed.rows_landed(t0);
        assert_eq!(owed.due(), vec![ROOM.to_owned()], "the first slow look");
        owed.read(ROOM, unknown("bo-key"));
        assert!(owed.due().is_empty(), "one reading");
        owed.rows_landed(t0 + FIRST_SLOW_LOOK / 2);
        assert!(owed.due().is_empty(), "rows keep landing: no reading yet");
        // The next ones after 5 s, 10 s, 20 s and so on, at last every five
        // minutes.
        let (mut now, mut wait, mut looks) = (t0, FIRST_SLOW_LOOK, 0);
        while now < t0 + SLOW_LOOK * 4 {
            now += wait;
            wait = (wait * 2).min(SLOW_LOOK);
            owed.rows_landed(now);
            assert_eq!(owed.due(), vec![ROOM.to_owned()]);
            owed.read(ROOM, unknown("bo-key"));
            owed.rows_landed(now + wait / 2);
            assert!(owed.due().is_empty(), "not before its time");
            looks += 1;
        }
        assert!(looks <= 10, "a room that never reads costs little: {looks}");
        owed.rows_landed(now + SLOW_LOOK);
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);
        owed.read(ROOM, Unread::default());
        owed.rows_landed(t0 + SLOW_LOOK * 3);
        assert!(owed.due().is_empty() && owed.is_empty(), "a room that was read is on no list");
    }

    /// A name row that comes in while its room is being read is read by the
    /// next pass, even where the reading under way read everything.
    #[test]
    fn a_row_that_comes_in_during_a_reading_is_not_lost() {
        let mut owed = NamesOwed::default();
        owed.seen(ROOM);
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);
        owed.seen(ROOM);
        owed.read(ROOM, Unread::default());
        assert_eq!(owed.due(), vec![ROOM.to_owned()]);
        owed.read(ROOM, Unread::default());
        assert!(owed.due().is_empty());
    }

    /// The rows that arrive are told apart as they stand: a member's in-room
    /// owner binding names the room and the room key, a stranger's names
    /// neither.
    #[test]
    fn a_binding_that_lands_names_its_room_and_its_room_key() {
        let pen = |n: u8| Pen { kid: [n; 32], iss: identity_ref(&[n; 32]) };
        let scopes: Vec<String> =
            crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect();
        let binding = |key: &Pen, node: &Pen, room: &str| {
            pr::owner_binding(key, &node.iss, &scopes, &BindingScope::Community(room), 1_000)
                .expect("an in-room owner binding")
                .assemble(vec![0; 64])
        };
        let (bo_key, bo_node) = (pen(1), pen(2));
        let landed = strangers::not_content(&binding(&bo_key, &bo_node, ROOM)).expect("no room content");
        assert!(strangers::names_one(&landed, &BTreeSet::from([ROOM.to_owned()])), "the room");
        assert!(strangers::names_one(&landed, &BTreeSet::from([bo_key.iss.clone()])), "the room key");
        assert!(strangers::names_one(&landed, &BTreeSet::from([bo_node.iss.clone()])), "the node");
        let other = strangers::not_content(&binding(&pen(7), &pen(8), "another-room")).expect("no room content");
        let waited = BTreeSet::from([ROOM.to_owned(), bo_key.iss.clone(), bo_node.iss.clone()]);
        assert!(!strangers::names_one(&other, &waited));
        assert!(!strangers::names_one(&landed, &BTreeSet::new()), "a room that waits for no name");
        assert!(strangers::not_content(b"no statement").is_none());
    }
}
