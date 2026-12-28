//! 0.7.8: **the rooms of two with one person**, read for the rule in
//! [`super::one_chat`].
//!
//! What this device KEEPS (in the sealed store):
//! - `pairgroup/{room}` = the person: the one fact, written once, when it is
//!   proven, never changed and never taken back. A person's own devices tell
//!   each other these facts, as a union.
//! - `pairword/{room}`: another device of this person said that it sits in
//!   that room, and whether both do. It stands in for rows that are on their
//!   way, and is dropped when they are here.
//!
//! What it no longer keeps: `pair/{owner}/{person}` ("this one is the chat")
//! and `superseded/{room}` ("this one is not"). Both were written by whoever
//! acted last and read for ever after; [`Voices::forget_old_notes`] removes
//! them at the first start, which alone heals a device 0.7.7 left with the
//! wrong room.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, Result};
use ciris_persist::ask::replies::ProposalState;
use ciris_persist::ask::seats;
use ciris_verify_core::cde::Value;

use super::one_chat::{self, Accept, Besides, Choice, Room};
use super::{h32, now_ms, rows, store, Invitation, Refusal, RoomView, RoomsHost, RowId, Voices, Writer};
use crate::connect_requests::{self as requests, short};

/// How long an own device's word about a room stands when it did not say
/// whether both sit in it (a device before 0.7.8 does not): the rows were on
/// their way for a minute in the field.
const WORD_WITHOUT_BOTH_STANDS_MS: u64 = 10 * 60 * 1000;
/// How long a device that just joined says that it is getting its chats.
const CATCHING_UP_AT_MOST_MS: u64 = 60 * 60 * 1000;
/// How long after this device joined the people it has chats with are still
/// expected among the contacts. Later they may have been removed there.
const PERSON_COMES_WITHIN_MS: u64 = 10 * 60 * 1000;
/// Rows came within this time: "still receiving".
const STILL_RECEIVING_MS: u64 = 20_000;

/// Another device's word about a room of two.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
struct Word {
    /// Both sit in it, as that device reads its rows. `None`: it did not say.
    both: Option<bool>,
    at_ms: u64,
}

/// One room of two with a person.
#[derive(Clone, Debug)]
pub(crate) struct PairRoom {
    pub(crate) facts: Room,
    /// The room as read here; `None` while its founding or its member list is
    /// not.
    pub(crate) view: Option<RoomView>,
}

/// The rooms of two with one person, and which of them is the chat.
#[derive(Clone, Debug)]
pub(crate) struct Pair {
    pub(crate) other: String,
    pub(crate) choice: Choice,
    pub(crate) rooms: Vec<PairRoom>,
    /// A room's member list did not read: "there is none" is not known.
    pub(crate) undecided: bool,
    /// A room of two in which somebody sits nobody is proven behind yet. While
    /// it is so, nothing is founded, sent or accepted for the pair.
    pub(crate) unproven: Option<String>,
}

impl Pair {
    /// The chat's room id.
    #[must_use]
    pub(crate) fn id(&self) -> Option<&str> {
        self.choice.id()
    }

    fn view_of(&self, id: &str) -> Option<&RoomView> {
        self.rooms.iter().find(|r| r.facts.id == id)?.view.as_ref()
    }

    /// The room to write into: the chat, or the last founded one this device
    /// can use until the chat's own rows are here, or this person's own
    /// half-open one.
    #[must_use]
    pub(crate) fn write_room(&self) -> Option<&RoomView> {
        match &self.choice {
            Choice::Chat { write: Some(w), .. } => self.view_of(w),
            Choice::Half { id } => self.view_of(id),
            Choice::Chat { write: None, .. } | Choice::None => None,
        }
    }

    /// The chat is a room nobody moderates ([`Room::locked`]): whoever wants to
    /// write goes on in a new one.
    #[must_use]
    pub(crate) fn is_locked(&self) -> bool {
        self.id().is_some_and(|id| self.rooms.iter().any(|r| r.facts.id == id && r.facts.locked))
    }

    /// Both sit in the chat and this device can use a room of it.
    #[must_use]
    pub(crate) fn usable(&self) -> bool {
        matches!(&self.choice, Choice::Chat { write: Some(_), .. })
    }

    /// Every room of the two this person sits in, the chat first, then the
    /// last founded: what the one view shows the messages of.
    #[must_use]
    pub(crate) fn readable(&self) -> Vec<&RoomView> {
        let first = self.write_room().map(|r| r.group.clone());
        let mut out: Vec<&RoomView> = self.rooms.iter().filter(|r| r.facts.mine).filter_map(|r| r.view.as_ref()).collect();
        out.sort_by(|a, b| {
            let key = |r: &RoomView| (first.as_deref() == Some(r.group.as_str()), r.founded_at_ms, r.group.clone());
            key(b).cmp(&key(a))
        });
        out
    }
}

/// Whether an invitation may still be answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// It is open.
    Yes,
    /// It ended (its own `expires_at`, a withdrawal) or was answered. CC
    /// 3.1.3.2: "a late acceptance is closed".
    Dead,
    /// Its rows are not all here.
    NotYet,
}

/// The founding's own time, out of the invitation that carries it.
fn founded_at_of(inv: &Invitation) -> Option<u64> {
    let st = hex::decode(inv.founding_hex()).ok()?;
    let p = rows::decode_statement(&st).ok()?.payload;
    ["asserted_at", "founded_at"].iter().find_map(|k| p.get_text(k).and_then(Value::as_u64))
}

impl Voices {
    /// The one fact: `group` is a room of two with `other`. Written once;
    /// `false` when it stood already, or names somebody else (never changed).
    ///
    /// # Errors
    /// The sealed store.
    pub(super) async fn note_pair_room(&self, group: &str, other: &str) -> Result<bool> {
        if let Some(there) = self.pair_with(group).await? {
            if there != other {
                tracing::warn!(room = %short(group), "one chat: a room of two is claimed for another person; the first proof stands");
            }
            return Ok(false);
        }
        // Held over the write: a reading under way must not keep a list
        // without it.
        let mut kept = self.pairs.lock().await;
        self.kv.put(format!("pairgroup/{group}").as_bytes(), other.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        if let Some(m) = kept.as_mut() {
            Arc::make_mut(m).insert(group.to_owned(), other.to_owned());
        }
        Ok(true)
    }

    /// Every room of two kept here, with its person. Read from the store once.
    ///
    /// # Errors
    /// The sealed store.
    pub(super) async fn pair_rooms(&self) -> Result<Arc<BTreeMap<String, String>>> {
        let mut kept = self.pairs.lock().await;
        if let Some(m) = kept.as_ref() {
            return Ok(Arc::clone(m));
        }
        let rows = self.kv.list(b"pairgroup/").await.map_err(|e| anyhow!("{e}"))?;
        let m: Arc<BTreeMap<String, String>> = Arc::new(
            rows.into_iter()
                .filter_map(|(k, v)| {
                    let k = String::from_utf8(k).ok()?;
                    Some((k.strip_prefix("pairgroup/")?.to_owned(), String::from_utf8_lossy(&v).into_owned()))
                })
                .collect(),
        );
        *kept = Some(Arc::clone(&m));
        Ok(m)
    }

    async fn put_word(&self, group: &str, w: Word) -> Result<()> {
        self.kv.put(format!("pairword/{group}").as_bytes(), &serde_json::to_vec(&w)?).await.map_err(|e| anyhow!("{e}"))
    }

    async fn word(&self, group: &str) -> Result<Option<Word>> {
        let v = self.kv.get(format!("pairword/{group}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| serde_json::from_slice(&v).ok()))
    }

    /// Every word another device of the person gave about a room of two.
    async fn words(&self) -> Result<Vec<(String, Word)>> {
        let rows = self.kv.list(b"pairword/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, v)| Some((String::from_utf8(k).ok()?.strip_prefix("pairword/")?.to_owned(), serde_json::from_slice(&v).ok()?)))
            .collect())
    }

    async fn drop_word(&self, group: &str) {
        let _ = self.kv.delete(format!("pairword/{group}").as_bytes()).await;
    }

    /// Remove what 0.7.7 and before remembered about WHICH room is the chat,
    /// keeping the one fact each note held (a store before 0.6.7 has the pair
    /// and not its reverse). Answers how many notes went.
    ///
    /// # Errors
    /// The sealed store.
    pub(super) async fn forget_old_notes(&self) -> Result<usize> {
        let mut gone = 0;
        for (k, v) in self.kv.list(b"pair/").await.map_err(|e| anyhow!("{e}"))? {
            if let Some((_, other)) = String::from_utf8_lossy(&k).strip_prefix("pair/").and_then(|r| r.split_once('/')) {
                let _ = self.note_pair_room(&String::from_utf8_lossy(&v), other).await?;
            }
            self.kv.delete(&k).await.map_err(|e| anyhow!("{e}"))?;
            gone += 1;
        }
        for (k, _) in self.kv.list(b"superseded/").await.map_err(|e| anyhow!("{e}"))? {
            self.kv.delete(&k).await.map_err(|e| anyhow!("{e}"))?;
            gone += 1;
        }
        if !self.flag("one_chat/began").await? {
            // The first start of 0.7.8. A home that has rooms has heard of its
            // person's from their other devices long ago: it is not catching up.
            for v in self.all().await? {
                self.kv.put(format!("own_rooms_heard/{}", v.person).as_bytes(), b"1").await.map_err(|e| anyhow!("{e}"))?;
            }
            self.set_flag("one_chat/began").await?;
        }
        Ok(gone)
    }
}

/// How long, after this device came up or learned of a contact from another
/// device of its person, "there is no chat with them" waits for that device to
/// say so. Two rooms are one chat later anyway, but a contact who still runs
/// 0.7.7 would keep both.
const ASK_FIRST_MS: u64 = 2 * 60 * 1000;

/// The same while that device is linked and has not answered yet.
const LINKED_AT_MOST_MS: u64 = 10 * 60 * 1000;

/// How long the rooms of a key just taken are waited for before the taking is run
/// again, and how often at most in a run of the program: each time signs the
/// placement anew.
const TAKE_AGAIN_MS: u64 = 25_000;
const TAKE_AGAIN_TIMES: u32 = 20;

/// (home, room) → how often a key was taken there in this run, and when last.
#[allow(clippy::type_complexity)]
fn taken_keys() -> &'static Mutex<BTreeMap<(std::path::PathBuf, String), (u32, u64)>> {
    static T: OnceLock<Mutex<BTreeMap<(std::path::PathBuf, String), (u32, u64)>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// What a list shows ([`RoomsHost::list_catching_up`]).
#[derive(Clone, Copy)]
pub(crate) enum Listed<'a> {
    /// The rooms this person sits in, by their ids.
    Rooms(&'a BTreeSet<String>),
    /// The people among the contacts.
    People(&'a BTreeSet<String>),
}

/// Another device of the person said that both sit in the room, not longer ago
/// than a device says at all that its chats are coming.
fn on_its_way(w: &Word, now: u64) -> bool {
    w.both == Some(true) && now.saturating_sub(w.at_ms) <= CATCHING_UP_AT_MOST_MS
}

/// The person's own nodes that answered as a server. In memory: asked again
/// after a start.
fn own_servers() -> &'static Mutex<std::collections::BTreeSet<String>> {
    static S: OnceLock<Mutex<std::collections::BTreeSet<String>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(std::collections::BTreeSet::new()))
}

/// What was last said in the log about a pair, so that only a change is said.
fn said_before() -> &'static Mutex<BTreeMap<(std::path::PathBuf, String), String>> {
    static S: OnceLock<Mutex<BTreeMap<(std::path::PathBuf, String), String>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(BTreeMap::new()))
}

impl RoomsHost {
    // ─── Reading ────────────────────────────────────────────────────────────

    /// The rooms of two with `other`, and which one is the chat.
    ///
    /// # Errors
    /// The sealed store. A room whose member list does not read is no error:
    /// it is told by [`Pair::undecided`].
    pub(crate) async fn pair(&self, owner: &str, other: &str) -> Result<Pair, Refusal> {
        let kept = self.voices().await?.pair_rooms().await.map_err(store)?;
        let groups: Vec<&str> = kept.iter().filter(|(_, o)| *o == other).map(|(g, _)| g.as_str()).collect();
        self.pair_over(owner, other, &groups, false).await
    }

    /// [`Self::pair`], and whether a half-open room of this person's own gives
    /// way ([`Room::gives_way`]). Asked where an invitation is judged, never for
    /// the list: it reads every invitation this device ever signed.
    ///
    /// # Errors
    /// As [`Self::pair`].
    pub(crate) async fn pair_weighed(&self, owner: &str, other: &str) -> Result<Pair, Refusal> {
        let kept = self.voices().await?.pair_rooms().await.map_err(store)?;
        let groups: Vec<&str> = kept.iter().filter(|(_, o)| *o == other).map(|(g, _)| g.as_str()).collect();
        self.pair_over(owner, other, &groups, true).await
    }

    /// The pair `group` belongs to; `None` when it is no room of two.
    ///
    /// # Errors
    /// As [`Self::pair`].
    pub(crate) async fn pair_of(&self, owner: &str, group: &str) -> Result<Option<Pair>, Refusal> {
        match self.voices().await?.pair_with(group).await.map_err(store)? {
            // Not among the pair's rooms: somebody besides the two sits in it.
            Some(other) => self.pair(owner, &other).await.map(|p| p.rooms.iter().any(|r| r.facts.id == group).then_some(p)),
            None => Ok(None),
        }
    }

    /// Every person there is a room of two with.
    ///
    /// # Errors
    /// As [`Self::pair`].
    pub(crate) async fn pairs(&self, owner: &str) -> Result<Vec<Pair>, Refusal> {
        self.note_rooms_that_say_so(owner).await;
        let kept = self.voices().await?.pair_rooms().await.map_err(store)?;
        let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (g, o) in kept.iter() {
            by.entry(o).or_default().push(g);
        }
        let mut out = Vec::with_capacity(by.len());
        for (other, groups) in by {
            out.push(self.pair_over(owner, other, &groups, false).await?);
        }
        Ok(out)
    }

    /// A room whose first version says it is one of two (CC 3.2), and whose
    /// other person is proven here, is noted as a room of two with them: a
    /// device that holds the rows needs nobody's word for it. Every device of
    /// both persons reads the same.
    async fn note_rooms_that_say_so(&self, owner: &str) {
        let Ok(voices) = self.voices().await else { return };
        let (Ok(known), Ok(all)) = (voices.pair_rooms().await, voices.all().await) else { return };
        for v in all.iter().filter(|v| v.person == owner && !v.group.is_empty() && !known.contains_key(&v.group)) {
            let Ok(Some(room)) = self.view(&v.group).await else { continue };
            if !(room.of_two && room.private) {
                continue;
            }
            let others: std::collections::BTreeSet<String> =
                room.roster.iter().filter_map(|k| self.person_behind(&room.group, k)).filter(|p| p != owner).collect();
            if let (1, Some(other)) = (others.len(), others.first()) {
                if let Err(e) = voices.note_pair_room(&room.group, other).await {
                    tracing::debug!(error = %e, room = %short(&room.group), "one chat: a room of two is not noted yet");
                }
            }
        }
    }

    async fn pair_over(&self, owner: &str, other: &str, groups: &[&str], weigh: bool) -> Result<Pair, Refusal> {
        let mut rooms = Vec::with_capacity(groups.len());
        let mut undecided = false;
        let mut unproven = None;
        for g in groups {
            let r = self.pair_room_read(owner, g, &mut undecided, weigh).await?;
            // Somebody besides the two in a room of two: what is meant for one
            // would be read by another. The room is a group of its own in the
            // list, and counts again when they are gone (or proven one of the
            // two). `Besides` says why the two cases are kept apart.
            let who = r.view.as_ref().filter(|v| v.private).map_or(Besides::Nobody, |v| {
                one_chat::besides(v.roster.iter().map(|k| self.person_behind(&v.group, k)), owner, other)
            });
            match who {
                Besides::Nobody => rooms.push(r),
                Besides::Third => tracing::warn!(room = %short(g),
                    "one chat: a third person sits in a room of two; it is shown as a group and never used as the chat"),
                Besides::Unproven => {
                    tracing::info!(room = %short(g),
                        "one chat: somebody in a room of two is not known here yet; nothing is written into it and no other chat is opened until they are");
                    unproven = Some((*g).to_owned());
                }
            }
        }
        // Somebody with no live key left in a room does not sit in it (agreed
        // with the Kernel). Asked only where there is something to choose.
        if rooms.iter().filter(|r| r.facts.mine && r.facts.theirs).count() > 1 {
            for r in rooms.iter_mut().filter(|r| r.facts.mine && r.facts.theirs) {
                let Some(v) = r.view.as_ref().filter(|v| v.private) else { continue };
                let live: std::collections::BTreeSet<String> = match self.seated_keys(&v.group).await {
                    Ok(k) => k.into_iter().map(|(voice, _)| voice).collect(),
                    Err(e) => {
                        tracing::debug!(refusal = %e, room = %short(&v.group), "one chat: the live keys do not read yet");
                        continue; // By its member list, then.
                    }
                };
                r.facts.theirs = live.iter().filter(|k| v.roster.contains(k)).count() > 1;
            }
        }
        let mut facts: Vec<Room> = rooms.iter().map(|r| r.facts.clone()).collect();
        let choice = one_chat::choose(&facts);
        // Not every reading asks for it, and a line is said when it changes.
        facts.iter_mut().for_each(|r| r.gives_way = false);
        self.say_choice(other, &choice, &facts);
        Ok(Pair { other: other.to_owned(), choice, rooms, undecided, unproven })
    }

    async fn pair_room_read(&self, owner: &str, group: &str, undecided: &mut bool, weigh: bool) -> Result<PairRoom, Refusal> {
        let voices = self.voices().await?;
        let mut facts = Room {
            id: group.to_owned(),
            founded_at_ms: None,
            founding: String::new(),
            mine: false,
            theirs: false,
            own_device_says_both: false,
            gives_way: false,
            locked: false,
        };
        // A room left on this device is nothing here, whatever its rows say
        // and whatever another device said before.
        if self.left_here(group, owner).await {
            return Ok(PairRoom { facts, view: None });
        }
        let voice = voices.get(group).await.map_err(store)?.filter(|v| v.person == owner);
        let view = match self.view(group).await {
            Ok(v) => v,
            Err(r) => {
                tracing::debug!(refusal = %r, room = %short(group), "one chat: a room of two does not read yet");
                *undecided = true;
                None
            }
        };
        if let Some(v) = &view {
            facts.founded_at_ms = (v.asserted_at_ms != 0).then_some(v.asserted_at_ms);
            facts.founding = v.founding.hex();
            let me = match (&voice, v.private) {
                (_, false) => Some(owner.to_owned()),
                (Some(k), true) => Some(k.iss().await.map_err(store)?),
                (None, true) => None,
            };
            facts.mine = me.as_ref().is_some_and(|k| v.roster.contains(k));
            facts.theirs = facts.mine && v.roster.iter().any(|k| Some(k) != me.as_ref());
            // Founded by THIS device: its own key is the voice's first one (a
            // later device's key is a further key of the voice).
            let here = voice.as_ref().is_some_and(|k| k.of_voice.is_none()) && me.as_ref().is_some_and(|k| v.founders.contains(k));
            facts.gives_way = weigh && here && facts.mine && !facts.theirs && !self.an_invitation_of_ours_stands(group).await?;
            facts.locked = v.private && self.is_locked(v).await;
        }
        if facts.mine && facts.theirs {
            // The rows are here: no word is needed any more. Read before it is
            // deleted: this runs for every chat with every look at the list.
            if matches!(voices.word(group).await, Ok(Some(_))) {
                voices.drop_word(group).await;
            }
        } else if let Some(w) = voices.word(group).await.map_err(store)? {
            facts.own_device_says_both = match w.both {
                Some(b) => b,
                None => now_ms().saturating_sub(w.at_ms) < WORD_WITHOUT_BOTH_STANDS_MS,
            };
        }
        Ok(PairRoom { facts, view })
    }

    /// Whether an invitation this node signed into `group` may still be
    /// answered. One that cannot be told counts as standing.
    ///
    /// AN INVITATION SOMEBODY CAME BY IS OVER, though its row reads as open for
    /// its seven days: it names the person, and what is accepted is a second
    /// proposal, of the room key they come with. So one signed before the
    /// member list last changed was used. (2026-12-23: he left, she sat on
    /// alone in the room she had founded, and his next invitation was never
    /// accepted because her first one still "stood".)
    async fn an_invitation_of_ours_stands(&self, group: &str) -> Result<bool, Refusal> {
        let changed_ms = self.members_changed_ms(group).await;
        for (row, p) in self.voices().await?.proposals().await.map_err(store)? {
            if p.room == group && !p.was_used(changed_ms) && self.standing_of(&row).await != Standing::Dead {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// When the member list of `group` last changed.
    async fn members_changed_ms(&self, group: &str) -> Option<u64> {
        let gid = seats::group_id32(group)?;
        let h = seats::roster_heads(self.engine.federation_directory().as_ref(), &gid).await.ok()?;
        u64::try_from(h.latest_change?.1).ok()
    }

    /// Whether the invitation of `proposal` into a room of two was used:
    /// somebody came by it. It is not sent again to a new device of theirs: a
    /// person who started over would be led back into the room their former key
    /// sits in, where nobody can count them in any more (2026-12-23).
    pub(super) async fn used_pair_invitation(&self, proposal: &str) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        let Ok(Some(p)) = voices.proposal(proposal).await else { return false };
        if !matches!(voices.pair_with(&p.room).await, Ok(Some(_))) {
            return false;
        }
        let changed = self.members_changed_ms(&p.room).await;
        p.was_used(changed)
    }

    fn say_choice(&self, other: &str, choice: &Choice, facts: &[Room]) {
        if facts.len() < 2 && !matches!(choice, Choice::Chat { write: None, .. }) {
            return; // One room and nothing to choose: not worth a line.
        }
        let line = match choice {
            Choice::Chat { id, write } if write.as_deref() == Some(id) => format!("{} is the chat", short(id)),
            Choice::Chat { id, write: Some(w) } => format!("{} is the chat, its rows are on their way; {} is written into until then", short(id), short(w)),
            Choice::Chat { id, write: None } => format!("{} is the chat by another device's word; its rows are on their way", short(id)),
            Choice::Half { id } => format!("no room holds both yet; {} waits for them", short(id)),
            Choice::None => "there is no chat".to_owned(),
        };
        let line = format!("{line}: {}", one_chat::said(facts));
        let key = (self.data_dir.clone(), other.to_owned());
        let mut said = said_before().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if said.get(&key) != Some(&line) {
            tracing::info!("one chat with {}: {line}", short(other));
            said.insert(key, line);
        }
    }

    // ─── Writing the one fact ───────────────────────────────────────────────

    /// `group` is a room of two with `other`: proven here.
    ///
    /// # Errors
    /// The sealed store.
    pub(crate) async fn note_pair_room(&self, group: &str, other: &str) -> Result<(), Refusal> {
        self.voices().await?.note_pair_room(group, other).await.map(|_| ()).map_err(store)
    }

    /// Another device of this person names a room of two it sits in, and says
    /// whether both do (`None`: a device before 0.7.8, which does not say).
    pub(crate) async fn take_word_of_own_device(&self, other: &str, group: &str, both: Option<bool>) {
        let Ok(voices) = self.voices().await else { return };
        let new = match voices.note_pair_room(group, other).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, room = %short(group), "one chat: a room of two named by the person's other device was not recorded");
                return;
            }
        };
        let before = voices.word(group).await.ok().flatten();
        // Said again unchanged: its time stays the first one's.
        if before.is_some_and(|w| w.both == both) || (!new && before.is_none() && both.is_none()) {
            return;
        }
        if let Err(e) = voices.put_word(group, Word { both, at_ms: now_ms() }).await {
            tracing::warn!(error = %e, room = %short(group), "one chat: the other device's word about a room is not kept");
        }
    }

    /// Run once when the rooms start.
    pub(crate) async fn forget_old_pair_notes(&self) {
        let Ok(voices) = self.voices().await else { return };
        match voices.forget_old_notes().await {
            Ok(0) => {}
            Ok(n) => tracing::info!(notes = n, "one chat: what was remembered about which room is the chat is forgotten; it is read from the rows from now on"),
            Err(e) => tracing::warn!(error = %e, "one chat: the old notes are not gone yet; they are not read any more"),
        }
    }

    // ─── Invitations ────────────────────────────────────────────────────────

    async fn standing_of(&self, proposal_hex: &str) -> Standing {
        let Ok(id) = h32(proposal_hex) else { return Standing::NotYet };
        match self.engine.proposal_reading(&RowId(id)).await {
            // FIRST: a proposal that is not held reads as open, with itself
            // among what it waits on (Persist's own warning).
            Ok(p) if !p.waiting.is_empty() => Standing::NotYet,
            Ok(p) if p.state == ProposalState::Open => Standing::Yes,
            Ok(_) => Standing::Dead,
            Err(_) => Standing::NotYet,
        }
    }

    /// Whether `inv` may still be answered.
    pub(crate) async fn standing(&self, inv: &Invitation) -> Standing {
        self.standing_of(&inv.proposal_row).await
    }

    /// Take the invitations that are over off this device: not listed, not
    /// accepted, not passed on, and not fetched from an own device again.
    pub(crate) async fn drop_dead_invitations(&self) -> usize {
        let Ok(held) = self.invitations().await else { return 0 };
        let mut gone = 0;
        for inv in held {
            if self.standing(&inv).await == Standing::Dead {
                self.drop_invitation(&inv, "it is over").await;
                gone += 1;
            }
        }
        gone
    }

    async fn drop_invitation(&self, inv: &Invitation, why: &str) {
        let Ok(voices) = self.voices().await else { return };
        // Known as dealt with, or every pass would fetch it again from the
        // person's other device.
        // WHICH one is said as well: a new invitation into the same room, after
        // this one ran out, is a new ask and is held (`leave::invitation_held`).
        let _ = voices.put_answered_proposal(&inv.room, &inv.proposal_row).await;
        let _ = voices.set_flag(&format!("inv_done/{}", inv.room)).await;
        if let Err(e) = voices.drop_invite(&inv.room).await {
            tracing::debug!(error = %e, room = %short(&inv.room), "one chat: an invitation is not dropped");
            return;
        }
        let _ = voices.kv.delete(format!("invite_pt/{}", inv.room).as_bytes()).await;
        tracing::info!(target: requests::LOG_TARGET, "the invitation into room {} is dropped: {why}", short(&inv.room));
    }

    /// When the rooms both sit in last came to hold both, the latest of them.
    async fn sat_together_at(&self, pair: &Pair) -> Option<u64> {
        let dir = self.engine.federation_directory();
        let mut latest = None;
        for r in pair.rooms.iter().filter(|r| r.facts.both()) {
            let gid = seats::group_id32(&r.facts.id)?;
            let at = seats::roster_heads(dir.as_ref(), &gid).await.ok()?.latest_change?.1;
            latest = latest.max(Some(u64::try_from(at).ok()?));
        }
        latest
    }

    /// What to do with an invitation of `pair.other` into a room of two that
    /// stands and is proven.
    pub(crate) async fn may_accept(&self, pair: &Pair, inv: &Invitation) -> Accept {
        let facts: Vec<Room> = pair.rooms.iter().map(|r| r.facts.clone()).collect();
        one_chat::may_accept(&inv.room, founded_at_of(inv), self.sat_together_at(pair).await, &facts)
    }

    /// An invitation of `other`'s that is to be accepted now, over the rule; one
    /// that is over, or lost a race, is dropped on the way.
    pub(crate) async fn acceptable_invitation(&self, owner: &str, other: &str) -> Result<super::Theirs, Refusal> {
        use super::{InviterProof, Theirs};
        let pair = self.pair_weighed(owner, other).await?;
        if pair.unproven.is_some() {
            return Ok(Theirs::Waits);
        }
        let mut waits = false;
        for inv in self.invitations().await? {
            if inv.pair_with.as_deref() != Some(other) {
                continue;
            }
            // Its room is one this person sits in already, by a yes of theirs on
            // this device or another one.
            if let Some(r) = pair.rooms.iter().find(|r| r.facts.id == inv.room) {
                if r.facts.usable() {
                    self.drop_invitation(&inv, "this person sits in its room").await;
                    continue;
                }
                if r.facts.own_device_says_both {
                    continue;
                }
            }
            match self.standing(&inv).await {
                Standing::Yes => {}
                Standing::Dead => {
                    self.drop_invitation(&inv, "it is over").await;
                    continue;
                }
                Standing::NotYet => {
                    waits = true;
                    continue;
                }
            }
            match self.may_accept(&pair, &inv).await {
                Accept::Yes => {}
                Accept::OursIsKept => {
                    tracing::debug!(room = %short(&inv.room), rooms = %one_chat::said(&pair.rooms.iter().map(|r| r.facts.clone()).collect::<Vec<_>>()),
                        "one chat: their invitation is not accepted, this person's own room is kept");
                    continue;
                }
                Accept::LostTheRace => {
                    self.drop_invitation(&inv, "both sat in another room already when its room was founded").await;
                    continue;
                }
                Accept::NotYet => {
                    waits = true;
                    continue;
                }
            }
            match self.inviter_proven(&inv).await {
                InviterProof::Proven => return Ok(Theirs::Proven(Box::new(inv))),
                InviterProof::Waiting(why) => {
                    tracing::debug!(room = %short(&inv.room), why, "one chat: their invitation waits for its proof");
                    waits = true;
                }
                InviterProof::Unproven(why) => {
                    tracing::debug!(room = %short(&inv.room), why, "one chat: their invitation is not proven to be theirs");
                }
            }
        }
        Ok(if waits { Theirs::Waits } else { Theirs::None })
    }

    /// Two people who both open the chat before either's invitation arrives, and
    /// one who comes back after starting over: the other's invitation is
    /// accepted by itself where the rule says so and this person HAS a room with
    /// them already (they said yes to a chat with that person before). Without
    /// one it waits in the list, for the person. Run after mail arrives and by
    /// the write routes; it needs the person's pen.
    pub async fn settle_pair_races(&self, owner: &str, w: &Writer) {
        self.settle_accepted_pairs(owner).await;
        crate::connect_requests::end_where_a_chat_is(self, owner).await;
        self.say_again_what_nobody_heard(owner, w).await;
        let Ok(held) = self.invitations().await else { return };
        let mut asked = std::collections::BTreeSet::new();
        for other in held.iter().filter_map(|i| i.pair_with.clone()) {
            if !asked.insert(other.clone()) {
                continue;
            }
            match self.pair(owner, &other).await {
                Ok(p) if p.id().is_some() => {}
                _ => continue,
            }
            // Another device of the person may have said yes already, and has
            // not been heard since this one came up: it is asked first. (Agent,
            // 2026-12-24: the yes left 32 ms before the other device's word.)
            if self.catching_up_with(owner, &other).await.is_some() {
                continue;
            }
            let Ok(super::Theirs::Proven(inv)) = self.acceptable_invitation(owner, &other).await else { continue };
            match self.accept_proven(w, &inv).await {
                Ok(_) => {
                    if let Err(e) = self.note_pair_room(&inv.room, &other).await {
                        tracing::warn!(refusal = %e, "one chat: the accepted room is not noted");
                    }
                    tracing::info!("one chat with {}: their invitation into room {} is accepted", short(&other), short(&inv.room));
                }
                Err(r) => tracing::info!(refusal = %r, "one chat: their invitation is not accepted yet"),
            }
        }
    }

    // ─── What was written into a room nobody came into ──────────────────────

    /// **A message written while waiting is not lost.** Two people begin a chat
    /// at about the same time, each writes into the room they founded, and one
    /// of the two rooms becomes the chat. What was written into the other one
    /// was read by nobody, and its writer saw it as sent (up to 0.7.7 it was
    /// gone for both). It is said again in the chat, by the device that founded
    /// the room, and taken back where nobody heard it.
    ///
    /// Only a room whose member list never changed: where somebody else sat
    /// once, what was written was heard.
    async fn say_again_what_nobody_heard(&self, owner: &str, w: &Writer) {
        let Ok(voices) = self.voices().await else { return };
        // Only a person there is more than one room with: this runs with every
        // mail pass.
        let Ok(kept) = voices.pair_rooms().await else { return };
        let mut rooms_with: BTreeMap<&str, usize> = BTreeMap::new();
        for other in kept.values() {
            *rooms_with.entry(other.as_str()).or_default() += 1;
        }
        for other in rooms_with.into_iter().filter(|(_, n)| *n > 1).map(|(o, _)| o) {
            let Ok(pair) = self.pair(owner, other).await else { continue };
            let Choice::Chat { write: Some(chat), .. } = &pair.choice else { continue };
            let Some(to) = pair.view_of(chat) else { continue };
            for from in pair.rooms.iter().filter(|r| r.facts.mine && !r.facts.theirs && r.facts.id != *chat) {
                let Some(room) = from.view.as_ref().filter(|v| v.private) else { continue };
                // The device that founded it speaks: its key is the voice's first.
                let here = matches!(voices.get(&room.group).await, Ok(Some(v)) if v.person == owner && v.of_voice.is_none());
                if !here || self.somebody_came(&room.group).await {
                    continue;
                }
                let Ok(said) = self.messages(room, owner).await else { continue };
                for m in said.iter().filter(|m| m.mine && m.status == "live" && m.dimension == super::CHAT_DIMENSION) {
                    let Some(inner) = m.inner.as_ref() else { continue };
                    if !matches!(super::text_of(inner, "t").as_deref(), Some("text" | "file")) {
                        continue;
                    }
                    let flag = format!("said_again/{}", super::row_hex(&m.original));
                    let again = matches!(voices.kv.get(flag.as_bytes()).await, Ok(Some(_)));
                    if !again {
                        if let Err(e) = self.send(to, w, inner, None).await {
                            tracing::info!(refusal = %e, room = %short(chat), "one chat: a message nobody heard is not said again yet");
                            break;
                        }
                        // Before it is taken back: a stop in between must not
                        // say it twice.
                        let _ = voices.kv.put(flag.as_bytes(), b"1").await;
                        tracing::info!("one chat with {}: a message written into room {} before they came is said again in {}", short(&pair.other), short(&room.group), short(chat));
                    }
                    if let Err(e) = self.retract(room, w, &m.id, false).await {
                        tracing::info!(refusal = %e, room = %short(&room.group), "one chat: a message said again is not taken back where nobody heard it yet");
                    }
                }
            }
        }
    }

    /// Whether the member list of `group` ever changed. Unreadable: it may have.
    async fn somebody_came(&self, group: &str) -> bool {
        let Some(gid) = seats::group_id32(group) else { return true };
        let dir = self.engine.federation_directory();
        seats::roster_heads(dir.as_ref(), &gid).await.map_or(true, |h| h.latest_change.is_some())
    }

    // ─── A key that was never let in ────────────────────────────────────────

    /// **A key this device made for `room` by saying yes itself, and that was
    /// never let in, gives way to a further key of the person's voice there.**
    /// Another device of theirs sits in the room under `voice`. Up to 0.7.7 two
    /// devices could each answer an invitation; the one that lost kept its key,
    /// counted as holding one, and was never seated: it knew of the room, and
    /// what was written there never reached it (Agent, 2026-12-24).
    ///
    /// Answers whether the key was given up; `None`: it may be soon. A yes of
    /// the last half minute changes nothing, its seat may be on its way: asked
    /// again shortly. A room that does not read changes nothing either.
    pub(crate) async fn give_up_a_key_never_let_in(&self, person: &str, room: &str, voice: &str) -> Option<bool> {
        // Well inside the quick looks that follow (six, ten seconds apart): at
        // sixty seconds the last of them came a moment too early, and the next
        // one was five minutes away.
        const ITS_TIME_MS: u64 = 30_000;
        let Ok(voices) = self.voices().await else { return Some(false) };
        let Ok(Some(v)) = voices.get(room).await else { return Some(false) };
        if v.person != person || v.of_voice.is_some() {
            return Some(false);
        }
        let Ok(own) = v.writer().await.map(|w| w.pen.iss) else { return Some(false) };
        if own == voice || !matches!(self.view(room).await, Ok(Some(r)) if !r.roster.contains(&own)) {
            return Some(false);
        }
        if matches!(voices.accepted_at(room).await, Ok(Some(at)) if now_ms().saturating_sub(at) < ITS_TIME_MS) {
            return None;
        }
        let Ok(kept) = serde_json::to_vec(&v) else { return Some(false) };
        // Kept beside the keys that left, never thrown away.
        if voices.kv.put(format!("left-voice/{room}/{own}").as_bytes(), &kept).await.is_err()
            || voices.kv.delete(format!("voice/{room}").as_bytes()).await.is_err()
        {
            return Some(false);
        }
        for k in ["inroom", "answered", "accepted", "accepted_at"] {
            let _ = voices.kv.delete(format!("{k}/{room}").as_bytes()).await;
        }
        tracing::info!(room = %short(room), "one chat: this device's own key for a room was never let in; it takes a further key of the person's voice there");
        Some(true)
    }

    /// **A key this device took in `room`, and the room does not read here.** The
    /// key is made and kept here, but its statements never all reached the other
    /// device: the program was stopped while it took it, or a message was lost.
    /// Nobody sends this one the room's rows then, and it never learns that
    /// anything is missing (Agent, 2026-12-24: stopped for an update 300 ms into
    /// it; and once more, when the repair's own last message was lost). So the
    /// taking is run again with the same key until the room reads here.
    ///
    /// `true` when it is due: at once after a start, then every
    /// [`TAKE_AGAIN_MS`], [`TAKE_AGAIN_TIMES`] times in a run of the program.
    pub(crate) async fn a_key_was_half_taken(&self, person: &str, room: &str) -> bool {
        self.never_read_with_a_key(person, room).await
            && match taken_keys().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&(self.data_dir.clone(), room.to_owned())) {
                None => true,
                Some((times, last)) => *times < TAKE_AGAIN_TIMES && now_ms().saturating_sub(*last) >= TAKE_AGAIN_MS,
            }
    }

    /// This device takes a key in `room` now, or takes it again.
    pub(crate) fn note_key_taken(&self, room: &str) {
        let mut taken = taken_keys().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let t = taken.entry((self.data_dir.clone(), room.to_owned())).or_insert((0, 0));
        *t = (t.0.saturating_add(1), now_ms());
    }

    /// Some room this device took a key in still does not read here, and it is
    /// not tried out yet.
    pub(crate) async fn a_key_waits_for_its_room(&self, person: &str) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        let Ok(all) = voices.all().await else { return false };
        for v in all.iter().filter(|v| v.person == person && v.of_voice.is_some() && !v.group.is_empty()) {
            let times = taken_keys()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&(self.data_dir.clone(), v.group.clone()))
                .map_or(0, |t| t.0);
            if times < TAKE_AGAIN_TIMES && self.never_read_with_a_key(person, &v.group).await {
                return true;
            }
        }
        false
    }

    /// A further key of the person's voice is held for `room`, and the room does
    /// not read here at all: not even its founding is held.
    async fn never_read_with_a_key(&self, person: &str, room: &str) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        matches!(voices.get(room).await, Ok(Some(v)) if v.person == person && v.of_voice.is_some())
            && matches!(self.view(room).await, Ok(None))
    }

    // ─── Who is behind a room key ───────────────────────────────────────────

    /// Read, from the rows held here, the person behind each voice of `room`
    /// this device does not know yet, so that a ring, a member list or a chat
    /// names them ([`Self::person_behind`]).
    ///
    /// Answers what the ones it could not read wait for: the voice (its in-room
    /// owner binding is not here) or the nodes a held binding names (their
    /// owner does not read yet). This person's own voice waits for nothing.
    pub(crate) async fn know_the_people_in(&self, room: &str) -> BTreeSet<String> {
        let mut waits = BTreeSet::new();
        let Ok(Some(v)) = self.view(room).await else { return waits };
        if !v.private {
            return waits;
        }
        let own = match self.voices().await {
            Ok(vs) => match vs.get(room).await {
                Ok(Some(mine)) => mine.iss().await.ok(),
                _ => None,
            },
            Err(_) => None,
        };
        // A room this device has no voice in is not read for its people: it
        // could wait for ever.
        let Some(own) = own else { return waits };
        for voice in v.roster.iter().filter(|k| **k != own && self.person_behind(room, k).is_none()) {
            match self.person_by_held_binding(room, voice).await {
                Ok(person) => {
                    self.held_people
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert((room.to_owned(), voice.clone()), person);
                }
                Err(nodes) if nodes.is_empty() => {
                    waits.insert(voice.clone());
                }
                Err(nodes) => waits.extend(nodes),
            }
        }
        waits
    }

    // ─── A device that joined the person's others ───────────────────────────

    /// The person's other nodes, by the rows held here.
    async fn own_other_nodes(&self, person: &str) -> Vec<String> {
        let dir = self.engine.federation_directory();
        let me = crate::node_key::this_node_id(&self.engine).await.unwrap_or_default();
        let mut nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), person).await.unwrap_or_default();
        nodes.retain(|n| *n != me);
        nodes
    }

    /// Whether a link to another device of `person` stands now. A server they
    /// own is none: it can name no chat.
    pub(crate) async fn own_device_in_reach(&self, person: &str) -> bool {
        let linked = self.linked_nodes();
        self.own_other_devices(person).await.iter().any(|n| linked.contains(n))
    }

    /// What `node`, one of the person's own, answered: that it is a server
    /// which takes part in no room (`server`), or a device of theirs.
    pub(crate) fn note_own_server(&self, node: &str, server: bool) {
        let mut servers = own_servers().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if server {
            servers.insert(node.to_owned());
        } else {
            servers.remove(node);
        }
    }

    /// This node is becoming one of `person`'s devices: said BEFORE it is, so
    /// that no moment is left in which a contact is listed here and "there is
    /// no chat with them" is taken for known. (0.7.7: a tap 0.1 s after the
    /// contact appeared founded a second room, every time.)
    pub(crate) async fn catch_up_began(&self, person: &str) {
        let Ok(v) = self.voices().await else { return };
        let _ = v.kv.delete(format!("own_rooms_heard/{person}").as_bytes()).await;
        let _ = v.kv.put(format!("catching_up/{person}").as_bytes(), now_ms().to_string().as_bytes()).await;
    }

    /// THIS device let another one of `person` join: it is the older one and
    /// waits for nobody's chats, unless it is itself still waiting for them.
    pub(crate) async fn lets_another_join(&self, person: &str) {
        // A device that joins now has no chat this one does not know.
        self.own_named_ms.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
        let Ok(v) = self.voices().await else { return };
        if matches!(v.kv.get(format!("catching_up/{person}").as_bytes()).await, Ok(None)) {
            let _ = v.kv.put(format!("own_rooms_heard/{person}").as_bytes(), b"1").await;
        }
    }

    /// Another device named the person's rooms, or the person decided to go on
    /// without it.
    pub(crate) async fn catch_up_ended(&self, person: &str) {
        self.own_named_ms.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
        let Ok(v) = self.voices().await else { return };
        // The first word after a join: since when that was, for the list of people.
        if let Ok(Some(since)) = v.kv.get(format!("catching_up/{person}").as_bytes()).await {
            let _ = v.kv.put(format!("joined_at/{person}").as_bytes(), &since).await;
        }
        let _ = v.kv.put(format!("own_rooms_heard/{person}").as_bytes(), b"1").await;
        let _ = v.kv.delete(format!("catching_up/{person}").as_bytes()).await;
    }

    /// Whether "there is no chat with `other`" is known on this device. `Some`:
    /// it is not, since then; and whether rows still come.
    ///
    /// Besides a device that has just joined ([`Self::catching_up`]): one that
    /// was switched off or away has missed what the person did on the others,
    /// and a contact that came from another device may have come with a chat.
    /// Until that device has named its rooms again nothing is founded, for
    /// [`ASK_FIRST_MS`] at most (Agent, 2026-12-24: a second device came back,
    /// learned of a contact while the first was silent, and founded a second
    /// room at the tap).
    pub(crate) async fn catching_up_with(&self, person: &str, other: &str) -> Option<(u64, bool)> {
        if let Some(c) = self.catching_up(person).await {
            return Some(c);
        }
        let named = self.own_named_ms.load(std::sync::atomic::Ordering::Relaxed);
        let mut since = self.up_since_ms.max(crate::node_lifecycle::back_since_ms());
        if let Some(s) = self.contact_source(person, other).await {
            if s.how == super::ContactHow::OtherDevice {
                since = since.max(s.at_ms);
            }
        }
        let waited = now_ms().saturating_sub(since);
        if named >= since || waited > LINKED_AT_MOST_MS {
            return None;
        }
        let others = self.own_other_devices(person).await;
        if others.is_empty() {
            return None;
        }
        // One that is linked now is about to say so, however long it was away.
        if waited > ASK_FIRST_MS && !others.iter().any(|n| self.linked_nodes().contains(n)) {
            return None;
        }
        self.ask_own_devices_now();
        Some((since, true))
    }

    /// The person's other nodes but the servers among them.
    pub(super) async fn own_other_devices(&self, person: &str) -> Vec<String> {
        let mut others = self.own_other_nodes(person).await;
        let servers = own_servers().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        others.retain(|n| !servers.contains(n));
        others
    }

    /// Another device of the person has not named its rooms since this one came
    /// up: it is asked again soon, not at the five-minute timer. (Agent,
    /// 2026-12-24: the phone opened while the laptop slept; the laptop came three
    /// minutes later, and the phone knew nothing for five more.)
    pub(crate) async fn own_devices_owe_their_rooms(&self, person: &str) -> bool {
        let named = self.own_named_ms.load(std::sync::atomic::Ordering::Relaxed);
        let since = self.up_since_ms.max(crate::node_lifecycle::back_since_ms());
        named < since && !self.own_other_devices(person).await.is_empty()
    }

    /// Ask the person's other devices for their rooms now, not at the timer.
    pub(crate) fn ask_own_devices_now(&self) {
        self.ask_own_devices.notify_one();
    }

    /// Since when this device is getting `person`'s chats from another one of
    /// theirs, and whether rows still come. `None`: it is not: another device
    /// has named them, or there is none, or it has gone on for an hour (a lost
    /// laptop never answers).
    pub(crate) async fn catching_up(&self, person: &str) -> Option<(u64, bool)> {
        let v = self.voices().await.ok()?;
        if v.kv.get(format!("own_rooms_heard/{person}").as_bytes()).await.ok()?.is_some() {
            return None;
        }
        let kept = v.kv.get(format!("catching_up/{person}").as_bytes()).await.ok()?;
        let since: u64 = match kept.and_then(|b| String::from_utf8(b).ok()?.parse().ok()) {
            Some(s) => s,
            // Not begun by a join: a device that started over finds its
            // person's other devices by the rows that come back.
            None if self.own_other_nodes(person).await.is_empty() => return None,
            None => {
                let now = now_ms();
                let _ = v.kv.put(format!("catching_up/{person}").as_bytes(), now.to_string().as_bytes()).await;
                now
            }
        };
        if now_ms().saturating_sub(since) > CATCHING_UP_AT_MOST_MS {
            self.catch_up_ended(person).await;
            return None;
        }
        static SEEN: OnceLock<Mutex<(Option<String>, u64)>> = OnceLock::new();
        let generation = self.engine.federation_directory().edition2_generation().await.ok().flatten().map(|g| format!("{g:?}"));
        let mut seen = SEEN.get_or_init(|| Mutex::new((None, now_ms()))).lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.0 != generation {
            *seen = (generation, now_ms());
        }
        Some((since, now_ms().saturating_sub(seen.1) < STILL_RECEIVING_MS))
    }

    /// [`Self::catching_up`], for a list: also while a chat that another device of
    /// the person named does not read here yet. The first word of that device ended
    /// the wait, and where it went silent right after it the lists came empty and
    /// said nothing, so the app read "No chats yet" (Client, 2026-12-24: 2 of 4
    /// rounds), while a press on the contact answered `getting_chats`.
    ///
    /// `shown` is what the list shows. A chat that was named and is not in the list of
    /// chats is on its way. In the list of people, in the first minutes after this
    /// device joined, so is somebody a chat is known with: the chat's rows and the
    /// contact's come apart.
    pub(crate) async fn list_catching_up(&self, person: &str, shown: Listed<'_>) -> Option<(u64, bool)> {
        if let Some(c) = self.catching_up(person).await {
            return Some(c);
        }
        let voices = self.voices().await.ok()?;
        for (group, w) in voices.words().await.ok()?.into_iter().filter(|(_, w)| on_its_way(w, now_ms())) {
            let missing = match shown {
                Listed::Rooms(rooms) => !rooms.contains(&group),
                Listed::People(_) => matches!(self.view(&group).await, Ok(None)),
            };
            if missing && !matches!(voices.left(&group).await, Ok(Some(_))) {
                return Some((w.at_ms, true));
            }
        }
        let Listed::People(shown) = shown else { return None };
        let joined: u64 = String::from_utf8(voices.kv.get(format!("joined_at/{person}").as_bytes()).await.ok()??).ok()?.parse().ok()?;
        if now_ms().saturating_sub(joined) > PERSON_COMES_WITHIN_MS {
            return None;
        }
        for (group, other) in voices.pair_rooms().await.ok()?.iter() {
            if !shown.contains(other) && !matches!(voices.left(group).await, Ok(Some(_))) {
                return Some((joined, true));
            }
        }
        None
    }

    /// The room a call route is about when it is asked for `group`: for a chat
    /// with a person the room of theirs a call is joined, rings or runs in, else
    /// the chat's own. A call that rang under one of the ids is joined, left and
    /// declined under any.
    pub(crate) async fn call_room(&self, group: &str) -> String {
        let owner = match self.voices().await {
            Ok(v) => v.get(group).await.ok().flatten().map(|v| v.person),
            Err(_) => None,
        };
        let Some(owner) = owner else { return group.to_owned() };
        let Ok(Some(pair)) = self.pair_of(&owner, group).await else { return group.to_owned() };
        let rooms = pair.readable();
        let calls = self.calls();
        if let Some(r) = rooms.iter().find(|r| calls.current(&r.group).is_some()) {
            return r.group.clone();
        }
        let ringing = calls.ringing_rooms();
        if let Some(r) = rooms.iter().find(|r| ringing.contains(&r.group)) {
            return r.group.clone();
        }
        for r in &rooms {
            if !calls.call_summary(r).await.is_null() {
                return r.group.clone();
            }
        }
        pair.write_room().map_or_else(|| group.to_owned(), |r| r.group.clone())
    }

    /// The id `group` is shown under: the one chat's, for a room of two.
    pub(crate) async fn shown_as(&self, group: &str) -> String {
        let owner = match self.voices().await {
            Ok(v) => v.get(group).await.ok().flatten().map(|v| v.person),
            Err(_) => None,
        };
        match owner {
            Some(o) => match self.pair_of(&o, group).await {
                Ok(Some(p)) => p.write_room().map_or_else(|| group.to_owned(), |r| r.group.clone()),
                _ => group.to_owned(),
            },
            None => group.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list says that chats are coming only while a device said so lately: a
    /// laptop that never comes back does not keep it saying so.
    #[test]
    fn a_named_chat_is_on_its_way_for_an_hour() {
        let w = |both, at_ms| Word { both, at_ms };
        assert!(on_its_way(&w(Some(true), 1_000), 1_000 + CATCHING_UP_AT_MOST_MS));
        assert!(!on_its_way(&w(Some(true), 1_000), 1_001 + CATCHING_UP_AT_MOST_MS));
        assert!(!on_its_way(&w(Some(false), 1_000), 1_000), "only one of the two sits there: nothing comes");
        assert!(!on_its_way(&w(None, 1_000), 1_000), "a device before 0.7.8 does not say");
        assert!(on_its_way(&w(Some(true), 2_000), 1_000), "a clock set back");
    }
}
