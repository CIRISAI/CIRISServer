//! 0.7.7: a person can ALWAYS leave a room (CIRISServer#1071).
//!
//! The owner, 2026-12-21: "make sure the user can always leave a room, that
//! is the only reason it is safe without the full moderation/block features
//! active". Leaving is the one protection a person has in a private room until
//! block and moderation are back (#1035), so a leave never fails for a reason
//! the person cannot fix.
//!
//! A leave takes effect on this device AT ONCE, whatever else happens: a mark
//! in the sealed store (`left/{room}`) takes the room out of the person's list
//! ([`RoomsHost::rooms_of`]), out of every pass that reads, claims, grants or
//! seats for the room's key here (`Voices::all` leaves it out), and answers
//! the room's routes `community.left`. The pair the room was is forgotten, the
//! call this device is in there ends, and the seat still being confirmed is
//! dropped (its key accepts no proposal, `on_propose`).
//!
//! The resignation (persist's `resign`; CC 3.1.3.2 "Leaving is the member's
//! own `membership:resignation`", never refused for leaving the group empty)
//! is signed at once when it can be. In a private room it is signed by the
//! person's room key, which this node holds, so no person key has to be open.
//! When it cannot be signed yet (the room's rows still arriving here, its
//! member list undecided, the key not seated yet, a public room's person key
//! not open), it is OWED: the mail pass signs it as soon as it can
//! ([`RoomsHost::finish_leaves`]), and the person is told the room is left on
//! this device and will be left everywhere when the device can reach the room.
//!
//! Coming back is a NEW invitation, accepted (CC 3.1.3.2: "A room key is not
//! seated again ... The person returns only under a new room key, by a new
//! admission"): [`RoomsHost::rejoin_after_leave`] retires the key that left
//! before the acceptance mints a new one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{anyhow, Result};

use super::{
    first_statement, identity_ref, identity_ref_thumbprint, now_ms, row_hex, row_of_hex, rows, seats, store, text_of,
    Invitation, Refusal, RoomView, RoomsHost, RowId, Voice, Voices, Writer, PROPOSAL_TTL_MS, RESIGNATION_DIMENSION,
};
use ciris_verify_core::cde::{self, Value};

/// How long a new leave is left to the route that made it before the mail
/// pass tries its owed resignation.
const FRESH_LEAVE_MS: u64 = 30_000;

/// How long a leave is sent again to the person's own other devices that do
/// not take it (off, or out of reach): 30 days.
const OWN_DEVICE_CARRY_MS: u64 = 30 * 24 * 3600 * 1000;

/// A room the person left on this device (`left/{room}` in the sealed store).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LeftRoom {
    /// The person who left.
    pub person: String,
    /// When (ms, this device's clock).
    pub at_ms: u64,
    /// The resignation row (hex), once signed here.
    #[serde(default)]
    pub resigned: Option<String>,
    /// Nothing more is owed: the resignation is signed, or the seat ended
    /// otherwise (another device's resignation, a removal, never seated).
    #[serde(default)]
    pub settled: bool,
    /// Why the resignation is not signed yet (the last try), while owed.
    #[serde(default)]
    pub waiting: Option<String>,
}

/// What a leave did ([`RoomsHost::leave_room`]): the route's answer.
#[derive(Clone, Debug)]
pub struct Leaving {
    /// `left` (the resignation is signed, or the seat had already ended),
    /// `left_here` (gone on this device; the resignation is owed),
    /// `declined` (an invitation not yet accepted was declined), or
    /// `invitation_dropped` (one dropped here; it ends by its own expiry).
    pub state: &'static str,
    /// The resignation row, when signed.
    pub row: Option<RowId>,
    /// Whether the others are told (the resignation or decline is signed).
    pub everywhere: bool,
    /// What is still waited on, for the log and the person.
    pub detail: String,
}

/// What signing an owed resignation came to.
enum Owed {
    /// Signed now.
    Signed(RowId),
    /// Nothing to sign: the seat ended otherwise, or never began.
    Nothing(&'static str),
}

/// Leaves this process holds that the sealed store did not take (it was not
/// readable): still gone from the person's list until a restart, so a store
/// failure never keeps a person in a room. Keyed by (data dir, room, person),
/// so two hosts in one process (the tests) never share one.
/// The roster each room had at this host's last write into it, by (data
/// dir, room): a write that finds a key gone since closes the room's keys for
/// the end first ([`RoomsHost::close_ends_before_write`]).
fn rosters_at_last_write() -> &'static Mutex<BTreeMap<(PathBuf, String), BTreeSet<String>>> {
    static R: std::sync::OnceLock<Mutex<BTreeMap<(PathBuf, String), BTreeSet<String>>>> = std::sync::OnceLock::new();
    R.get_or_init(Default::default)
}

fn unstored_leaves() -> &'static Mutex<BTreeSet<(PathBuf, String, String)>> {
    static L: std::sync::OnceLock<Mutex<BTreeSet<(PathBuf, String, String)>>> = std::sync::OnceLock::new();
    L.get_or_init(Default::default)
}

impl Voices {
    pub(super) async fn left(&self, group: &str) -> Result<Option<LeftRoom>> {
        let Some(v) = self.kv.get(format!("left/{group}").as_bytes()).await.map_err(|e| anyhow!("{e}"))? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&v)?))
    }

    pub(super) async fn put_left(&self, group: &str, l: &LeftRoom) -> Result<()> {
        self.kv
            .put(format!("left/{group}").as_bytes(), &serde_json::to_vec(l)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn drop_left(&self, group: &str) -> Result<()> {
        self.kv.delete(format!("left/{group}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    /// Every room left on this device, with its mark.
    async fn lefts(&self) -> Result<Vec<(String, LeftRoom)>> {
        let rows = self.kv.list(b"left/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, v)| {
                let g = String::from_utf8(k).ok()?.strip_prefix("left/")?.to_owned();
                Some((g, serde_json::from_slice(&v).ok()?))
            })
            .collect())
    }

    /// The rooms left on this device (`Voices::all` leaves their keys out).
    pub(super) async fn left_groups(&self) -> Result<BTreeSet<String>> {
        Ok(self.lefts().await?.into_iter().map(|(g, _)| g).collect())
    }

    /// The proposal (row id, hex) of the invitation to `room` this device
    /// last answered or yielded: a different one is a new invitation.
    pub(super) async fn answered_proposal(&self, room: &str) -> Result<Option<String>> {
        Ok(self
            .kv
            .get(format!("inv_answered/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }

    /// The inviter (the inviting voice) this person declined in `room` here.
    pub(super) async fn declined_inviter(&self, room: &str) -> Result<Option<String>> {
        Ok(self
            .kv
            .get(format!("inv_declined/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(|v| String::from_utf8_lossy(&v).into_owned()))
    }

    pub(super) async fn put_declined_inviter(&self, room: &str, inviter: &str) -> Result<()> {
        self.kv
            .put(format!("inv_declined/{room}").as_bytes(), inviter.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    pub(super) async fn put_answered_proposal(&self, room: &str, proposal_hex: &str) -> Result<()> {
        self.kv
            .put(format!("inv_answered/{room}").as_bytes(), proposal_hex.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

/// What this device holds about a room an invitation reaches it for
/// ([`invitation_held`]).
#[derive(Clone, Debug, Default)]
struct HeldAbout<'a> {
    /// It is an invitation to a chat of two.
    pair: bool,
    /// The inviter of this invitation is one this person declined in the room.
    declined_this_inviter: bool,
    /// The proposal (row id, hex) this device last answered or yielded.
    answered: Option<&'a str>,
    /// This invitation's proposal (row id, hex).
    proposal: &'a str,
    /// When this invitation's proposal was signed (ms, the inviter's clock).
    proposed_at: u64,
    /// When the person left the room on this device, if they did.
    left_at: Option<u64>,
    /// The person's room key here had its seat ended (another device's
    /// leave, a removal).
    ended: bool,
    /// An invitation to the room was answered or yielded here (`inv_done`).
    done: bool,
    /// A room key of the person's is held here for the room.
    key_held: bool,
    /// That key was never seated and no seat is on its way: the person said
    /// yes, and nothing came of it.
    never_seated: bool,
}

/// THE RULE for whether an invitation reaching this device is held (listed
/// in the person's inbox): one place (CIRISServer#1071; the lead's ruling,
/// 2026-12-22).
///
/// "The same proposal sent again" and "a new proposal" are told apart by the
/// `membership:proposal:v1` ROW ID alone. A redelivered envelope, or one
/// passed by the person's other device, carries the same signed proposal
/// statement, so the same row id. Every new ask is a new statement with its
/// own `asserted_at` and `expires_at`, so a new row id; `POST /v1/chat`'s
/// re-ask (the app repeats it every 15 s while it waits) mints a new
/// proposal each time.
///
/// - The same proposal is never held twice.
/// - A NEW proposal is held after a leave, after the person's seat ended
///   otherwise (another device's leave, a removal), and after an invitation
///   that was never answered and ran out.
/// - A key that was never seated is no seat (0.7.7): once a yes had its time
///   (`RoomsHost::seating`) and nothing came of it, a NEW proposal is held. Until
///   then it is not: the seat may be on its way.
/// - A NEW proposal is held after a no, too, in a group (0.7.9): CC 3.1.3.2,
///   "Asking again is a new proposal", and a person who asks too often can be
///   blocked (CIRISServer#1023).
/// - In a chat of two, a new proposal from an inviter this person DECLINED is
///   not held. Apps before 0.7.7 ask again by themselves every 15 s, so a no
///   would last for 15 s. From 0.7.7 on, a no ends the request at its sender.
fn invitation_held(h: &HeldAbout<'_>) -> bool {
    if h.pair && h.declined_this_inviter && h.left_at.is_none() && !h.ended {
        return false;
    }
    let new_ask = match h.answered {
        Some(p) => p != h.proposal,
        // Answered by a build before 0.7.7 (no proposal kept): a seat that
        // ended, or a proposal signed after the leave, is a new ask.
        None => h.ended || h.left_at.is_some_and(|at| h.proposed_at > at),
    };
    let live_seat = h.key_held && h.left_at.is_none() && !h.ended && !h.never_seated;
    !(h.done && !new_ask) && !live_seat
}

impl RoomsHost {
    /// [`invitation_held`] over what this device holds for `room`.
    ///
    /// # Errors
    /// The sealed store.
    #[allow(clippy::too_many_arguments)] // one caller, each a fact of the invitation
    pub(super) async fn invitation_is_held(
        &self,
        voices: &Voices,
        room: &str,
        person: &str,
        proposal: &str,
        inviter: &str,
        proposed_at: u64,
        pair: bool,
    ) -> Result<bool, Refusal> {
        let left = voices.left(room).await.map_err(store)?.filter(|l| l.person == person);
        let ended = left.is_none() && self.seat_ended_here(room, person).await;
        let answered = voices.answered_proposal(room).await.map_err(store)?;
        let declined = voices.declined_inviter(room).await.map_err(store)?;
        let key_held = voices.get(room).await.map_err(store)?.is_some();
        let h = HeldAbout {
            pair,
            declined_this_inviter: !inviter.is_empty() && declined.as_deref() == Some(inviter),
            answered: answered.as_deref(),
            proposal,
            proposed_at,
            left_at: left.map(|l| l.at_ms),
            ended,
            done: voices.flag(&format!("inv_done/{room}")).await.map_err(store)?,
            key_held,
            never_seated: key_held && self.was_never_seated(room, person).await,
        };
        let held = invitation_held(&h);
        if !held {
            tracing::info!(room, proposal, ?h, "rooms: an invitation is not held (answered here already, a live seat, or a declined inviter)");
        }
        Ok(held)
    }

    /// Whether `person`'s key held here for `group` is not in the room, with no
    /// seat on its way. Anything that does not read is a no: the key counts as
    /// seated.
    async fn was_never_seated(&self, group: &str, person: &str) -> bool {
        if !matches!(self.seating(group, person).await, Ok(false)) {
            return false;
        }
        let Some(key) = self.own_key_in(group, person).await else { return false };
        matches!(self.view(group).await, Ok(Some(r)) if !r.roster.contains(&key))
    }

    /// Whether `person` left `group` on this device (CIRISServer#1071).
    pub async fn left_here(&self, group: &str, person: &str) -> bool {
        if let Ok(voices) = self.voices().await {
            if let Ok(Some(l)) = voices.left(group).await {
                if l.person == person {
                    return true;
                }
            }
        }
        unstored_leaves()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(self.data_dir.clone(), group.to_owned(), person.to_owned()))
    }

    /// Whether this node holds a room key of `person` in `group` (a private
    /// room's resignation is signed by it: no person key need be open).
    pub async fn holds_room_key(&self, group: &str, person: &str) -> bool {
        match self.voices().await {
            Ok(v) => v.get(group).await.ok().flatten().is_some_and(|v| v.person == person),
            Err(_) => false,
        }
    }

    /// `person`'s own key in `group` as this node holds it (their room key
    /// in a private room), read even after a leave: a removal that names it
    /// is the person leaving.
    pub async fn own_key_in(&self, group: &str, person: &str) -> Option<String> {
        let v = self.voices().await.ok()?.get(group).await.ok()??;
        if v.person != person {
            return None;
        }
        Some(v.writer().await.ok()?.pen.iss)
    }

    /// LEAVE `group` as `person`. Never fails: the room is gone on this device
    /// at once, and the resignation is signed now or owed (see the module).
    /// `pen`: the person's pen when it opened (a public room's resignation is
    /// signed by it, and an invitation's decline); a private room's needs
    /// none. `None`: nothing of the room is held here for the person (no key,
    /// no seat, no invitation).
    pub async fn leave_room(&self, group: &str, person: &str, pen: Option<&Writer>) -> Option<Leaving> {
        let voices = match self.voices().await {
            Ok(v) => Some(v),
            Err(r) => {
                tracing::warn!(refusal = %r, room = %group, "rooms: the sealed store is not readable; the leave is kept in this process");
                None
            }
        };
        // Left already: the same answer again, the owed resignation tried
        // once more.
        if let Some(v) = voices {
            if let Ok(Some(l)) = v.left(group).await {
                if l.person == person {
                    return Some(self.finish_leave(group, l, pen).await);
                }
            }
        }
        let key = match voices {
            Some(v) => v.get(group).await.ok().flatten().filter(|v| v.person == person),
            None => None,
        };
        let public_seat = match self.view(group).await {
            Ok(Some(r)) => !r.private && r.roster.iter().any(|k| k == person),
            _ => false,
        };
        let unstored = unstored_leaves()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(self.data_dir.clone(), group.to_owned(), person.to_owned()));
        if key.is_none() && !public_seat && !unstored {
            // Not in the room here: an invitation not accepted yet is
            // declined (or dropped here); else nothing is held for them.
            let held = match voices {
                Some(v) => v.invites().await.ok().into_iter().flatten().find(|i| i.room == group),
                None => None,
            };
            return match held {
                Some(inv) => Some(self.leave_invitation(&inv, person, pen).await),
                None => None,
            };
        }
        let mark = LeftRoom { person: person.to_owned(), at_ms: now_ms(), resigned: None, settled: false, waiting: None };
        self.keep_left(group, &mark).await;
        self.leave_here(group, person).await;
        Some(self.finish_leave(group, mark, pen).await)
    }

    /// Keep the mark; if the sealed store does not take it, this process
    /// holds it (the room is still gone from the list until a restart).
    async fn keep_left(&self, group: &str, mark: &LeftRoom) {
        let kept = match self.voices().await {
            Ok(v) => v.put_left(group, mark).await.map_err(|e| e.to_string()),
            Err(r) => Err(r.to_string()),
        };
        if let Err(e) = kept {
            tracing::warn!(error = %e, room = %group, "rooms: the leave is not kept in the sealed store; this process holds it");
            unstored_leaves()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((self.data_dir.clone(), group.to_owned(), mark.person.clone()));
        }
    }

    /// What a leave does on this device at once, before (and whatever comes
    /// of) the resignation: the seat being confirmed is dropped, and the call
    /// this device is in there ends. Each step is best effort.
    async fn leave_here(&self, group: &str, person: &str) {
        self.opened.forget(group);
        if let Ok(voices) = self.voices().await {
            if let Err(e) = voices.drop_accepted(group).await {
                tracing::debug!(error = %e, room = %group, "rooms: the accepted invitation of a room left is not dropped");
            }
            // The fact that it was a room of two stays; the mark of the leave
            // is what takes it out of the chat (`pair`), and a later room with
            // that person is a new start.
        }
        // Mail for the voice is no longer this device's: a later device's key
        // answers for its voice (`answer_for`), so until the mailbox is told
        // again, the resignation carried to the person's OTHER devices was
        // delivered back to this node, which no longer opens it (harness
        // `leave_device`, run h634: "sealed envelope delivered" on the phone
        // itself, then "an envelope for a key this node no longer holds").
        if let Err(r) = self.answer_for(person).await {
            tracing::info!(refusal = %r, room = %group, "rooms: the mailbox was not told this device's keys after the leave");
        }
        if self.calls().leave_room(group, "left").await.is_some() {
            tracing::info!(room = %group, "rooms: the call in a room left on this device ended here");
        }
        self.note(format!("left {group} on this device"));
    }

    /// Sign the resignation if it is still owed and can be signed now; keep
    /// what came of it in the mark; answer the leave.
    async fn finish_leave(&self, group: &str, mut mark: LeftRoom, pen: Option<&Writer>) -> Leaving {
        if mark.settled || mark.resigned.is_some() {
            return Leaving {
                state: "left",
                row: mark.resigned.as_deref().and_then(row_of_hex),
                everywhere: true,
                detail: "left".into(),
            };
        }
        let signed = self.resign_owed(group, &mark.person, pen, mark.at_ms).await;
        let out = match signed {
            Ok(Owed::Signed(row)) => {
                mark.resigned = Some(row_hex(&row));
                mark.settled = true;
                mark.waiting = None;
                Leaving { state: "left", row: Some(row), everywhere: true, detail: "the resignation is signed".into() }
            }
            Ok(Owed::Nothing(why)) => {
                mark.settled = true;
                mark.waiting = None;
                Leaving { state: "left", row: None, everywhere: true, detail: why.into() }
            }
            Err(why) => {
                // Kept again only when the reason changed (the mail pass
                // asks on every pass).
                let first = mark.waiting.as_deref() != Some(why.as_str());
                if first {
                    tracing::info!(room = %group, waiting = %why, "rooms: left on this device; the resignation is owed");
                    mark.waiting = Some(why.clone());
                    self.keep_left(group, &mark).await;
                }
                return Leaving { state: "left_here", row: None, everywhere: false, detail: why };
            }
        };
        self.keep_left(group, &mark).await;
        out
    }

    /// The resignation, if one is owed and can be signed now. `Err`: why it
    /// cannot be yet (it is tried again).
    async fn resign_owed(&self, group: &str, person: &str, pen: Option<&Writer>, left_at: u64) -> Result<Owed, String> {
        let room = match self.view(group).await {
            Ok(Some(r)) => r,
            Ok(None) => return Err("the room's rows are not all held on this device yet".into()),
            Err(r) => return Err(format!("the room's member list is not decided on this device yet: {r}")),
        };
        if !room.private {
            if !room.roster.iter().any(|k| k == person) {
                return Ok(Owed::Nothing("not on the room's member list"));
            }
            let Some(pen) = pen.filter(|p| p.iss() == person) else {
                return Err("your key is not open on this device right now".into());
            };
            let (row, _) = self.resign_as(&room, pen, None).await.map_err(|r| r.to_string())?;
            return Ok(Owed::Signed(row));
        }
        let voices = self.voices().await.map_err(|r| r.to_string())?;
        let Some(v) = voices.get(group).await.map_err(|e| e.to_string())?.filter(|v| v.person == person) else {
            return Ok(Owed::Nothing("no room key of this person is held here"));
        };
        let w = v.writer().await.map_err(|e| e.to_string())?;
        if !room.roster.iter().any(|k| k == w.iss()) {
            // Ended already (a resignation from another device of the
            // person, or the room's removal): nothing is owed.
            let ended = self
                .held_ends()
                .await
                .is_ok_and(|ends| ends.iter().any(|(_, g, m)| g == group && m == w.iss()));
            if ended {
                return Ok(Owed::Nothing("the seat had already ended"));
            }
            // Not seated (yet). A seat can still conclude from an acceptance
            // already sent; the resignation is signed if it does, for as long
            // as a proposal lives.
            if now_ms().saturating_sub(left_at) > PROPOSAL_TTL_MS {
                return Ok(Owed::Nothing("the room key was never seated"));
            }
            return Err("your room key is not seated in the room yet".into());
        }
        // The person's OTHER devices' keys in this voice, read before the
        // resignation (after it the wrap set leaves the whole voice out). The
        // resignation ends the voice, so every device of the person follows
        // the leave; but those devices are out of the wrap set from that row
        // on, so replication never serves it to them: it is carried (harness
        // `leave_device`, run hv26b: the first device never read the second
        // device's leave and kept listing the room).
        let own = identity_ref(&w.pen.kid);
        let siblings: Vec<String> = self
            .wrap_set(group)
            .await
            .map(|ws| ws.into_iter().filter(|t| t.voice == w.iss() && t.key != own).map(|t| t.key).collect())
            .unwrap_or_default();
        let (row, st) = self.resign_as(&room, &w, Some(&v)).await.map_err(|r| r.to_string())?;
        // Carried to the others as well as replicated, as a removal is: a
        // member who left is read gone by every member it can reach.
        let others: Vec<String> = room.roster.iter().filter(|k| k.as_str() != w.iss()).cloned().collect();
        self.carry_to(group, &others, &[st.clone()]).await;
        self.carry_to_own_devices(group, person, &siblings, &st).await;
        Ok(Owed::Signed(row))
    }

    /// The resignation to the person's OTHER devices in the room (their keys
    /// of the voice). Kept in the outbox for [`OWN_DEVICE_CARRY_MS`], not the
    /// two hours of an invitation: a device that is off at the time is sent
    /// it again until it comes back (the outbox hands an undelivered envelope
    /// over again at every mail pass and after a restart), and follows the
    /// leave when it reads it (`follow_leave_elsewhere`).
    async fn carry_to_own_devices(&self, group: &str, person: &str, keys: &[String], st: &[u8]) {
        let mut keys: Vec<&String> = keys.iter().collect();
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            return;
        }
        // The person's other nodes (persist `audience::owned_nodes`), less
        // this one.
        let own_node = self.mesh().map(|m| m.key_id().to_owned());
        let dir = self.engine.federation_directory();
        let nodes: Vec<[u8; 32]> = match ciris_persist::ask::audience::owned_nodes(dir.as_ref(), &person.to_owned()).await {
            Ok(owned) => owned
                .into_iter()
                .filter(|o| own_node.as_deref() != Some(o.node.as_str()))
                .filter_map(|o| identity_ref_thumbprint(&o.node))
                .collect(),
            Err(e) => {
                tracing::info!(room = %group, error = %e, "rooms: the person's other nodes are not readable; the leave goes to the device keys alone");
                Vec::new()
            }
        };
        let pt = cde::encode(&super::map(vec![
            ("t", super::t("rows")),
            ("room", super::t(group)),
            ("rows", Value::Array(vec![Value::Bytes(st.to_vec())])),
        ]));
        for k in keys {
            let (Some(key_id), Ok(Some(kem))) = (identity_ref_thumbprint(k), self.kem_of(k).await) else {
                self.note(format!("carry: no record held for the person's device key {k}; the leave is not sent to it"));
                continue;
            };
            // Addressed to the device's NODE first, then to its room key
            // (sealed to the room key either way: only its holder opens it).
            // After the leave the voice is ended, so a mailbox no longer
            // places that device's node in the room by the room key: its
            // claim to the key is refused (edge `mail_claim`), and mail to the
            // key never routes to a device that was off and comes back
            // (harness `leave_device_first_off`, run h637: "a peer's claim to
            // answer for a recipient was refused" for the key at 01:12:35,
            // after the first device's return). A node's own key routes at
            // once (`node_answers_for`, CIRISServer#1073), and the node opens
            // node-addressed mail with its room keys (`read_mail_locked`).
            // Which node holds which key is not known here, so each of the
            // person's other nodes is sent it; one that does not hold the key
            // does not open it.
            let mut rcpts: Vec<[u8; 32]> = nodes.clone();
            if !rcpts.contains(&key_id) {
                rcpts.push(key_id);
            }
            for rcpt in rcpts {
                match self.send_envelope(rcpt, &kem, &pt).await {
                    Ok(id) => {
                        self.keep_long(&id).await;
                        self.note(format!(
                            "carry: the leave of {group} to the person's device key {k} at {} (envelope {id})",
                            hex::encode(&rcpt[..6])
                        ));
                    }
                    Err(r) => self.note(format!("carry: the leave of {group} to {k} not sent: {r}")),
                }
            }
        }
    }

    /// Lengthen an outbox envelope's life to [`OWN_DEVICE_CARRY_MS`].
    pub(super) async fn keep_long(&self, id: &str) {
        let Ok(voices) = self.voices().await else { return };
        let Ok(all) = voices.outbox().await else { return };
        if let Some(mut e) = all.into_iter().find(|e| e.id == id) {
            e.expires_ms = now_ms().saturating_add(OWN_DEVICE_CARRY_MS);
            if let Err(err) = voices.put_outbox(&e).await {
                tracing::info!(envelope = %id, error = %err, "rooms: the leave's envelope keeps its first life");
            }
        }
    }

    /// This device follows a leave the person signed on ANOTHER of their
    /// devices: a held resignation of this node's own voice in the room, with
    /// no leave of its own here. The resignation ends the voice (its `member`
    /// is the voice, and every key of the voice speaks for it), so the seat
    /// already reads ended and the room is out of the list; this keeps the
    /// leave here as well (the routes answer `community.left`, an invitation
    /// back mints a new key) and does what a leave does on a device: the
    /// seat being confirmed, the pair and the call end.
    pub(super) async fn follow_leave_elsewhere(&self, v: &Voice, ends: &[(RowId, String, String)]) {
        let Ok(w) = v.writer().await else { return };
        let Ok(voices) = self.voices().await else { return };
        if voices.left(&v.group).await.ok().flatten().is_some() {
            return;
        }
        for (row, g, member) in ends {
            if *g != v.group || *member != w.pen.iss {
                continue;
            }
            let Ok(Some(st)) = first_statement(&self.engine, row).await else { continue };
            let resigned = rows::decode_statement(&st)
                .is_ok_and(|r| text_of(&r.payload, "dimension").as_deref() == Some(RESIGNATION_DIMENSION));
            if !resigned {
                continue;
            }
            let mark = LeftRoom {
                person: v.person.clone(),
                at_ms: now_ms(),
                resigned: Some(row_hex(row)),
                settled: true,
                waiting: None,
            };
            self.keep_left(&v.group, &mark).await;
            self.leave_here(&v.group, &v.person).await;
            tracing::info!(room = %v.group, row = %row_hex(row), "rooms: this person left the room on another device; this device follows");
            return;
        }
    }

    /// An invitation the person has not accepted, left: declined with the
    /// person's pen; with none, dropped here (nothing is owed: a proposal
    /// nobody answers ends by its own `expires_at`, CC 3.1.3.2).
    async fn leave_invitation(&self, inv: &Invitation, person: &str, pen: Option<&Writer>) -> Leaving {
        if let Some(pen) = pen.filter(|p| p.iss() == person) {
            match self.answer(pen, &inv.room, false).await {
                Ok(_) => {
                    return Leaving { state: "declined", row: None, everywhere: true, detail: "the invitation is declined".into() }
                }
                Err(r) => tracing::info!(refusal = %r, room = %inv.room, "rooms: the decline was not sent; the invitation is dropped here"),
            }
        }
        self.drop_invitation_here(inv).await;
        Leaving {
            state: "invitation_dropped",
            row: None,
            everywhere: false,
            detail: "the invitation is dropped on this device; it ends by itself".into(),
        }
    }

    /// Drop a held invitation on this device without answering it.
    async fn drop_invitation_here(&self, inv: &Invitation) {
        let Ok(voices) = self.voices().await else { return };
        let room = &inv.room;
        // Saying no on this device is a decline: that inviter is not shown
        // again in this room (`invitation_held`).
        let _ = voices.put_declined_inviter(room, &inv.inviter).await;
        let _ = voices.set_flag(&format!("inv_done/{room}")).await;
        let _ = voices.put_answered_proposal(room, &inv.proposal_row).await;
        let _ = voices.drop_invite(room).await;
        let _ = voices.kv.delete(format!("invite_pt/{room}").as_bytes()).await;
    }

    /// Decline the invitation to `room` on this device when the person's pen
    /// cannot be opened: it stops being listed here, and nothing is owed (it
    /// ends by its own expiry). `false`: no invitation to it is held.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn decline_here(&self, room: &str) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let Some(inv) = voices.invites().await.map_err(store)?.into_iter().find(|i| i.room == room) else {
            return Ok(false);
        };
        self.drop_invitation_here(&inv).await;
        Ok(true)
    }

    /// Whether the seat of `person`'s room key held here for `group` ended
    /// by a row this node holds (their own resignation, from any of their
    /// devices, or the room's removal): that key is never seated again
    /// (CC 3.1.3.2), so a new invitation to the room is a new one.
    pub(super) async fn seat_ended_here(&self, group: &str, person: &str) -> bool {
        let Some(key) = self.own_key_in(group, person).await else {
            return false;
        };
        self.held_ends()
            .await
            .is_ok_and(|ends| ends.iter().any(|(_, g, m)| g == group && *m == key))
    }

    /// Before a write into a private room: when a key left the roster since
    /// this host last wrote there (or at the first write since a start),
    /// close the room's keys for every concluded end held and not acted on
    /// yet, so the write mints a new epoch the one who left is not granted.
    ///
    /// The admitted-row hook closes them too, but only on the mail pass: a
    /// message written between the resignation's arrival and that pass went
    /// out under the old epoch, a key the leaver holds (harness `leave_call`,
    /// run hv26b: the other member read the leaver gone at +2.1 s and wrote
    /// under epoch 1 at +2.7 s; its mail loop, busy with the call, had not
    /// passed yet).
    pub(super) async fn close_ends_before_write(&self, room: &RoomView, voice: &Voice) {
        let now: BTreeSet<String> = room.roster.iter().cloned().collect();
        let lost = {
            let mut m = rosters_at_last_write().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            m.insert((self.data_dir.clone(), room.group.clone()), now.clone())
                .is_none_or(|prev| !prev.is_subset(&now))
        };
        if !lost {
            return;
        }
        let Ok(ends) = self.held_ends().await else { return };
        let ends: Vec<_> = ends.into_iter().filter(|(_, g, _)| *g == room.group).collect();
        if ends.is_empty() {
            return;
        }
        if let Err(e) = self.close_ended(room, voice, &ends).await {
            tracing::debug!(refusal = %e, room = %room.group, "rooms: the ends held for the room were not acted on before a write");
        }
    }

    /// Before a write: close this voice's own key where Persist says that the
    /// next one must be made first (`grantable_all`'s `mint_next`). That is
    /// where its newest mint does not cover a removal of the room (a member who
    /// left or was removed, and a device evicted from a member who stays: CC
    /// 4.4.3.22), and where the grants of it were written and none concludes, so
    /// nobody could read what is sealed under it (two people let in at the same
    /// moment, up to 0.7.9: CIRISServer#1124). The mint that follows is granted
    /// anew ([`Self::grant_held`]).
    ///
    /// Not while something waits, not for a key that was given to nobody yet,
    /// and not for somebody alone in a room. A closed key stays in the key store,
    /// so its number is never used again.
    pub(super) async fn close_a_key_that_reaches_nobody_new(&self, room: &RoomView, voice: &Voice) {
        use ciris_persist::ask::key_grants as kg;
        let Ok(w) = voice.writer().await else { return };
        let rid = ciris_edge::rooms::keys::RoomId(room.group.clone());
        // Under a key of its own the voice's older one is not asked about: that one
        // is closed, and would close this one at each write (#1178).
        let name = self.writes_as(&room.group, &w).await;
        let held: Vec<(String, u64)> = {
            let Ok(g) = self.keys().await else { return };
            if g.k().ensure_loaded(&rid).await.is_err() {
                return;
            }
            // Every mint of this voice, one without a grant too: the answer
            // speaks of the newest it is asked about.
            let own = identity_ref(&w.pen.kid);
            g.k().keys_of(&rid).into_iter().map(|(n, _)| (n.minter, n.epoch)).filter(|(m, _)| if name == own { *m == own } else { m == w.iss() || *m == own }).collect()
        };
        if held.is_empty() {
            return;
        }
        let (iss, key) = (w.iss().to_owned(), identity_ref(&w.pen.kid));
        let dir = self.engine.federation_directory();
        match kg::grantable_all(dir.as_ref(), &room.group, &held, kg::GrantSigner { voice: &iss, key: &key }).await {
            Ok(a) if a.mint_next => {}
            Ok(_) => return,
            Err(e) => {
                tracing::debug!(error = %e, room = %room.group, "rooms: whether this voice's key still serves is not decided; it is kept");
                return;
            }
        }
        match self.note_removal(&room.group).await {
            Ok(()) => tracing::info!(room = %room.group, "rooms: this voice's key reaches nobody new any more; the next one is made before this write"),
            Err(e) => tracing::debug!(refusal = %e, room = %room.group, "rooms: the key did not close"),
        }
    }

    /// The highest epoch any held grant row names in the room under `minter`, the
    /// voice's name or this device's own, concluded or not.
    pub(super) async fn newest_epoch_by_rows(&self, room: &RoomView, w: &Writer, minter: &str) -> Option<u64> {
        use ciris_persist::ask::key_grants as kg;
        let key = identity_ref(&w.pen.kid);
        // Persist answers for the name the asking key mints under: asked as the key
        // itself, that is its own.
        let iss = if minter == key { key.clone() } else { w.iss().to_owned() };
        let dir = self.engine.federation_directory();
        kg::grantable_all(dir.as_ref(), &room.group, &[], kg::GrantSigner { voice: &iss, key: &key }).await.ok()?.newest_by_rows
    }

    /// Sign every resignation still owed that can be signed now (the mail
    /// pass, with the person's pen when it is theirs).
    pub async fn finish_leaves(&self, person: &Writer) {
        let Ok(voices) = self.voices().await else { return };
        let Ok(all) = voices.lefts().await else { return };
        for (group, mark) in all {
            if mark.settled || mark.resigned.is_some() {
                continue;
            }
            // A leave the route is still signing (it keeps the mark first):
            // left to it, or one leave signs two resignations (harness
            // `leave_call`, run hv26b: two within 1 ms).
            if now_ms().saturating_sub(mark.at_ms) < FRESH_LEAVE_MS {
                continue;
            }
            let pen = (mark.person == person.iss()).then_some(person);
            let l = self.finish_leave(&group, mark, pen).await;
            if l.everywhere {
                self.note(format!("leave of {group}: the owed resignation is settled ({})", l.detail));
            }
        }
    }

    /// Before an acceptance of a new invitation to a room the person left:
    /// the owed resignation is tried once more, the room key that left is
    /// retired (kept as `left-voice/{room}/{key}`, never used again), and
    /// what was kept for it (its in-room binding, its seat's acceptance) is
    /// dropped, so the acceptance mints a new key by a new admission.
    ///
    /// # Errors
    /// The sealed store.
    pub(super) async fn rejoin_after_leave(&self, group: &str, person: &str) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        match voices.left(group).await.map_err(store)?.filter(|l| l.person == person) {
            Some(mark) => {
                if !mark.settled && mark.resigned.is_none() {
                    let l = self.finish_leave(group, mark, None).await;
                    if !l.everywhere {
                        tracing::warn!(room = %group, waiting = %l.detail, "rooms: rejoining a room whose resignation is still owed; the key that left is retired unsigned");
                    }
                }
            }
            // No leave on this device: the key held here is retired only when
            // its seat ended (another device of the person left, or the room
            // removed it); a live key is kept.
            None if self.seat_ended_here(group, person).await => {}
            None => return Ok(()),
        }
        if let Some(v) = voices.get(group).await.map_err(store)? {
            let iss = v.writer().await.map_err(store)?.pen.iss;
            let kept = serde_json::to_vec(&v).map_err(store)?;
            voices.kv.put(format!("left-voice/{group}/{iss}").as_bytes(), &kept).await.map_err(store)?;
            voices.kv.delete(format!("voice/{group}").as_bytes()).await.map_err(store)?;
        }
        for k in ["inroom", "answered", "accepted", "accepted_at"] {
            let _ = voices.kv.delete(format!("{k}/{group}").as_bytes()).await;
        }
        voices.drop_left(group).await.map_err(store)?;
        unstored_leaves()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(self.data_dir.clone(), group.to_owned(), person.to_owned()));
        self.note(format!("rejoining {group}: the room key that left is retired; the acceptance mints a new one"));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{invitation_held, HeldAbout, LeftRoom};

    fn about<'a>(proposal: &'a str) -> HeldAbout<'a> {
        HeldAbout { proposal, proposed_at: 100, ..HeldAbout::default() }
    }

    /// A new proposal is held after a leave, an ended seat, one that ran out
    /// unanswered, and, in a group, a no; the same proposal never twice.
    #[test]
    fn a_new_proposal_is_held_and_the_same_one_never_twice() {
        // First invitation: held.
        assert!(invitation_held(&about("p1")));
        // Ran out unanswered (nothing answered here): a new one is held.
        assert!(invitation_held(&HeldAbout { answered: None, ..about("p2") }));
        // The same proposal again, after it was answered here: not held.
        assert!(!invitation_held(&HeldAbout { answered: Some("p1"), done: true, ..about("p1") }));
        // Declined, then the same inviter asks again (a new proposal): held in
        // a group, not in a chat of two; the declined one itself in neither.
        let no = HeldAbout { declined_this_inviter: true, answered: Some("p1"), done: true, ..about("p2") };
        assert!(invitation_held(&no));
        assert!(!invitation_held(&HeldAbout { pair: true, ..no.clone() }));
        assert!(!invitation_held(&HeldAbout { proposal: "p1", ..no }));
        // Declined one inviter; another member of the room invites: held.
        assert!(invitation_held(&HeldAbout { answered: Some("p1"), done: true, ..about("p2") }));
        // Left the room (the old key still held): a new proposal is held,
        // the one answered before is not.
        let left = HeldAbout { answered: Some("p1"), done: true, key_held: true, left_at: Some(50), ..about("p2") };
        assert!(invitation_held(&left));
        assert!(!invitation_held(&HeldAbout { proposal: "p1", ..left.clone() }));
        // A leave after an earlier decline of the same inviter: held.
        assert!(invitation_held(&HeldAbout { declined_this_inviter: true, ..left }));
        // The seat ended on another device (no leave here): a new proposal is held.
        assert!(invitation_held(&HeldAbout { answered: Some("p1"), done: true, key_held: true, ended: true, ..about("p2") }));
        // A live seat here: nothing is held.
        assert!(!invitation_held(&HeldAbout { key_held: true, ..about("p2") }));
        // Said yes, and never seated: a new proposal is held, the same one not.
        let lost = HeldAbout { answered: Some("p1"), done: true, key_held: true, never_seated: true, ..about("p2") };
        assert!(invitation_held(&lost));
        assert!(!invitation_held(&HeldAbout { proposal: "p1", ..lost.clone() }));
        assert!(!invitation_held(&HeldAbout { never_seated: false, ..lost }), "its seat may be on its way");
        // Answered by an older build (no proposal kept), left at 50: a
        // proposal signed after the leave is held, one signed before is not.
        let old = HeldAbout { done: true, key_held: true, left_at: Some(50), ..about("p9") };
        assert!(invitation_held(&old));
        assert!(!invitation_held(&HeldAbout { proposed_at: 40, ..old }));
    }

    /// A mark kept by this build reads back; one with only the first two
    /// members (an older shape) reads as owed.
    #[test]
    fn a_left_mark_reads_back_and_an_older_one_is_owed() {
        let l = LeftRoom { person: "alice".into(), at_ms: 7, resigned: Some("ab".into()), settled: true, waiting: None };
        let back: LeftRoom = serde_json::from_slice(&serde_json::to_vec(&l).unwrap()).unwrap();
        assert_eq!((back.person.as_str(), back.at_ms, back.resigned.as_deref(), back.settled), ("alice", 7, Some("ab"), true));
        let old: LeftRoom = serde_json::from_str(r#"{"person":"bob","at_ms":9}"#).unwrap();
        assert!(!old.settled && old.resigned.is_none() && old.waiting.is_none(), "an older mark is still owed");
    }
}
