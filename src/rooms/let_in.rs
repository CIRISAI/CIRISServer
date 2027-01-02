//! 0.7.7: **who is let into a private room.** A yes seats somebody only where
//!
//! 1. the person who says it is in the room already, and this is a further key
//!    of theirs; or
//! 2. an invitation to that person by a member of the room STANDS
//!    ([`RoomsHost::invitation_stands`]);
//!
//! and in both cases the key is PROVEN to be that person's
//! ([`RoomsHost::answered_by`]): their node vouches for it, or it answered this
//! node's challenge to the person's device (the invitation was sealed to that
//! device, so its key is held here; every sender since 0.6 answers the
//! challenge). A claim alone lets nobody in.
//!
//! A member's later device does not come this way at all: the person's own first
//! device places its key (`RoomsHost::place_device_room_key`), and that rests on
//! the person's seat. 1. is for two devices of a person that both answered.
//!
//! One at a time (CIRISServer#1124): while another admission into the room waits
//! for its count, the next answer waits too ([`RoomsHost::another_comes_in`]).
//! Two admissions that name the same head leave the room with two, and those who
//! came in by them never read each other.
//!
//! What cannot be told yet waits ([`LetIn::Waits`]): the answer is kept, asked
//! again with every mail pass, and nobody is seated meanwhile. The invitation is
//! a row of the room, so every member's node is served it; a joiner from 0.7.7
//! brings it along as well.

use std::collections::BTreeSet;

use anyhow::{anyhow, Result};
use ciris_persist::ask::replies::{proposal_reading, ProposalState};
use ciris_persist::federation::edition2::door::AdmittedRow;

use super::blocked_answer::behind;
use super::inviter_proof::{InviterProof, Signed, Vouch};
use super::{
    family_of_dimension, now_ms, row_hex, rows, store, text_of, Invitation, Refusal, RoomView, RoomsHost, RowId, Value, Voices, Writer,
    INVITE_TTL_S, REMOVAL_DIMENSION, RESIGNATION_DIMENSION,
};
use crate::connect_requests::{self as requests, short};

const PROPOSAL_DIMENSION: &str = "membership:proposal:v1";
pub(super) const WIDENING_DIMENSION: &str = "membership:widening:v1";
/// The most answers kept waiting; past that the oldest goes.
const ANSWERS_WAITING: usize = 64;
/// How long one waits: as long as the envelope it came in could have.
const ANSWER_WAITS_MS: u64 = INVITE_TTL_S as u64 * 1000;
/// How long an answer waits for its turn, at most. Shorter than an answer waits
/// in all, here and on the joiner's side, so that it is still acted on.
const ONE_AT_A_TIME_MS: u64 = ANSWER_WAITS_MS / 2;
/// How far apart the clocks of one person's devices may be.
const CLOCKS_APART_MS: u64 = 60_000;

/// Whether an answer lets its key in.
pub(super) enum LetIn {
    Yes,
    /// No invitation that stands is here (it may come); the words are for the
    /// log.
    Waits(String),
    /// They may come in once the key is proven to be theirs.
    WaitsForProof(String),
    /// They may come in, after somebody else the members are deciding on.
    WaitsForTurn(String),
    /// No.
    No(String),
}

/// An answer kept until it can be told whether it lets somebody in.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct WaitingAnswer {
    room: String,
    key: String,
    /// When it came.
    since_ms: u64,
    /// When its key was last challenged.
    asked_ms: u64,
    /// How often it was challenged again.
    #[serde(default)]
    asks: u32,
}

/// How long after a challenge the next one goes, given how many went again: the
/// first may have been lost with its envelope (`held`). Few: each comes with this
/// person's rows, and a mail node keeps 256 KiB for one recipient.
fn next_challenge_ms(asks: u32) -> Option<u64> {
    [120_000, 1_800_000].get(usize::try_from(asks).ok()?).copied()
}

/// `row` changed who is in `room` for the key `member`: let in, left, removed.
fn moves(row: &AdmittedRow, room: &str, member: &str) -> bool {
    let dimension = text_of(&row.payload, "dimension").unwrap_or_default();
    [WIDENING_DIMENSION, REMOVAL_DIMENSION, RESIGNATION_DIMENSION].contains(&dimension.as_str())
        && text_of(&row.payload, "group").as_deref() == Some(room)
        && text_of(&row.payload, "member").as_deref() == Some(member)
}

/// Whether the invitation `asked` was made after `moved`: it names that row, or
/// states a later instant.
fn is_newer(asked: &AdmittedRow, moved: &AdmittedRow) -> bool {
    asked.names.iter().any(|n| n.row == moved.row_id) || asked.asserted_at_ms > moved.asserted_at_ms
}

/// Whether an answer that waits for its turn since `since` goes on waiting.
fn waits_its_turn(since: u64, now: u64) -> bool {
    now.saturating_sub(since) < ONE_AT_A_TIME_MS
}

/// Where it is kept that the invitation `row` was answered and its invitee let in.
pub(super) fn used(row: &RowId) -> String {
    format!("invite_used/{}", super::row_hex(row))
}

impl Voices {
    async fn put_waiting_answer(&self, w: &WaitingAnswer) -> Result<()> {
        self.kv
            .put(format!("answer_waits/{}/{}", w.room, w.key).as_bytes(), &serde_json::to_vec(w)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn waiting_answers(&self) -> Result<Vec<WaitingAnswer>> {
        let rows = self.kv.list(b"answer_waits/").await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows.into_iter().filter_map(|(_, v)| serde_json::from_slice(&v).ok()).collect())
    }

    async fn drop_waiting_answer(&self, room: &str, key: &str) -> Result<()> {
        self.kv.delete(format!("answer_waits/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    /// When `key` first had to wait for its turn in `room`.
    async fn turn_since(&self, room: &str, key: &str) -> Result<Option<u64>> {
        let v = self.kv.get(format!("answer_turn/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| serde_json::from_slice(&v).ok()))
    }

    async fn put_turn_since(&self, room: &str, key: &str, at_ms: u64) -> Result<()> {
        self.kv.put(format!("answer_turn/{room}/{key}").as_bytes(), &serde_json::to_vec(&at_ms)?).await.map_err(|e| anyhow!("{e}"))
    }

    async fn drop_turn(&self, room: &str, key: &str) -> Result<()> {
        self.kv.delete(format!("answer_turn/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }
}

impl RoomsHost {
    /// **Whether `offer`, the answer that offers the room key `joiner`, lets it
    /// in** (see the module). `came_ms`: only for an invitation made before then
    /// (an answer that waited is no answer to a later invitation).
    pub(super) async fn may_let_in(&self, room: &RoomView, joiner: &str, offer: &Value, came_ms: Option<u64>) -> LetIn {
        let (person, node) = behind(offer);
        let Some(person) = person else { return LetIn::No("it does not say who it is from".to_owned()) };
        // A further key of a person who is in the room rests on their seat;
        // anybody else's on an invitation.
        if !self.person_in_room(room, &person).await {
            if let Err(why) = self.invitation_stands(room, &person, came_ms).await {
                return LetIn::Waits(why);
            }
        }
        super::pass_steps::mark("let_in:invitation");
        // Heard only now: whoever claims it is challenged, and is sent this
        // person's rows with the challenge (`advance_bindings`).
        self.bindings.claim(&room.group, joiner, &person);
        let proof = self.answered_by(room, joiner, &person, node).await;
        super::pass_steps::mark("let_in:proof");
        match proof {
            InviterProof::Proven => match self.another_comes_in(&room.group, joiner).await {
                Some(other) if self.turn_still_waits(&room.group, joiner).await => {
                    LetIn::WaitsForTurn(format!("{} is being let in, and the members have not agreed yet", short(&other)))
                }
                _ => LetIn::Yes,
            },
            InviterProof::Waiting(w) => LetIn::WaitsForProof(w),
            InviterProof::Unproven(w) => LetIn::No(w),
        }
    }

    /// Whether `joiner` waits for its turn in `group` no longer than it may. The
    /// time runs from the first time it had to; kept, so that an answer asked
    /// again and again comes to its end.
    async fn turn_still_waits(&self, group: &str, joiner: &str) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        let since = match voices.turn_since(group, joiner).await {
            Ok(Some(at)) => at,
            Ok(None) => {
                let now = now_ms();
                if voices.put_turn_since(group, joiner, now).await.is_err() {
                    return false;
                }
                now
            }
            Err(_) => return false,
        };
        waits_its_turn(since, now_ms())
    }

    /// The key, other than `joiner`, whose admission into `group` waits for its
    /// count. A store that does not answer holds nobody up.
    async fn another_comes_in(&self, group: &str, joiner: &str) -> Option<String> {
        let dir = self.engine.federation_directory();
        for p in self.pending_rows(group).await.ok()?.into_iter().filter(|p| p.leaf == "widening") {
            let held = dir.edition2_voices(&p.row).await.unwrap_or_default();
            let Some(row) = held.iter().find_map(|st| rows::decode_statement(st).ok()) else { continue };
            if let Some(member) = text_of(&row.payload, "member").filter(|m| m != joiner) {
                return Some(member);
            }
        }
        None
    }

    /// Whether the room key `joiner` is `person`'s: the proof of an invitation's
    /// sender (`inviter_proof`), read for the one who answers.
    async fn answered_by(&self, room: &RoomView, joiner: &str, person: &str, node: Option<String>) -> InviterProof {
        if let Some(b) = self.bindings.get(&room.group, joiner) {
            return if b.person == person {
                InviterProof::Proven
            } else {
                InviterProof::Unproven(format!("its key answered this device's challenge as {}", short(&b.person)))
            };
        }
        if let Some(n) = node.or_else(|| self.bindings.noted_node(&room.group, joiner)) {
            if let Vouch::Yes(Some(owner)) = self.vouch(&n, &room.group, joiner).await {
                return if owner == person {
                    InviterProof::Proven
                } else {
                    InviterProof::Unproven(format!("node {} vouches for the key and is somebody else's", short(&n)))
                };
            }
        }
        InviterProof::Waiting("their device has not answered this one's challenge yet".to_owned())
    }

    /// **Whether an invitation of `person` into `room` stands**, by the rows held
    /// here: a proposal to them, signed by somebody in the room now, that is
    /// open (persist `proposal_reading`: not declined, withdrawn or expired), was
    /// not answered before, and is newer than the last time they were let in,
    /// left or were removed. `Err`: none does, and why.
    async fn invitation_stands(&self, room: &RoomView, person: &str, came_ms: Option<u64>) -> Result<(), String> {
        let unread = |_| "this device's store did not answer".to_owned();
        let dir = self.engine.federation_directory();
        let voices = self.voices().await.map_err(unread)?;
        let mut why = "no invitation of theirs into this room is here".to_owned();
        for (id, asked) in self.invitations_of(&room.group, person).await.map_err(unread)? {
            if !room.roster.contains(&asked.iss) {
                why = "who invited them is not in the room".to_owned();
                continue;
            }
            if came_ms.is_some_and(|at| asked.asserted_at_ms > at.saturating_add(CLOCKS_APART_MS)) {
                why = "the invitation is newer than their answer".to_owned();
                continue;
            }
            if self.signed(&id, &asked.statement_id).await != Signed::Yes {
                why = "the invitation's signature can't be checked yet".to_owned();
                continue;
            }
            if voices.flag(&used(&id)).await.unwrap_or(true) {
                why = "they answered the invitation before".to_owned();
                continue;
            }
            match proposal_reading(dir.as_ref(), &id).await {
                Ok(p) if p.state == ProposalState::Open && p.waiting.is_empty() => {}
                Ok(p) if p.state == ProposalState::Open => {
                    why = "rows that say how the invitation stands are not here".to_owned();
                    continue;
                }
                Ok(p) => {
                    why = format!("the invitation is over ({:?})", p.state);
                    continue;
                }
                Err(_) => {
                    why = "how the invitation stands does not read".to_owned();
                    continue;
                }
            }
            // The room keys known here to be theirs, seated or not.
            let keys: BTreeSet<String> = self
                .bindings
                .all()
                .into_iter()
                .filter(|(r, _, b)| *r == room.group && b.person == person)
                .map(|(_, k, _)| k)
                .collect();
            if self.moved_since(&room.group, &keys, &asked).await.map_err(unread)? {
                why = "they were let in, left or were removed after the invitation".to_owned();
                continue;
            }
            return Ok(());
        }
        Err(why)
    }

    /// The room keys of this device that signed an invitation nobody has answered yet.
    ///
    /// Persist's `owed_by` names everything owed for the keys it is given. Of what it
    /// names for a room key only an open invitation is acted on there: a device the
    /// invitee added later gets it too (CIRISServer#982). Until 3.2 it was given every
    /// room key of this device, and worked out for each epoch of each who in the room
    /// still lacks it, which this device finds and hands on by itself. While a room
    /// grew that was a third and more of all work (CIRISServer#1121).
    ///
    /// To Persist an invitation into a private room stays open until it runs out: the
    /// answer is a new room key's, and nothing in the rows says whose that is. That it
    /// was answered is what this device noted when it let them in ([`used`]).
    ///
    /// # Errors
    /// The store's.
    pub async fn inviting_voices(&self) -> Result<Vec<String>, Refusal> {
        let Some(family) = family_of_dimension(PROPOSAL_DIMENSION) else { return Ok(Vec::new()) };
        let dir = self.engine.federation_directory();
        let voices = self.voices().await?;
        let mut out = BTreeSet::new();
        for v in voices.all().await.map_err(store)? {
            let Ok(w) = v.writer().await else { continue };
            for id in dir.edition2_rows_authored_in_family(&family, w.iss()).await.map_err(store)? {
                let ours = voices.invitation(&row_hex(&id)).await.map_err(store)?.is_some();
                let waits = ours && !voices.flag(&used(&id)).await.map_err(store)?;
                if waits && proposal_reading(dir.as_ref(), &id).await.is_ok_and(|p| p.state == ProposalState::Open) {
                    out.insert(w.iss().to_owned());
                    break;
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    /// The held proposals of `person` into `group`: the row, and its author's
    /// statement.
    async fn invitations_of(&self, group: &str, person: &str) -> Result<Vec<(RowId, AdmittedRow)>, Refusal> {
        let Some(family) = family_of_dimension(PROPOSAL_DIMENSION) else { return Ok(Vec::new()) };
        let dir = self.engine.federation_directory();
        let mut out = Vec::new();
        for id in rows::rows_about_in_family(dir.as_ref(), &family, person).await.map_err(store)? {
            let held = dir.edition2_voices(&id).await.map_err(store)?;
            let asked = held.iter().filter_map(|st| rows::decode_statement(st).ok()).find(|r| {
                text_of(&r.payload, "dimension").as_deref() == Some(PROPOSAL_DIMENSION)
                    && text_of(&r.payload, "group").as_deref() == Some(group)
                    && r.sub == person
                    && r.author.as_deref().is_none_or(|a| a == r.iss)
            });
            out.extend(asked.map(|r| (id, r)));
        }
        Ok(out)
    }

    /// Whether one of `keys` was let into `group`, left it or was removed, not
    /// before `asked` was made.
    async fn moved_since(&self, group: &str, keys: &BTreeSet<String>, asked: &AdmittedRow) -> Result<bool, Refusal> {
        let Some(family) = family_of_dimension(REMOVAL_DIMENSION) else { return Ok(false) };
        let dir = self.engine.federation_directory();
        for k in keys {
            for id in rows::rows_about_in_family(dir.as_ref(), &family, k).await.map_err(store)? {
                let held = dir.edition2_voices(&id).await.map_err(store)?;
                let moved = held.iter().find_map(|st| rows::decode_statement(st).ok()).filter(|r| moves(r, group, k));
                if moved.is_some_and(|m| !is_newer(asked, &m)) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Before the row that seats `joiner`: the acceptance of `proposal` was not
    /// acted on before, and nothing moved the key since. The same signed
    /// acceptance again seats nobody who left or was removed meanwhile.
    ///
    /// # Errors
    /// `membership.acceptance_answers_no_proposal_of_ours`; the store's.
    pub(super) async fn is_first_acceptance(&self, room: &RoomView, joiner: &str, proposal: &RowId) -> Result<(), Refusal> {
        let acted = |what: &str| {
            Refusal::new(409, "membership.acceptance_answers_no_proposal_of_ours", format!("{}: the acceptance by {joiner} {what}", room.group))
        };
        if self.voices().await?.flag(&used(proposal)).await.map_err(store)? {
            return Err(acted("was acted on before"));
        }
        let dir = self.engine.federation_directory();
        let held = dir.edition2_voices(proposal).await.map_err(store)?;
        let Some(asked) = held.iter().find_map(|st| rows::decode_statement(st).ok()) else {
            return Err(acted("answers a proposal that is not here"));
        };
        if self.moved_since(&room.group, &BTreeSet::from([joiner.to_owned()]), &asked).await? {
            return Err(acted("is older than the last time that key was let in, left or was removed"));
        }
        Ok(())
    }

    /// Before the row that seats `joiner` in a private room: its offer still lets
    /// it in. One that cannot be told now waits, and is proposed again.
    ///
    /// # Errors
    /// It does not, or not yet.
    pub(super) async fn still_let_in(&self, room: &RoomView, joiner: &str) -> Result<(), Refusal> {
        let Some(offer) = self.voices().await?.offer(&room.group, joiner).await.map_err(store)? else {
            return Err(refused(&room.group, joiner, "no answer that offers this key is kept"));
        };
        self.let_in_or_keep(room, joiner, &offer).await
    }

    /// [`Self::may_let_in`] for an answer just read: one that waits is kept, one
    /// that does not let its key in is forgotten. Said once in the log.
    ///
    /// # Errors
    /// It does not let the key in, or not yet.
    pub(super) async fn let_in_or_keep(&self, room: &RoomView, joiner: &str, offer: &Value) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        let from = behind(offer).0.unwrap_or_default();
        let answer = self.may_let_in(room, joiner, offer, None).await;
        let for_proof = matches!(answer, LetIn::WaitsForProof(_));
        if matches!(answer, LetIn::Yes | LetIn::WaitsForTurn(_)) {
            // It is theirs, and an invitation of theirs stands: said in the
            // inviter's list, however long the members take.
            self.sent_invitation_accepted(&room.group, &from).await;
        }
        match answer {
            LetIn::Yes => {
                let _ = voices.drop_waiting_answer(&room.group, joiner).await;
                Ok(())
            }
            LetIn::No(why) => {
                let _ = voices.drop_waiting_answer(&room.group, joiner).await;
                let _ = voices.drop_offer(&room.group, joiner).await;
                let _ = voices.drop_sent_proposal(&room.group, joiner).await;
                tracing::info!(target: requests::LOG_TARGET, "room {}: a yes from {} lets nobody in: {why}", short(&room.group), short(&from));
                Err(refused(&room.group, joiner, &why))
            }
            LetIn::Waits(why) | LetIn::WaitsForProof(why) | LetIn::WaitsForTurn(why) => {
                // Once it can be told, the key is proposed anew: its holder
                // accepts one proposal once.
                let _ = voices.drop_sent_proposal(&room.group, joiner).await;
                let mut all = voices.waiting_answers().await.map_err(store)?;
                if !all.iter().any(|w| w.room == room.group && w.key == joiner) {
                    all.sort_by_key(|w| w.since_ms);
                    for old in all.iter().take((all.len() + 1).saturating_sub(ANSWERS_WAITING)) {
                        let _ = voices.drop_waiting_answer(&old.room, &old.key).await;
                        let _ = voices.drop_offer(&old.room, &old.key).await;
                    }
                    let now = now_ms();
                    let w = WaitingAnswer { room: room.group.clone(), key: joiner.to_owned(), since_ms: now, asked_ms: now, asks: 0 };
                    voices.put_waiting_answer(&w).await.map_err(store)?;
                    tracing::info!(target: requests::LOG_TARGET, "room {}: a yes from {} waits, and nobody is let in: {why}", short(&room.group), short(&from));
                    if for_proof {
                        // Whose their node is, or a key of their device to
                        // challenge: another device of the inviter's may hold
                        // neither.
                        let host = self.clone();
                        crate::workload::spawn_carried(async move { host.ask_for_rows(&from, "a yes that waits").await });
                    }
                }
                Err(refused(&room.group, joiner, &why))
            }
        }
    }

    /// `theirs`: the yes was the invited person's, as far as can be told.
    async fn let_go(&self, w: &WaitingAnswer, theirs: bool, why: &str) {
        let Ok(voices) = self.voices().await else { return };
        if let Some(from) = voices.offer(&w.room, &w.key).await.ok().flatten().and_then(|o| behind(&o).0) {
            self.sent_invitation_lapsed(&w.room, &from, theirs).await;
        }
        let _ = voices.drop_turn(&w.room, &w.key).await;
        let _ = voices.drop_waiting_answer(&w.room, &w.key).await;
        let _ = voices.drop_offer(&w.room, &w.key).await;
        let _ = voices.drop_sent_proposal(&w.room, &w.key).await;
        tracing::info!(target: requests::LOG_TARGET, "room {}: a yes that waited is let go: {why}", short(&w.room));
    }

    /// The answers that waited, asked again (with every mail pass).
    pub(super) async fn settle_waiting_answers(&self, person: &Writer) {
        let Ok(voices) = self.voices().await else { return };
        for mut w in voices.waiting_answers().await.unwrap_or_default() {
            let now = now_ms();
            if now.saturating_sub(w.since_ms) > ANSWER_WAITS_MS {
                self.let_go(&w, true, "its time is over; a new invitation can be answered").await;
                continue;
            }
            let Ok(Some(offer)) = voices.offer(&w.room, &w.key).await else {
                let _ = voices.drop_waiting_answer(&w.room, &w.key).await;
                continue;
            };
            let Ok(Some(room)) = self.view(&w.room).await else { continue };
            match self.may_let_in(&room, &w.key, &offer, Some(w.since_ms)).await {
                LetIn::Yes => match self.on_key_offer(person, &room, &w.key, &offer).await {
                    Ok(()) => {
                        let _ = voices.drop_waiting_answer(&w.room, &w.key).await;
                        self.connect_answered(&offer).await;
                        self.note(format!("an answer for {} that waited is acted on", w.room));
                    }
                    // The store, or the room's rows, for a moment.
                    Err(r) if r.status == 503 => {}
                    Err(r) => {
                        self.note(format!("an answer for {} that waited is not acted on: {r}", w.room));
                        self.let_go(&w, true, "it does not let its key in").await;
                    }
                },
                LetIn::No(why) => {
                    self.note(format!("an answer for {} that waited: {why}", w.room));
                    self.let_go(&w, false, "it is not the invited person's").await;
                }
                // The challenge may have been lost with its envelope: once more.
                LetIn::WaitsForProof(_) if next_challenge_ms(w.asks).is_some_and(|ms| now.saturating_sub(w.asked_ms) > ms) => {
                    self.bindings.drop_pending(&w.room, &w.key);
                    w.asked_ms = now;
                    w.asks += 1;
                    let _ = voices.put_waiting_answer(&w).await;
                }
                LetIn::Waits(_) | LetIn::WaitsForProof(_) | LetIn::WaitsForTurn(_) => {}
            }
        }
    }

    /// `joiner` was let into `room` by the acceptance of `proposal`: that one,
    /// and every invitation of the person's into the room so far, is answered.
    pub(super) async fn was_let_in(&self, room: &str, joiner: &str, proposal: &RowId) {
        let Ok(voices) = self.voices().await else { return };
        let mut done = vec![*proposal];
        let offer = voices.offer(room, joiner).await.ok().flatten();
        if let Some(person) = offer.as_ref().and_then(|o| behind(o).0) {
            done.extend(self.invitations_of(room, &person).await.unwrap_or_default().into_iter().map(|(id, _)| id));
        }
        for id in done {
            if let Err(e) = voices.set_flag(&used(&id)).await {
                tracing::warn!(error = %e, "rooms: that an invitation was answered is not kept; only the room's rows say so");
            }
        }
        let _ = voices.drop_offer(room, joiner).await;
        let _ = voices.drop_turn(room, joiner).await;
        let _ = voices.drop_waiting_answer(room, joiner).await;
        let _ = voices.drop_sent_proposal(room, joiner).await;
        voices.forget_sent("propose", room, Some(joiner)).await;
    }
}

impl RoomsHost {
    /// TEST ONLY: say yes to `inviter` for `room` with no invitation held here.
    #[doc(hidden)]
    pub async fn say_yes_for_test(&self, person: &Writer, room: &str, inviter: &str) -> Result<String, Refusal> {
        let kem = self.kem_of(inviter).await?.ok_or_else(|| store("no record of the inviting key is held"))?;
        let inv = Invitation {
            room: room.to_owned(),
            name: None,
            private: true,
            inviter: inviter.to_owned(),
            inviter_kem: hex::encode(kem),
            founding: String::new(),
            proposal_row: hex::encode([0u8; 32]),
            received_at_ms: now_ms(),
            pair_with: None,
            inviter_person: None,
            claims: Vec::new(),
        };
        self.answer_as(person, inv, true).await
    }
}

/// The refusal ends in this node's notes; nothing is sent to who answered.
fn refused(room: &str, joiner: &str, why: &str) -> Refusal {
    Refusal::new(409, "membership.acceptance_answers_no_proposal_of_ours", format!("{room}: {joiner} is not let in: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_persist::federation::edition2::names::Name;

    fn row(id: u8, dimension: &str, at: u64, member: Option<&str>, names: &[u8]) -> AdmittedRow {
        let mut m = vec![
            (Value::Text("dimension".into()), Value::Text(dimension.into())),
            (Value::Text("group".into()), Value::Text("room-1".into())),
        ];
        if let Some(k) = member {
            m.push((Value::Text("member".into()), Value::Text(k.into())));
        }
        AdmittedRow {
            row_id: RowId([id; 32]),
            statement_id: [id; 32],
            kid: [0; 32],
            iss: "urn:alice".into(),
            sub: member.unwrap_or("urn:bob").into(),
            row_type: "scores".into(),
            family: "membership:.stage".into(),
            author: None,
            asserted_at_ms: at,
            payload: Value::Map(m),
            names: names.iter().map(|n| Name { role: "head".into(), row: RowId([*n; 32]) }).collect(),
            role: None,
            bytes: Vec::new(),
        }
    }

    /// One is let in at a time, and a turn that does not come ends before the
    /// answer's own time does.
    #[test]
    fn an_answer_waits_its_turn_for_a_while() {
        assert!(waits_its_turn(10_000, 10_000) && waits_its_turn(10_000, 10_000 + ONE_AT_A_TIME_MS - 1));
        assert!(!waits_its_turn(10_000, 10_000 + ONE_AT_A_TIME_MS));
        assert!(waits_its_turn(10_000, 9_000), "a clock put back");
        assert!(ONE_AT_A_TIME_MS < ANSWER_WAITS_MS, "it is still there when it goes ahead");
    }

    /// An invitation counts only when it is newer than the last time the person
    /// was let in, left or was removed. One that names that row is newer whatever
    /// the two clocks say.
    #[test]
    fn an_invitation_is_newer_than_the_last_move() {
        for dimension in [WIDENING_DIMENSION, REMOVAL_DIMENSION, RESIGNATION_DIMENSION] {
            let moved = row(1, dimension, 1_000, Some("urn:key"), &[]);
            assert!(moves(&moved, "room-1", "urn:key"));
            assert!(!moves(&moved, "room-2", "urn:key") && !moves(&moved, "room-1", "urn:other"));
            assert!(!is_newer(&row(2, PROPOSAL_DIMENSION, 900, None, &[]), &moved));
            assert!(!is_newer(&row(2, PROPOSAL_DIMENSION, 1_000, None, &[]), &moved));
            assert!(is_newer(&row(2, PROPOSAL_DIMENSION, 1_001, None, &[]), &moved));
            assert!(is_newer(&row(2, PROPOSAL_DIMENSION, 900, None, &[1]), &moved), "it names the leave");
        }
        assert!(!moves(&row(1, "membership:acceptance:v1", 1, Some("urn:key"), &[]), "room-1", "urn:key"));
    }
}
