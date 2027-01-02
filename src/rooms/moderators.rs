//! **Who moderates a room, and a room nobody moderates** (CC 4.5.4, 4.5.13;
//! CIRISServer#1111, #1126).
//!
//! From kernel 0.13 a community without a living moderator is LOCKED: what is
//! there stays readable, and nobody can be let in, removed or given a duty until
//! there is a moderator again. The founder is the only one there is at first, so
//! a room is locked once they leave.
//!
//! - **A chat of two** goes on in a new room of two ([`super::one_chat`],
//!   `Room::locked`): founded when either of them opens it to write or writes,
//!   never by itself. The old room stays readable and its messages stay in the
//!   one chat.
//! - **A group** chooses a new one ([`super::election`]).
//! - It can have a second moderator before that: one offers it to a
//!   member ([`RoomsHost::offer_duty`]) and the member accepts
//!   ([`RoomsHost::accept_duty`]). With two moderators or more, more than half of
//!   them have to agree to a further one; each says so with the same offer.
//! - **With the duty go two others**: to remove something for everybody (`takedown`,
//!   [`super::takedown`]) and to decide an appeal against that (`review`,
//!   [`super::appeal`]), each in a row of its own that is accepted with the first.
//! - **A moderator is an adult, and says so** (CIRISServer#1184): the acceptance is a
//!   row of their own that states `adult`. Who accepted without it
//!   holds the duty until the kernel asks for it, and is asked before that
//!   ([`RoomsHost::statement_owed`]). It is their word: nothing signs it by itself, and
//!   a device that holds a band of a minor for its person signs none.

use std::collections::{BTreeMap, BTreeSet};

use ciris_persist::ask::produce::{self as pr, DutyConferral, GroupKind};
use ciris_persist::ask::seats;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::{self, Value};

use super::{family_of_dimension, first_statement, now_ms, row_hex, rows, said, text_of, voice_entries, write_failed, Refusal, RoomView, RoomsHost, Writer, FOUNDING_DUTY};

const ACCEPTANCE: &str = "membership:acceptance:v1";

/// Each duty of a room, with the keys that hold it now.
pub type Duties = BTreeMap<String, BTreeSet<String>>;

/// An offer of the duty that has not become a seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DutyOffer {
    /// The row.
    pub row: RowId,
    /// Whom it is offered to (their key in the room).
    pub to: String,
    /// Which moderators offered it.
    pub by: BTreeSet<String>,
    /// They accepted.
    pub accepted: bool,
}

/// The moderators of a room now, and what is offered.
#[derive(Clone, Debug, Default)]
pub struct Moderators {
    /// Their keys in the room.
    pub now: BTreeSet<String>,
    /// Nobody holds any duty: the room is locked.
    pub locked: bool,
    /// Offered, and not a seat yet.
    pub offers: Vec<DutyOffer>,
}

impl RoomsHost {
    /// Whether `room` is locked, asked of persist only where nobody its founding
    /// names is a member with the duty any more: nearly every room has its founder. A room whose
    /// rows are not all here is not known to be, and nothing is done for one that
    /// is not known to be.
    pub(crate) async fn is_locked(&self, room: &RoomView) -> bool {
        let founders = room.duty_holders.values().flatten().filter(|k| room.roster.contains(k));
        if founders.clone().next().is_some() && !self.lost_a_duty(room, founders).await {
            return false;
        }
        match self.nobody_moderates(&room.group).await {
            Ok(locked) => locked,
            Err(e) => {
                tracing::debug!(error = %e, room = %crate::connect_requests::short(&room.group), "whether a room has a moderator does not read yet; it counts as having one");
                false
            }
        }
    }

    /// Whether something here ends a duty the founding gave: its holder laid it down, or
    /// the members took it. Two looks at an index, for nearly every room without a find.
    async fn lost_a_duty(&self, room: &RoomView, founders: impl Iterator<Item = &String>) -> bool {
        let dir = self.engine.federation_directory();
        if !dir.edition2_rows_naming(&room.founding, "target").await.is_ok_and(|r| r.is_empty()) {
            return true;
        }
        let Some(family) = family_of_dimension("duty_seat:end:v1") else { return false };
        for k in founders {
            if !dir.edition2_statements_about(&family, k).await.is_ok_and(|r| r.is_empty()) {
                return true;
            }
        }
        false
    }

    /// Each duty of `room` with its holders now; as the founding names them while
    /// the rows are not all here.
    pub(crate) async fn duties_now(&self, room: &RoomView) -> BTreeMap<String, Vec<String>> {
        match self.duties(&room.group).await {
            Ok(held) => held.into_iter().filter(|(_, k)| !k.is_empty()).map(|(d, k)| (d, k.into_iter().collect())).collect(),
            Err(_) => room.duty_holders.clone(),
        }
    }

    /// Persist's word on the lock (`ask::elections::room_election`), and not a look
    /// at the holders: any duty keeps a room open, and a holder with no live key
    /// left is none.
    async fn nobody_moderates(&self, group: &str) -> Result<bool, seats::AskError> {
        let gid = seats::group_id32(group).ok_or(seats::AskError::NoRoom)?;
        ciris_persist::ask::elections::room_election(self.engine.federation_directory().as_ref(), &gid).await.map(|e| e.locked)
    }

    /// Persist's reading, kept until a statement changes: the list asks it of
    /// every group.
    pub(super) async fn duties(&self, group: &str) -> Result<Duties, seats::AskError> {
        let dir = self.engine.federation_directory();
        self.duties.get(dir.as_ref(), group, ciris_persist::ask::in_force::duty_holders(dir.as_ref(), group)).await
    }

    /// The moderators of `room`, and the offers that are open.
    ///
    /// # Errors
    /// 503 `community.undecided`: its rows are not all here.
    pub async fn moderators(&self, room: &RoomView) -> Result<Moderators, Refusal> {
        let undecided = |e: String| said(503, "community.undecided", "The room has no member list yet.", e);
        let dir = self.engine.federation_directory();
        let held = self
            .duties(&room.group)
            .await
            .map_err(|e| undecided(format!("duty_holders({}): {e}", room.group)))?;
        let now = held.get(FOUNDING_DUTY).cloned().unwrap_or_default();
        let mut offers = Vec::new();
        for member in room.roster.iter().filter(|m| !now.contains(*m)) {
            for (row, mut by) in self.offered_to(&room.group, member, FOUNDING_DUTY).await? {
                let accepted = by.remove(member);
                offers.push(DutyOffer { row, to: member.clone(), by, accepted });
            }
        }
        let locked = self.nobody_moderates(&room.group).await.map_err(|e| undecided(e.to_string()))?;
        Ok(Moderators { now, locked, offers })
    }

    /// The rows that give `member` the `duty` in `group` and were not taken back, each
    /// with who signed it.
    pub(super) async fn offered_to(&self, group: &str, member: &str, duty: &str) -> Result<BTreeMap<RowId, BTreeSet<String>>, Refusal> {
        let undecided = |e: String| said(503, "community.undecided", "The room has no member list yet.", e);
        let Some(family) = family_of_dimension(ciris_persist::federation::self_at_login::DIMENSION_DELEGATES_TO) else {
            return Err(undecided("the family of a conferral is not registered".to_owned()));
        };
        let dir = self.engine.federation_directory();
        let about = dir.edition2_statements_about(&family, member).await.map_err(|e| undecided(e.to_string()))?;
        let mut of_them: BTreeMap<RowId, BTreeSet<String>> = BTreeMap::new();
        let mut ended = BTreeSet::new();
        for st in &about {
            let Ok(r) = rows::decode_statement(st) else { continue };
            if text_of(&r.payload, "community_id").as_deref() != Some(group) {
                continue;
            }
            if r.row_type == "withdraws" {
                ended.extend(r.names.iter().filter(|n| n.role == "target").map(|n| n.row));
            } else if r.row_type == "delegates_to" && offers(&r.payload, duty) {
                of_them.entry(r.row_id).or_default().insert(r.iss);
            }
        }
        of_them.retain(|row, _| !ended.contains(row));
        for (row, by) in &mut of_them {
            for v in dir.edition2_voices(row).await.map_err(|e| undecided(e.to_string()))? {
                if let Ok(r) = rows::decode_statement(&v) {
                    by.insert(r.iss);
                }
            }
        }
        Ok(of_them)
    }

    /// **The offer that `me`, who moderates `room`, accepted without saying that they
    /// are an adult**; `None` where they said it, or founded the room with the duty.
    ///
    /// # Errors
    /// As [`Self::moderators`].
    pub async fn statement_owed(&self, room: &RoomView, me: &str) -> Result<Option<RowId>, Refusal> {
        if room.duty_holders.values().flatten().any(|k| k == me) {
            return Ok(None);
        }
        let held = self.duties(&room.group).await.map_err(|e| said(503, "community.undecided", "The room has no member list yet.", format!("duty_holders({}): {e}", room.group)))?;
        if !held.get(FOUNDING_DUTY).is_some_and(|k| k.contains(me)) {
            return Ok(None);
        }
        let mut owed = None;
        for (row, by) in self.offered_to(&room.group, me, FOUNDING_DUTY).await? {
            if self.said_adult(&row, me).await? {
                return Ok(None);
            }
            if owed.is_none() || by.contains(me) {
                owed = Some(row);
            }
        }
        Ok(owed)
    }

    async fn said_adult(&self, offer: &RowId, me: &str) -> Result<bool, Refusal> {
        let Some(family) = family_of_dimension(ACCEPTANCE) else { return Ok(false) };
        Ok(self.own_answers(&family, offer, me).await?.iter().any(|a| a.adult))
    }

    /// The acceptance of `offer` that states `adult`.
    async fn say_adult(&self, room: &RoomView, w: &Writer, voice: Option<&super::Voice>, offer: &RowId) -> Result<(), Refusal> {
        let what = "duty_acceptance";
        let head = voice.map(super::Voice::head).transpose().map_err(super::store)?;
        let speaks = self.speaks_as(w, head.as_ref()).await?;
        let d = pr::accept_invitation(&w.pen, GroupKind::Community, &room.group, &offer.0, None, &speaks.room_voice(), &[], now_ms())
            .map_err(|e| write_failed(what, e))?;
        let d = states_adult(&w.pen, &d, ACCEPTANCE).map_err(|e| write_failed(what, e))?;
        let (id, _) = self.sign_put(w, &d, what).await?;
        self.take_round(room, w, &id).await
    }

    /// Offer `member` to moderate `room` with `person`'s key in it; where another
    /// moderator offered it already, agree to that offer.
    ///
    /// # Errors
    /// `community.not_a_moderator` (403), `community.not_a_member` (404),
    /// `community.moderates_already` (409), `community.offered_already` (409).
    pub async fn offer_duty(&self, room: &RoomView, person: &Writer, member: &str) -> Result<RowId, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        let there = self.moderators(room).await?;
        if !there.now.contains(w.iss()) {
            return Err(said(403, "community.not_a_moderator", "Only a moderator of this group can do that.", format!("{} holds no duty in {}", w.iss(), room.group)));
        }
        if !room.roster.iter().any(|k| k == member) {
            return Err(said(404, "community.not_a_member", "That person is not in this room.", format!("{member} is no member of {}", room.group)));
        }
        if there.now.contains(member) {
            return Err(said(409, "community.moderates_already", "That person already moderates this group.", member));
        }
        if let Some(open) = there.offers.iter().find(|o| o.to == member && o.by.contains(w.iss())) {
            return Err(said(409, "community.offered_already", "You have already asked that person to moderate this group.", row_hex(&open.row)));
        }
        // All of it while the caller is still the only one: two give a duty together.
        let mut along = Vec::new();
        for duty in super::takedown::ALONG {
            if self.give_self(room, &w, duty).await? {
                along.push(duty);
            }
        }
        let id = self.give_duty(room, &w, member, FOUNDING_DUTY, None).await?;
        let mut before = id;
        for duty in along {
            before = self.give_duty(room, &w, member, duty, Some(before)).await?;
        }
        Ok(id)
    }

    /// `w` gives `member` the `duty` in `room`, with their own voice in the row another
    /// moderator began, where there is one.
    ///
    /// `before`: the change `w` signed just before this one. This one is built on it, though
    /// it still waits for a voice and is no head of the room yet. Two changes that one
    /// person signs side by side over one head are not both taken: one is void with all
    /// that is built on it, and which one is chance (CC 2.7.8).
    pub(super) async fn give_duty(&self, room: &RoomView, w: &Writer, member: &str, duty: &str, before: Option<RowId>) -> Result<RowId, Refusal> {
        if let Some((open, by)) = self.offered_to(&room.group, member, duty).await?.pop_first() {
            return if by.contains(w.iss()) { Ok(open) } else { self.voice_an_offer(room, w, &open).await };
        }
        let (head, further) = self.heads(&room.group).await?;
        let mut heads = vec![head];
        heads.extend(further);
        let cites = self.counted_cites(room, &heads).await?;
        let d = pr::duty_conferral(
            &w.pen,
            &DutyConferral {
                delegate: member,
                duty,
                valid_until_ms: None,
                room: &room.group,
                head: before.as_ref().map_or(&head, |b| &b.0),
                asserted_at_ms: now_ms(),
                voice_entries: voice_entries(&cites),
            },
        )
        .map_err(|e| write_failed("duty_conferral", e))?;
        let (id, _) = self.sign_put(w, &d, "duty_conferral").await?;
        self.take_round(room, w, &id).await?;
        Ok(id)
    }

    /// Accept the offer `row` that `person` moderates `room`. Answers whether they
    /// do now: with several moderators more than half of them have to have offered.
    /// `adult`: the person said on the screen that they are one. Who moderates already
    /// and did not say it then says it with this, too.
    ///
    /// # Errors
    /// 404 `community.no_such_offer`; 403 `community.moderator_not_an_adult` where this
    /// device holds a band of a minor for them.
    pub async fn accept_duty(&self, room: &RoomView, person: &Writer, row: &RowId, adult: bool) -> Result<bool, Refusal> {
        if crate::self_age::holds_a_minors_band(&self.engine, person.iss()).await.map_err(|e| said(503, "self.age_unreadable", "Your age couldn't be read on this device right now.", e))? {
            return Err(not_an_adult());
        }
        let (w, voice) = self.writer_in(room, person).await?;
        let there = self.moderators(room).await?;
        if there.now.contains(w.iss()) {
            if adult && self.statement_owed(room, w.iss()).await? == Some(*row) {
                self.say_adult(room, &w, voice.as_ref(), row).await?;
            }
            self.accept_along(room, &w, voice.as_ref(), adult).await?;
            return Ok(true);
        }
        let Some(offer) = there.offers.iter().find(|o| o.row == *row && o.to == w.iss()) else {
            return Err(said(404, "community.no_such_offer", "That offer isn't there any more.", format!("{} offers {} nothing in {}", row_hex(row), w.iss(), room.group)));
        };
        if adult && !self.said_adult(row, w.iss()).await? {
            self.say_adult(room, &w, voice.as_ref(), row).await?;
        }
        // Releases before 0.7.14 read the second signature on the offer.
        if !offer.accepted {
            self.voice_an_offer(room, &w, row).await?;
        }
        self.accept_along(room, &w, voice.as_ref(), adult).await?;
        Ok(self.moderators(room).await?.now.contains(w.iss()))
    }

    /// The duties that go along with the offer to moderate.
    async fn accept_along(&self, room: &RoomView, w: &Writer, voice: Option<&super::Voice>, adult: bool) -> Result<(), Refusal> {
        for duty in super::takedown::ALONG {
            for (row, by) in self.offered_to(&room.group, w.iss(), duty).await? {
                if adult && !self.said_adult(&row, w.iss()).await? {
                    self.say_adult(room, w, voice, &row).await?;
                }
                if !by.contains(w.iss()) {
                    self.voice_an_offer(room, w, &row).await?;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn voice_an_offer(&self, room: &RoomView, w: &Writer, row: &RowId) -> Result<RowId, Refusal> {
        let st = first_statement(&self.engine, row).await?.ok_or_else(|| write_failed("further_voice", "no statement of the row is held"))?;
        let d = pr::further_voice(&st, &w.pen).map_err(|e| write_failed("further_voice", e))?;
        let (id, _) = self.sign_put(w, &d, "further_voice").await?;
        self.take_round(room, w, &id).await?;
        Ok(id)
    }

    /// Every voice of `row` to the others now, and not with the next round.
    pub(super) async fn take_round(&self, room: &RoomView, w: &Writer, row: &RowId) -> Result<(), Refusal> {
        if room.private {
            let to: Vec<String> = room.roster.iter().filter(|k| k.as_str() != w.iss()).cloned().collect();
            let sts = self.voices_of_row(row).await?;
            self.carry_to(&room.group, &to, &sts).await;
        }
        Ok(())
    }
}

/// Only an adult moderates.
pub(crate) fn not_an_adult() -> Refusal {
    said(403, "community.moderator_not_an_adult", "Only an adult can moderate a group.", "a minor's band is held, or the person said that they are none")
}

/// `draft`, an acceptance of `dimension`, with `adult: true` among its members. An answer
/// to a duty's offer names no `group_kind` and no `group`: those belong to an answer to an
/// invitation (CIRISServer#1184).
pub(super) fn states_adult(pen: &pr::Pen, draft: &super::Draft, dimension: &str) -> Result<super::Draft, String> {
    let Value::Map(mut m) = cde::decode(&draft.payload).map_err(|e| e.to_string())? else {
        return Err("the acceptance's payload is no map".into());
    };
    m.retain(|(k, _)| !matches!(k.as_text(), Some("group_kind" | "group")));
    m.push((Value::Text("adult".into()), Value::Bool(true)));
    m.sort_by_key(|(k, _)| cde::encode(k));
    let family = family_of_dimension(dimension).ok_or("the family of an acceptance is not registered")?;
    ciris_persist::federation::edition2::emit::draft_row(
        &pen.kid,
        &pen.iss,
        &pen.iss,
        ciris_persist::federation::types::attestation_type::SCORES,
        &family,
        &Value::Map(m),
    )
    .map_err(|e| e.to_string())
}

fn offers(p: &Value, duty: &str) -> bool {
    p.get_text("scope").and_then(|v| v.as_array()).is_some_and(|s| s.len() == 1 && s[0].as_text() == Some(duty))
}
