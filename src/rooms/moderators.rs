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
//! - **A group** can have a second moderator before that: one offers it to a
//!   member ([`RoomsHost::offer_duty`]) and the member accepts
//!   ([`RoomsHost::accept_duty`]). With two moderators or more, more than half of
//!   them have to agree to a further one; each says so with the same offer.

use std::collections::{BTreeMap, BTreeSet};

use ciris_persist::ask::produce::{self as pr, DutyConferral};
use ciris_persist::ask::seats;
use ciris_persist::federation::edition2::names::RowId;

use super::{family_of_dimension, first_statement, now_ms, row_hex, rows, said, text_of, voice_entries, write_failed, Refusal, RoomView, RoomsHost, Writer, FOUNDING_DUTY};

/// The reason id of whatever a room without a moderator cannot do.
pub const LOCKED: &str = "community.locked";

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
    /// names is a member any more: nearly every room has its founder. A room whose
    /// rows are not all here is not known to be, and nothing is done for one that
    /// is not known to be.
    pub(crate) async fn is_locked(&self, room: &RoomView) -> bool {
        if room.duty_holders.values().flatten().any(|k| room.roster.contains(k)) {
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
    async fn duties(&self, group: &str) -> Result<Duties, seats::AskError> {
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
        let Some(family) = family_of_dimension(ciris_persist::federation::self_at_login::DIMENSION_DELEGATES_TO) else {
            return Err(undecided("the family of a conferral is not registered".to_owned()));
        };
        let mut offers = Vec::new();
        for member in room.roster.iter().filter(|m| !now.contains(*m)) {
            let about = dir.edition2_statements_about(&family, member).await.map_err(|e| undecided(e.to_string()))?;
            let mut of_them: BTreeMap<RowId, BTreeSet<String>> = BTreeMap::new();
            let mut ended = BTreeSet::new();
            for st in &about {
                let Ok(r) = rows::decode_statement(st) else { continue };
                if text_of(&r.payload, "community_id").as_deref() != Some(room.group.as_str()) {
                    continue;
                }
                if r.row_type == "withdraws" {
                    ended.extend(r.names.iter().filter(|n| n.role == "target").map(|n| n.row));
                } else if r.row_type == "delegates_to" && offers_moderating(&r.payload) {
                    of_them.entry(r.row_id).or_default().insert(r.iss);
                }
            }
            for (row, mut by) in of_them.into_iter().filter(|(row, _)| !ended.contains(row)) {
                for v in dir.edition2_voices(&row).await.map_err(|e| undecided(e.to_string()))? {
                    if let Ok(r) = rows::decode_statement(&v) {
                        by.insert(r.iss);
                    }
                }
                let accepted = by.remove(member);
                offers.push(DutyOffer { row, to: member.clone(), by, accepted });
            }
        }
        let locked = self.nobody_moderates(&room.group).await.map_err(|e| undecided(e.to_string()))?;
        Ok(Moderators { now, locked, offers })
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
            return Err(said(404, "community.not_a_member", "That person isn't in this group.", format!("{member} is no member of {}", room.group)));
        }
        if there.now.contains(member) {
            return Err(said(409, "community.moderates_already", "That person already moderates this group.", member));
        }
        if let Some(open) = there.offers.iter().find(|o| o.to == member) {
            if open.by.contains(w.iss()) {
                return Err(said(409, "community.offered_already", "You have already asked that person to moderate this group.", row_hex(&open.row)));
            }
            return self.voice_an_offer(room, &w, &open.row).await;
        }
        let (head, further) = self.heads(&room.group).await?;
        let mut heads = vec![head];
        heads.extend(further);
        let cites = self.counted_cites(room, &heads).await?;
        let d = pr::duty_conferral(
            &w.pen,
            &DutyConferral {
                delegate: member,
                duty: FOUNDING_DUTY,
                valid_until_ms: None,
                room: &room.group,
                head: &head,
                asserted_at_ms: now_ms(),
                voice_entries: voice_entries(&cites),
            },
        )
        .map_err(|e| write_failed("duty_conferral", e))?;
        let (id, _) = self.sign_put(&w, &d, "duty_conferral").await?;
        self.take_round(room, &w, &id).await?;
        Ok(id)
    }

    /// Accept the offer `row` that `person` moderates `room`. Answers whether they
    /// do now: with several moderators more than half of them have to have offered.
    ///
    /// # Errors
    /// 404 `community.no_such_offer`.
    pub async fn accept_duty(&self, room: &RoomView, person: &Writer, row: &RowId) -> Result<bool, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        let there = self.moderators(room).await?;
        if there.now.contains(w.iss()) {
            return Ok(true);
        }
        let Some(offer) = there.offers.iter().find(|o| o.row == *row && o.to == w.iss()) else {
            return Err(said(404, "community.no_such_offer", "That offer isn't there any more.", format!("{} offers {} nothing in {}", row_hex(row), w.iss(), room.group)));
        };
        if !offer.accepted {
            self.voice_an_offer(room, &w, row).await?;
        }
        Ok(self.moderators(room).await?.now.contains(w.iss()))
    }

    async fn voice_an_offer(&self, room: &RoomView, w: &Writer, row: &RowId) -> Result<RowId, Refusal> {
        let st = first_statement(&self.engine, row).await?.ok_or_else(|| write_failed("further_voice", "no statement of the row is held"))?;
        let d = pr::further_voice(&st, &w.pen).map_err(|e| write_failed("further_voice", e))?;
        let (id, _) = self.sign_put(w, &d, "further_voice").await?;
        self.take_round(room, w, &id).await?;
        Ok(id)
    }

    /// Every voice of `row` to the others now, and not with the next round.
    async fn take_round(&self, room: &RoomView, w: &Writer, row: &RowId) -> Result<(), Refusal> {
        if room.private {
            let to: Vec<String> = room.roster.iter().filter(|k| k.as_str() != w.iss()).cloned().collect();
            let sts = self.voices_of_row(row).await?;
            self.carry_to(&room.group, &to, &sts).await;
        }
        Ok(())
    }
}

fn offers_moderating(p: &ciris_verify_core::cde::Value) -> bool {
    p.get_text("scope").and_then(|v| v.as_array()).is_some_and(|s| s.len() == 1 && s[0].as_text() == Some(FOUNDING_DUTY))
}
