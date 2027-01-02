//! **A group chooses its moderator, and takes the duty from one** (CC 4.5.13, 4.5.5;
//! CIRISServer#1183).
//!
//! A group whose last moderator went is locked: it is read, and nobody writes, comes in or
//! is taken out. Until 0.7.14 it stayed so. Now its members choose:
//!
//! - Each ranks up to three of them ([`RoomsHost::vote_for_moderator`]), or says that they
//!   don't want it ([`RoomsHost::decline_moderating`]).
//! - Once everybody voted, or a day after the vote began, the one who won is asked, and
//!   moderates with their own word ([`RoomsHost::accept_election`]). Who says nothing for
//!   another day is passed over.
//! - A day is closed by the device of a member, which says when it began to count and when
//!   it was over ([`RoomsHost::settle_elections`]).
//!
//! A moderator lays the duty down and stays a member ([`RoomsHost::lay_duty_down`]), and the
//! others take it from one who doesn't ([`RoomsHost::recall`]): more than two thirds of
//! them, or most of the other moderators.
//!
//! Who won, whether it is over and what the winner's word names is all Persist's answer
//! ([`ciris_persist::ask::elections`]). Nothing is counted here.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};

use ciris_persist::ask::elections::{self as pe, DutySeat, Election, ElectionAct, ElectionNow, LayDown};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;

use super::members_check::group_of;
use super::{family_of_dimension, first_statement, now_ms, row_hex, rows, said, store, text_of, voice_entries, write_failed, Digest32, Draft, Pen, Refusal, RoomView, RoomsHost, Voice, Writer, FOUNDING_DUTY};

const BALLOT: &str = "ballot:moderator:v1";
const ACCEPTANCE: &str = "ballot:moderator_acceptance:v1";
const SEAT_END: &str = "duty_seat:end:v1";

/// The vote's day, and the winner's.
const DAY_MS: i64 = 86_400_000;
/// A day somebody else began is waited for this much longer before this device begins one
/// of its own: theirs may be off.
const LATE_MS: i64 = 2 * 3_600_000;

/// The store takes no row that closes a day (CIRISVerify#461). The same program answers the
/// same again, so it is asked once. Until then a vote ends when everybody voted.
static NO_DAYS_HERE: AtomicBool = AtomicBool::new(false);

/// The vote of a group without a moderator, as one member sees it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ElectionView {
    /// The same on every device.
    pub election_id: String,
    /// Who can be chosen, by their keys in the room.
    pub candidates: Vec<String>,
    /// How many may vote.
    pub voters: usize,
    /// Who voted.
    pub voted: Vec<String>,
    /// So many votes at least.
    pub needed: usize,
    /// Who is ahead. Another vote can change it while `over` is false.
    pub leads: Option<String>,
    /// The vote is over, and `leads` is asked whether they want to.
    pub over: bool,
    /// When the vote's day ends, ms. Null: no device counts one.
    pub ends_at_ms: Option<i64>,
    /// The caller's own vote, best first.
    pub my_ranks: Vec<String>,
    /// The caller doesn't want to moderate.
    pub i_declined: bool,
    /// The caller won, and is asked.
    pub i_won: bool,
}

/// The members are taking the duty from a moderator.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecallView {
    /// The first row of it, hex.
    pub attestation_id: String,
    /// The moderator.
    pub key_id: String,
    /// Who agreed so far.
    pub agreed: Vec<String>,
    /// The caller is among them.
    pub i_agreed: bool,
}

/// One duty of a holder that some members want to end.
struct Recall {
    row: RowId,
    duty: String,
    by: BTreeSet<String>,
}

/// What the rows of an election are, as they change what waits for a person.
pub(super) fn may_change_one(family: &str) -> bool {
    [BALLOT, ACCEPTANCE, "ballot:moderator_decline:v1", SEAT_END, super::REMOVAL_DIMENSION]
        .iter()
        .any(|d| family_of_dimension(d).as_deref() == Some(family))
}

fn undecided(what: &str, e: impl std::fmt::Display) -> Refusal {
    said(503, "community.undecided", "The room has no member list yet.", format!("{what}: {e}"))
}

fn no_vote(room: &RoomView) -> Refusal {
    said(409, "community.has_a_moderator", "This group has a moderator, so there is no vote.", room.group.clone())
}

/// The election a row names (`election_id`).
fn names_election(p: &Value) -> Option<Digest32> {
    match p.get_text("election_id")?.as_array()? {
        [_, d] => Digest32::try_from(d.as_bytes()?).ok(),
        _ => None,
    }
}

impl RoomsHost {
    /// The election of `room`; `None` where it has a moderator.
    async fn election_now(&self, room: &RoomView) -> Result<Option<ElectionNow>, Refusal> {
        if !self.is_locked(room).await {
            return Ok(None);
        }
        pe::election_now(self.engine.federation_directory().as_ref(), &group_of(room)?)
            .await
            .map_err(|e| undecided("persist ask::elections::election_now", e))
    }

    /// **How the vote of `room` stands**, as `person` sees it. `None`: it has a moderator.
    ///
    /// # Errors
    /// 503 `community.undecided`: its rows are not all here.
    pub async fn election(&self, room: &RoomView, person: &str) -> Result<Option<ElectionView>, Refusal> {
        let Some(e) = self.election_now(room).await? else { return Ok(None) };
        let me = self.speaker(room, person).await?.unwrap_or_default();
        let out = |k: &String| e.declined.contains(k) || e.passed.contains(k);
        let mut ends = None;
        for w in e.windows.iter().filter(|w| w.candidate.is_none() && w.landings.is_empty()) {
            if let Some((_, at)) = self.held_by(&w.held).await? {
                let end = at.saturating_add(DAY_MS);
                ends = Some(ends.map_or(end, |e: i64| e.min(end)));
            }
        }
        Ok(Some(ElectionView {
            election_id: hex::encode(e.election.id),
            candidates: room.roster.iter().filter(|k| e.electorate.contains(*k) && !out(k)).cloned().collect(),
            voters: e.electorate.len(),
            voted: e.voted.iter().cloned().collect(),
            needed: e.floor,
            over: e.may_accept,
            ends_at_ms: ends.filter(|_| !e.may_accept),
            my_ranks: self.own_ballots(&e.election.id, &me).await?.pop().map(|(_, ranks)| ranks).unwrap_or_default(),
            i_declined: e.declined.contains(&me),
            i_won: e.may_accept && e.winner.as_ref() == Some(&me),
            leads: e.winner,
        }))
    }

    /// **Vote**: up to three members, best first. Another vote takes the earlier one back.
    ///
    /// # Errors
    /// 409 `community.has_a_moderator`; 400 `community.ranks_malformed`; 409
    /// `community.not_a_candidate`.
    pub async fn vote_for_moderator(&self, room: &RoomView, person: &Writer, ranks: &[String]) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let e = self.election_now(room).await?.ok_or_else(|| no_vote(room))?;
        let once: BTreeSet<&String> = ranks.iter().collect();
        if ranks.is_empty() || ranks.len() > pe::RANKS || once.len() != ranks.len() {
            return Err(said(400, "community.ranks_malformed", "Choose one to three people, each of them once.", format!("{} ranks", ranks.len())));
        }
        if let Some(k) = ranks.iter().find(|k| !e.electorate.contains(*k) || e.declined.contains(*k) || e.passed.contains(*k)) {
            return Err(said(409, "community.not_a_candidate", "One of the people you chose can't be chosen any more.", k.clone()));
        }
        let mut there = None;
        for (row, old) in self.own_ballots(&e.election.id, w.iss()).await? {
            if old == ranks && there.is_none() {
                there = Some(row);
                continue;
            }
            let back = self.retract(room, person, &row, false).await?;
            self.take_round(room, &w, &back).await?;
        }
        match there {
            Some(row) => Ok(row),
            None => self.put_in_election(room, &w, voice.as_ref(), &e.election, now_ms(), "ballot", |pen, act| pe::ballot(pen, act, ranks)).await,
        }
    }

    /// **The member doesn't want to moderate**: the count goes on without them, and their
    /// own vote still counts. It can't be taken back in this election.
    ///
    /// # Errors
    /// 409 `community.has_a_moderator`.
    pub async fn decline_moderating(&self, room: &RoomView, person: &Writer) -> Result<(), Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let e = self.election_now(room).await?.ok_or_else(|| no_vote(room))?;
        if !e.declined.contains(w.iss()) {
            self.put_in_election(room, &w, voice.as_ref(), &e.election, now_ms(), "decline", pe::decline).await?;
        }
        Ok(())
    }

    /// **The winner takes the duty**, and says that they are an adult: the caller asked them
    /// on the screen. Answers whether they moderate now.
    ///
    /// # Errors
    /// 403 `community.moderator_not_an_adult`; 409 `community.has_a_moderator`; 409
    /// `community.not_elected`.
    pub async fn accept_election(&self, room: &RoomView, person: &Writer) -> Result<bool, Refusal> {
        if crate::self_age::holds_a_minors_band(&self.engine, person.iss()).await.map_err(|e| said(503, "self.age_unreadable", "Your age couldn't be read on this device right now.", e))? {
            return Err(super::moderators::not_an_adult());
        }
        let (w, voice) = self.writer_in(room, person).await?;
        let Some(e) = self.election_now(room).await? else {
            // Their other device said it already.
            return match self.moderators(room).await?.now.contains(w.iss()) {
                true => Ok(true),
                false => Err(no_vote(room)),
            };
        };
        if !e.may_accept || e.winner.as_deref() != Some(w.iss()) {
            return Err(said(409, "community.not_elected", "You haven't been chosen to moderate this group.", format!("{} leads, over: {}", e.winner.as_deref().unwrap_or("nobody"), e.may_accept)));
        }
        // From rc26 on an acceptance without the statement takes no duty seat (#1184).
        let accept = |pen: &Pen, act: &ElectionAct<'_>| {
            let d = pe::acceptance(pen, act, &e.counted())?;
            super::moderators::states_adult(pen, &d, ACCEPTANCE).map_err(ciris_persist::federation::Error::InvalidArgument)
        };
        self.put_in_election(room, &w, voice.as_ref(), &e.election, now_ms(), "acceptance", accept).await?;
        Ok(self.moderators(room).await?.now.contains(w.iss()))
    }

    /// Sign a row of an election and send it to the others.
    #[allow(clippy::too_many_arguments)]
    async fn put_in_election(
        &self,
        room: &RoomView,
        w: &Writer,
        voice: Option<&Voice>,
        election: &Election,
        asserted_at_ms: u64,
        what: &'static str,
        draft: impl FnOnce(&Pen, &ElectionAct<'_>) -> Result<Draft, ciris_persist::federation::Error>,
    ) -> Result<RowId, Refusal> {
        let (_, speaks) = self.act_facts(room, w, voice).await?;
        let act = ElectionAct { group: &room.group, election, voice: speaks.room_voice(), asserted_at_ms };
        let d = draft(&w.pen, &act).map_err(|e| write_failed(what, e))?;
        let (id, _) = self.sign_put(w, &d, what).await?;
        self.take_round(room, w, &id).await?;
        Ok(id)
    }

    /// The votes `me` cast in `election` and did not take back.
    async fn own_ballots(&self, election: &Digest32, me: &str) -> Result<Vec<(RowId, Vec<String>)>, Refusal> {
        let Some(family) = family_of_dimension(BALLOT) else { return Ok(Vec::new()) };
        let dir = self.engine.federation_directory();
        let mut out = Vec::new();
        for id in dir.edition2_rows_authored_in_family(&family, me).await.map_err(store)? {
            let Some(r) = self.row_here(&id).await? else { continue };
            if text_of(&r.payload, "dimension").as_deref() != Some(BALLOT) || names_election(&r.payload) != Some(*election) || self.took_back(&id, me).await? {
                continue;
            }
            let ranks = r.payload.get_text("ranks").and_then(Value::as_array).map(|a| a.iter().filter_map(|k| k.as_text().map(str::to_owned)).collect());
            out.push((id, ranks.unwrap_or_default()));
        }
        Ok(out)
    }

    /// The key that signed the row `id`, and when it says it did.
    async fn held_by(&self, id: &RowId) -> Result<Option<(Digest32, i64)>, Refusal> {
        Ok(self.row_here(id).await?.map(|r| (r.kid, i64::try_from(r.asserted_at_ms).unwrap_or(i64::MAX))))
    }

    /// **What this device owes the votes** in the groups of `person`: it begins a day where
    /// nobody did, and says when its own is over. `now_ms` is the time it is, and a test's
    /// way past a day. Answers how much was done.
    ///
    /// # Errors
    /// The rooms can't be listed. One that doesn't read stops no other.
    pub async fn settle_elections(&self, person: &Writer, now_ms: i64) -> Result<usize, Refusal> {
        let mut done = 0;
        if NO_DAYS_HERE.load(Ordering::Relaxed) {
            return Ok(done);
        }
        for room in self.rooms_of(person.iss()).await? {
            if !self.is_locked(&room).await || self.pair_with(&room.group).await.is_some() {
                continue;
            }
            match self.settle_election(&room, person, now_ms).await {
                Ok(n) => done += n,
                Err(e) if e.detail.contains("malformed:refs") => {
                    NO_DAYS_HERE.store(true, Ordering::Relaxed);
                    tracing::info!(detail = %e.detail, "a vote for a moderator ends when everybody voted: the store takes no row that closes its day");
                    break;
                }
                Err(e) => tracing::info!(room = %crate::connect_requests::short(&room.group), reason = e.reason, detail = %e.detail, "a group's vote is looked at again later"),
            }
        }
        Ok(done)
    }

    async fn settle_election(&self, room: &RoomView, person: &Writer, now: i64) -> Result<usize, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let Some(e) = self.election_now(room).await? else { return Ok(0) };
        // The winner's day once there is one, the vote's before. The own day to answer is
        // another member's to count.
        let whose = e.winner.as_ref().filter(|_| e.may_accept);
        let closed = e.windows.iter().any(|x| x.candidate.is_none() && !x.landings.is_empty());
        if whose.is_some_and(|k| k == w.iss()) || (whose.is_none() && closed) {
            return Ok(0);
        }
        let at = u64::try_from(now).unwrap_or_default();
        let mut counted_by_another = false;
        for x in e.windows.iter().filter(|x| x.candidate.as_ref() == whose) {
            let Some((kid, began)) = self.held_by(&x.held).await? else { continue };
            let run = now.saturating_sub(began);
            if kid != w.pen.kid {
                counted_by_another |= run < DAY_MS + LATE_MS;
                continue;
            }
            if run < DAY_MS {
                return Ok(0);
            }
            self.put_in_election(room, &w, voice.as_ref(), &e.election, at, "election_window_landed", |pen, act| pe::window_landed(pen, act, &x.held)).await?;
            tracing::info!(room = %crate::connect_requests::short(&room.group), winners = whose.is_some(), "a day of a group's vote is over");
            return Ok(1);
        }
        if counted_by_another {
            return Ok(0);
        }
        self.put_in_election(room, &w, voice.as_ref(), &e.election, at, "election_window_held", |pen, act| pe::window_held(pen, act, whose)).await?;
        Ok(1)
    }

    // ─── The duty ends ──────────────────────────────────────────────────────

    /// What `holder` did as a moderator and what stays of it: all, or nothing.
    async fn what_stays(&self, room: &RoomView, holder: &str, keep: bool) -> Result<Vec<RowId>, Refusal> {
        if !keep {
            return Ok(Vec::new());
        }
        pe::acts_of_holder(self.engine.federation_directory().as_ref(), &group_of(room)?, &holder.to_owned())
            .await
            .map_err(|e| undecided("persist ask::elections::acts_of_holder", e))
    }

    async fn heads_now(&self, room: &RoomView) -> Result<Vec<RowId>, Refusal> {
        let (head, further) = self.heads(&room.group).await?;
        Ok(std::iter::once(head).chain(further).map(RowId).collect())
    }

    /// **A moderator lays the duty down** and stays a member. `keep`: what they withheld
    /// stays withheld. Nobody has to agree. Where they were the last, the group is locked
    /// and chooses.
    ///
    /// # Errors
    /// 403 `community.not_a_moderator`.
    pub async fn lay_duty_down(&self, room: &RoomView, person: &Writer, keep: bool) -> Result<(), Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let held = self.duties_held(room, w.iss()).await?;
        if held.is_empty() {
            return Err(said(403, "community.not_a_moderator", "Only a moderator of this group can do that.", format!("{} holds no duty in {}", w.iss(), room.group)));
        }
        let stands = self.what_stays(room, w.iss(), keep).await?;
        // `moderate` last: who still holds it can begin again where this stops halfway.
        for duty in held.iter().filter(|d| *d != FOUNDING_DUTY).chain(held.iter().filter(|d| *d == FOUNDING_DUTY)) {
            for seat in self.seated_by(room, w.iss(), duty).await? {
                if !self.duties_held(room, w.iss()).await?.contains(duty) {
                    break;
                }
                let Some(seated_by) = first_statement(&self.engine, &seat).await? else { continue };
                let (_, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
                let heads = self.heads_now(room).await?;
                let d = LayDown { group: &room.group, seated_by: &seated_by, duty, heads: &heads, stands: &stands, voice: speaks.room_voice(), asserted_at_ms: now_ms() };
                let d = pe::lay_down(&w.pen, &d).map_err(|e| write_failed("lay_down", e))?;
                let (id, _) = self.sign_put(&w, &d, "lay_down").await?;
                self.take_round(room, &w, &id).await?;
            }
        }
        match self.duties_held(room, w.iss()).await? {
            left if left.is_empty() => Ok(()),
            left => Err(undecided("lay_down", format!("{} still holds {left:?} in {}", w.iss(), room.group))),
        }
    }

    /// The rows by which `me` can hold `duty`, the newest way first: a vote, an offer, the
    /// founding.
    async fn seated_by(&self, room: &RoomView, me: &str, duty: &str) -> Result<Vec<RowId>, Refusal> {
        let mut out = Vec::new();
        if let Some(family) = family_of_dimension(ACCEPTANCE).filter(|_| duty == FOUNDING_DUTY) {
            let mut won = Vec::new();
            for id in self.engine.federation_directory().edition2_rows_authored_in_family(&family, me).await.map_err(store)? {
                let Some(r) = self.row_here(&id).await? else { continue };
                if text_of(&r.payload, "dimension").as_deref() == Some(ACCEPTANCE) && text_of(&r.payload, "community_id").as_deref() == Some(room.group.as_str()) {
                    won.push((r.asserted_at_ms, id));
                }
            }
            won.sort_unstable_by(|a, b| b.cmp(a));
            out.extend(won.into_iter().map(|(_, id)| id));
        }
        out.extend(self.offered_to(&room.group, me, duty).await?.into_keys());
        if room.duty_holders.get(duty).is_some_and(|k| k.iter().any(|k| k == me)) {
            out.push(room.founding);
        }
        Ok(out)
    }

    /// The open wishes to take a duty from `holder`, counted over the members of now.
    async fn recalls_of(&self, room: &RoomView, holder: &str) -> Result<Vec<Recall>, Refusal> {
        let Some(family) = family_of_dimension(SEAT_END) else { return Ok(Vec::new()) };
        let dir = self.engine.federation_directory();
        let about = dir.edition2_statements_about(&family, holder).await.map_err(store)?;
        if about.is_empty() {
            return Ok(Vec::new());
        }
        let heads = self.heads_now(room).await?;
        let held = self.duties_held(room, holder).await?;
        let mut of: BTreeMap<RowId, Recall> = BTreeMap::new();
        let mut on: BTreeMap<RowId, Vec<RowId>> = BTreeMap::new();
        for st in &about {
            let Ok(r) = rows::decode_statement(st) else { continue };
            let here = text_of(&r.payload, "community_id").as_deref() == Some(room.group.as_str());
            let Some(duty) = text_of(&r.payload, "duty").filter(|d| here && held.contains(d)) else { continue };
            on.insert(r.row_id, r.names.iter().filter(|n| n.role == "head").map(|n| n.row).collect());
            of.entry(r.row_id).or_insert_with(|| Recall { row: r.row_id, duty, by: BTreeSet::new() }).by.insert(r.iss);
        }
        // Of now is what names a head of the room, and what is built on such a one: with
        // several duties each is built on the one before.
        let mut of_now: BTreeSet<RowId> = BTreeSet::new();
        while let Some(next) = on.iter().find(|(row, names)| !of_now.contains(row) && names.iter().any(|h| heads.contains(h) || of_now.contains(h))) {
            of_now.insert(*next.0);
        }
        of.retain(|row, _| of_now.contains(row));
        for (row, recall) in &mut of {
            for v in dir.edition2_voices(row).await.map_err(store)? {
                recall.by.extend(rows::decode_statement(&v).ok().map(|r| r.iss));
            }
        }
        Ok(of.into_values().collect())
    }

    /// **Take the duty from the moderator `holder`**, or agree with the members who want to.
    /// `keep` counts for the one who begins it: what the moderator withheld stays withheld.
    /// Answers whether they hold none any more.
    ///
    /// # Errors
    /// 409 `community.recall_yourself`; 409 `community.does_not_moderate`.
    pub async fn recall(&self, room: &RoomView, person: &Writer, holder: &str, keep: bool) -> Result<bool, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        if w.iss() == holder {
            return Err(said(409, "community.recall_yourself", "You can stop moderating without asking the others.", holder));
        }
        let held = self.duties_held(room, holder).await?;
        if held.is_empty() {
            return Err(said(409, "community.does_not_moderate", "That person doesn't moderate this group.", holder));
        }
        let open = self.recalls_of(room, holder).await?;
        // Each is built on the one before, as with the duties that are given (`give_duty`).
        let mut before: Option<RowId> = None;
        for duty in &held {
            let id = match open.iter().find(|r| r.duty == *duty) {
                Some(r) if r.by.contains(w.iss()) => {
                    before = Some(r.row);
                    continue;
                }
                Some(r) => self.voice_an_offer(room, &w, &r.row).await?,
                None => {
                    let stands = self.what_stays(room, holder, keep).await?;
                    let heads = self.heads_now(room).await?;
                    let cites = self.counted_cites(room, &heads.iter().map(|h| h.0).collect::<Vec<_>>()).await?;
                    let (_, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
                    let on = before.map_or(heads, |b| vec![b]);
                    let seat = DutySeat { group: &room.group, holder, duty, heads: &on, voice: speaks.room_voice(), voice_entries: voice_entries(&cites), stands: &stands, asserted_at_ms: now_ms() };
                    let d = pe::duty_seat_end(&w.pen, &seat).map_err(|e| write_failed("duty_seat_end", e))?;
                    self.sign_put(&w, &d, "duty_seat_end").await?.0
                }
            };
            self.take_round(room, &w, &id).await?;
            before = Some(id);
        }
        Ok(self.duties_held(room, holder).await?.is_empty())
    }

    /// The moderators of `room` whom some members want to take the duty from, as the key
    /// `me` sees it.
    ///
    /// # Errors
    /// 503 `community.undecided`.
    pub async fn recalls(&self, room: &RoomView, me: &str) -> Result<Vec<RecallView>, Refusal> {
        let mut out = Vec::new();
        for holder in &room.roster {
            let open = self.recalls_of(room, holder).await?;
            let Some(first) = open.iter().find(|r| r.duty == FOUNDING_DUTY).or(open.first()) else { continue };
            out.push(RecallView {
                attestation_id: row_hex(&first.row),
                key_id: holder.clone(),
                i_agreed: first.by.contains(me),
                agreed: first.by.iter().cloned().collect(),
            });
        }
        Ok(out)
    }
}
