//! **What the members of a room decide about what is in it** (CC 4.5.13;
//! CIRISServer#665, #873): a report and the vote on it, a moderator's keep, and a
//! member's objection to what a moderator did.
//!
//! - **A report** is any member's. It opens 48 hours. A moderator answers it alone, by
//!   keeping the item or withholding it. Else the members vote. A report nobody
//!   answered takes the item away for everybody.
//! - **An objection** is any member's but the moderator's own. More than half of the
//!   others, two at least, within 48 hours: the item is there again, behind a curtain
//!   that each reader may open (CC 4.5.13). It isn't back in plain view.
//!
//! Persist writes the rows and counts ([`ciris_persist::ask::moderation`]). Here the
//! caller's key in the room signs, and [`RoomsHost::settle_reports`] does what a
//! device owes the count without anybody pressing: it says when it began to count and
//! what it counted, takes away here what the room removed, and deletes it for good
//! after 30 days.

use super::{first_statement, rows, seats, store, Digest32, Refusal, RoomView, RoomsHost, RowId, Writer, FOUNDING_DUTY};
use ciris_persist::ask::moderation::{self as pm, RoomAct, Standing, WindowStep};
use ciris_persist::ask::produce::GroupKind;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// A report that is over is looked at again after this: a vote can still be counted.
const OVER_AGAIN: Duration = Duration::from_secs(3600);

/// An open report of a room.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ReportView {
    /// The report's row, hex.
    pub report_id: String,
    /// What it is about, hex.
    pub item_attestation_id: Option<String>,
    /// The key that reported it (a room key in a private room).
    pub reported_by: String,
    /// The caller reported it.
    pub mine: bool,
    /// When this device stops waiting for votes, ms.
    pub closes_at_ms: i64,
    /// How many votes are here.
    pub votes: usize,
    /// The caller's own vote: `keep`, `remove`, or none.
    pub my_vote: Option<&'static str>,
    /// Devices counted it differently. Nothing changes while they do.
    pub contested: bool,
}

/// The registered families of a vote on a report and of an objection: a family has no
/// version, which only the dimension of a row has.
const VOTES: &str = "ballot:moderation_action";
const OBJECTIONS: &str = "objection:{state}";

/// The open reports of one room.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RoomReports {
    /// The one that closes first is at the front.
    pub reports: Vec<ReportView>,
    /// Reports that can't be read yet: something they stand on is not here.
    pub not_readable_yet: usize,
    /// The caller moderates the room, and can answer a report alone.
    pub i_moderate: bool,
}

/// What a moderator did to an item, and what the members can still do about it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ActView {
    /// The act's row, hex.
    pub act_id: String,
    /// `withheld`, or `removed` for everybody.
    pub what: &'static str,
    /// The moderator's key.
    pub by: String,
    /// The caller did it.
    pub mine: bool,
    /// `stands`, `lifted`, `for_good` (nobody can object any more), `no_objection`
    /// (this kind can't be objected to), or `reversed` (a removal that another moderator
    /// took back on the author's appeal).
    pub standing: &'static str,
    /// Until when an objection counts on this device, ms.
    pub objections_until_ms: i64,
    /// The objections that count.
    pub objections: usize,
    /// How many more are needed.
    pub still_needed: usize,
    /// So many can still come. In a room of two they can't.
    pub can_be_lifted: bool,
    /// The caller objected.
    pub i_objected: bool,
    /// For a removal: the author's appeal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appeal: Option<super::appeal::AppealView>,
}

/// How a member answers a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// It stays.
    Keep,
    /// It goes.
    Remove,
}

impl Answer {
    /// The word of the row's `choice` (CC 4.5.13: the vote is on keeping it).
    fn choice(self) -> &'static str {
        match self {
            Self::Keep => "for",
            Self::Remove => "against",
        }
    }
}

fn undecided(what: &str, e: impl std::fmt::Display) -> Refusal {
    Refusal::new(503, "moderation.undecided", format!("{what}: {e}"))
}

fn malformed(e: impl std::fmt::Display) -> Refusal {
    Refusal::new(400, "moderation.malformed", e.to_string())
}

fn hex_id(r: &RowId) -> String {
    hex::encode(r.0)
}

fn now_i64() -> i64 {
    i64::try_from(super::now_ms()).unwrap_or(i64::MAX)
}

pub(super) fn group_of(room: &RoomView) -> Result<seats::GroupId32, Refusal> {
    seats::group_id32(&room.group).ok_or_else(|| Refusal::new(404, "community.not_found", room.group.clone()))
}

/// A row somebody signed about another one, that they have not taken back.
pub(super) struct Own {
    row: RowId,
    choice: Option<String>,
    /// It names a head: a moderator's keep, no vote.
    by_duty: bool,
    /// The signer says in it that they are an adult.
    pub(super) adult: bool,
}

impl RoomsHost {
    /// Whether the key `me` moderates `room` now.
    async fn moderates(&self, room: &RoomView, me: &str) -> Result<bool, Refusal> {
        ciris_persist::ask::in_force::holds_duty(self.engine.federation_directory().as_ref(), &room.group, me, FOUNDING_DUTY)
            .await
            .map_err(|e| undecided("persist ask::in_force::holds_duty", e))
    }

    /// What `me` signed of `family` in answer to `to` and has not taken back.
    pub(super) async fn own_answers(&self, family: &str, to: &RowId, me: &str) -> Result<Vec<Own>, Refusal> {
        let dir = self.engine.federation_directory();
        let family = ciris_verify_core::namespace_match::family_id(family);
        let mut out = Vec::new();
        for id in dir.edition2_rows_naming(to, "answers").await.map_err(store)? {
            let Some(st) = first_statement(&self.engine, &id).await? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            if r.family != family || r.iss != me {
                continue;
            }
            if !self.took_back(&id, me).await? {
                out.push(Own {
                    row: id,
                    choice: r.payload.get_text("choice").and_then(|c| c.as_text()).map(str::to_owned),
                    by_duty: r.names.iter().any(|n| n.role == "head"),
                    adult: r.payload.get_text("adult") == Some(&ciris_verify_core::cde::Value::Bool(true)),
                });
            }
        }
        Ok(out)
    }

    /// Whether `me` took their row `id` back.
    pub(super) async fn took_back(&self, id: &RowId, me: &str) -> Result<bool, Refusal> {
        for w in self.engine.federation_directory().edition2_rows_naming(id, "target").await.map_err(store)? {
            let Some(st) = first_statement(&self.engine, &w).await? else { continue };
            if rows::decode_statement(&st).is_ok_and(|w| w.row_type == "withdraws" && w.iss == me) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn open_reports(&self, room: &RoomView) -> Result<pm::OpenReports, Refusal> {
        self.open_reports_at(room, now_i64()).await
    }

    async fn open_reports_at(&self, room: &RoomView, now_ms: i64) -> Result<pm::OpenReports, Refusal> {
        pm::open_reports(self.engine.federation_directory().as_ref(), &group_of(room)?, now_ms)
            .await
            .map_err(|e| undecided("persist ask::moderation::open_reports", e))
    }

    /// **The open reports of `room`**, as `person` sees them.
    ///
    /// # Errors
    /// `moderation.undecided` (503): the room does not read yet.
    pub async fn reports(&self, room: &RoomView, person: &str) -> Result<RoomReports, Refusal> {
        let me = self.speaker(room, person).await?.unwrap_or_default();
        let open = self.open_reports(room).await?;
        let mut reports = Vec::with_capacity(open.open.len());
        for o in open.open {
            let mine = self.own_answers(VOTES, &o.report, &me).await?;
            let vote = mine.iter().find(|b| !b.by_duty).and_then(|b| b.choice.as_deref());
            reports.push(ReportView {
                report_id: hex_id(&o.report),
                item_attestation_id: o.item.as_ref().map(hex_id),
                mine: o.reporter == me,
                reported_by: o.reporter,
                closes_at_ms: o.closes_at_ms,
                votes: o.ballots,
                my_vote: match vote {
                    Some("for") => Some("keep"),
                    Some("against") => Some("remove"),
                    _ => None,
                },
                contested: o.contested,
            });
        }
        Ok(RoomReports { reports, not_readable_yet: open.waiting.len(), i_moderate: self.moderates(room, &me).await? })
    }

    /// **Answer a report.** A moderator's answer settles it alone: a keep, or a
    /// withhold. `as_member`, and for everybody else, it is one vote; a vote that says
    /// something else than an earlier one takes that one back first.
    ///
    /// # Errors
    /// `moderation.report_closed` (409): nobody is asked about it any more.
    pub async fn answer_report(&self, room: &RoomView, person: &Writer, report: &RowId, answer: Answer, as_member: bool) -> Result<Vec<RowId>, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let open = self.open_reports(room).await?;
        let Some(asked) = open.open.iter().find(|o| o.report == *report) else {
            return Err(Refusal::new(
                409,
                "moderation.report_closed",
                format!("the report {} is not open in {}; {} can't be read yet", hex_id(report), room.group, open.waiting.len()),
            ));
        };
        let duty = !as_member && self.moderates(room, w.iss()).await?;
        if let (true, Answer::Remove, Some(item)) = (duty, answer, &asked.item) {
            return Ok(vec![self.flag_item(room, person, item, super::flags::REPORTED).await?]);
        }
        let mut out = Vec::new();
        for b in self.own_answers(VOTES, report, w.iss()).await?.into_iter().filter(|b| b.by_duty == duty) {
            if b.choice.as_deref() == Some(answer.choice()) {
                return Ok(vec![b.row]);
            }
            out.push(self.retract(room, person, &b.row, false).await?);
        }
        let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
        let act = act_in(room, &head, &speaks);
        let d = if duty { pm::moderator_keep(&w.pen, &act, &report.0) } else { pm::moderation_ballot(&w.pen, &act, &report.0, answer.choice()) };
        out.push(self.sign_put(&w, &d.map_err(malformed)?, "an answer to a report").await?.0);
        Ok(out)
    }

    /// **Object to what a moderator did**, with the member's reason if they give one.
    ///
    /// # Errors
    /// `moderation.own_act` (409): the author's own objection is no voice.
    /// `moderation.too_late_to_object` (409): it stands for good, or is over.
    pub async fn object(&self, room: &RoomView, person: &Writer, act: &RowId, why: Option<&str>) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let s = self.act_standing(room, act).await?;
        if s.author == w.iss() {
            return Err(Refusal::new(409, "moderation.own_act", "You did this yourself. You can take it back.".to_owned()));
        }
        if let Some(mine) = self.own_answers(OBJECTIONS, act, w.iss()).await?.first() {
            return Ok(mine.row);
        }
        if s.standing != Standing::Stands || !s.in_force {
            return Err(Refusal::new(409, "moderation.too_late_to_object", format!("{} is not open to objection: {:?}", hex_id(act), s.standing)));
        }
        let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
        let why = why.map(str::trim).filter(|w| !w.is_empty());
        let d = pm::objection_raised(&w.pen, &act_in(room, &head, &speaks), &act.0, why).map_err(malformed)?;
        Ok(self.sign_put(&w, &d, "an objection").await?.0)
    }

    /// **Take back the caller's own** vote on a report, or objection to an act.
    ///
    /// # Errors
    /// `moderation.nothing_to_take_back` (409).
    pub async fn take_back(&self, room: &RoomView, person: &Writer, of: &RowId) -> Result<Vec<RowId>, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        let mut out = Vec::new();
        for family in [VOTES, OBJECTIONS] {
            for own in self.own_answers(family, of, w.iss()).await? {
                out.push(self.retract(room, person, &own.row, false).await?);
            }
        }
        if out.is_empty() {
            return Err(Refusal::new(409, "moderation.nothing_to_take_back", format!("nothing of yours answers {}", hex_id(of))));
        }
        Ok(out)
    }

    /// The room the row `id` is placed in, where it is held.
    pub(crate) async fn placed_in(&self, id: &RowId) -> Result<Option<String>, Refusal> {
        let Some(st) = first_statement(&self.engine, id).await? else { return Ok(None) };
        let r = rows::decode_statement(&st).map_err(store)?;
        Ok(r.payload.get_text("community_id").and_then(|v| v.as_text()).map(str::to_owned))
    }

    async fn act_standing(&self, room: &RoomView, act: &RowId) -> Result<pm::ActStanding, Refusal> {
        pm::act_standing(self.engine.federation_directory().as_ref(), &group_of(room)?, act, now_i64())
            .await
            .map_err(|e| undecided("persist ask::moderation::act_standing", e))
    }

    /// What moderators did to `item` and did not take back, as `person` sees it.
    ///
    /// # Errors
    /// `moderation.undecided` (503).
    pub async fn acts_on(&self, room: &RoomView, person: &str, item: &RowId) -> Result<Vec<ActView>, Refusal> {
        let me = self.speaker(room, person).await?.unwrap_or_default();
        let mut out = Vec::new();
        let held = self.item_flags(room, item).await?.flags;
        let held = held.iter().filter(|f| f.by_moderator && !f.cleared).filter_map(|f| super::row_of_hex(&f.flag_attestation_id)).map(|id| (id, "withheld"));
        let removed = self.notices_on(item).await?;
        for (id, what) in held.chain(removed.into_iter().map(|id| (id, "removed"))) {
            let s = self.act_standing(room, &id).await?;
            let reversed = what == "removed" && !s.in_force && self.was_reversed(room, item, &id).await?;
            // A notice of somebody who holds no such duty took nothing away.
            if what == "removed" && !s.in_force && s.standing == Standing::Stands && !reversed {
                continue;
            }
            out.push(ActView {
                act_id: hex_id(&id),
                what,
                mine: s.author == me,
                by: s.author,
                standing: match s.standing {
                    _ if reversed => "reversed",
                    Standing::Stands => "stands",
                    Standing::Lifted => "lifted",
                    Standing::WindowClosed => "for_good",
                    Standing::NoLift => "no_objection",
                },
                objections_until_ms: s.act_held_ms.saturating_add(s.window_ms),
                objections: s.objections.iter().filter(|o| o.counts).count(),
                still_needed: s.missing.needed,
                can_be_lifted: !reversed && s.standing == Standing::Stands && s.missing.needed <= s.missing.unheard.len(),
                i_objected: s.objections.iter().any(|o| o.signer == me),
                appeal: if what == "removed" { self.appeal_of(room, item, &me).await? } else { None },
            });
        }
        Ok(out)
    }

    /// The reports that name an item of a room, by room: every one this device holds.
    pub(super) async fn reports_by_room(&self) -> Result<BTreeMap<String, Vec<RowId>>, Refusal> {
        let mut out: BTreeMap<String, Vec<RowId>> = BTreeMap::new();
        let dir = self.engine.federation_directory();
        for id in dir.edition2_rows_of_family(&super::flags::flag_family()).await.map_err(store)? {
            let Some(st) = first_statement(&self.engine, &id).await? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            let text = |k: &str| r.payload.get_text(k).and_then(|v| v.as_text()).map(str::to_owned);
            if text("dimension").as_deref() == Some("content_class:reported:v1") {
                if let Some(room) = text("community_id") {
                    out.entry(room).or_default().push(id);
                }
            }
        }
        Ok(out)
    }

    /// **What this device owes the count of the reports**, in every room of `person`.
    /// `over` keeps when a closed one was looked at; `now_ms` is the time it is, and a
    /// test's way past 48 hours. Answers how much was done.
    ///
    /// # Errors
    /// The reports can't be listed. One room that does not read stops no other.
    pub async fn settle_reports(&self, person: &Writer, over: &mut BTreeMap<RowId, Instant>, now_ms: i64) -> Result<usize, Refusal> {
        let held = self.reports_by_room().await?;
        over.retain(|id, _| held.values().flatten().any(|h| h == id));
        if held.is_empty() {
            return Ok(0);
        }
        let mut done = 0;
        for room in self.rooms_of(person.iss()).await?.into_iter().filter(|r| held.contains_key(&r.group)) {
            match self.settle_room(&room, person, &held[&room.group], over, now_ms).await {
                Ok(n) => done += n,
                Err(e) => tracing::info!(room = %crate::connect_requests::short(&room.group), reason = e.reason, detail = %e.detail, "reports: a room is looked at again later"),
            }
        }
        Ok(done)
    }

    async fn settle_room(&self, room: &RoomView, person: &Writer, held: &[RowId], over: &mut BTreeMap<RowId, Instant>, now: i64) -> Result<usize, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        let gid = group_of(room)?;
        let dir = self.engine.federation_directory();
        let open = self.open_reports_at(room, now).await?;
        let mut done = 0;
        for o in &open.open {
            let step = pm::members_window_step(dir.as_ref(), &gid, &o.report, &w.pen, now).await.map_err(|e| undecided("persist ask::moderation::members_window_step", e))?;
            if let WindowStep::Hold(d) | WindowStep::Land(d) = step {
                self.sign_put(&w, &d, "this device's count of a report").await?;
                done += 1;
            }
        }
        let asked: BTreeSet<&RowId> = open.open.iter().map(|o| &o.report).chain(open.waiting.iter().map(|(r, _)| r)).collect();
        for report in held.iter().filter(|r| !asked.contains(r)) {
            if over.get(report).is_some_and(|at| at.elapsed() < OVER_AGAIN) {
                continue;
            }
            over.insert(*report, Instant::now());
            done += usize::from(self.take_away(&gid, report, now).await?);
        }
        Ok(done)
    }

    /// What the room removed by `report` goes from this device: out of sight at once,
    /// for good when its 30 days are over.
    async fn take_away(&self, gid: &seats::GroupId32, report: &RowId, now: i64) -> Result<bool, Refusal> {
        let dir = self.engine.federation_directory();
        let at = chrono::DateTime::from_timestamp_millis(now).unwrap_or_else(chrono::Utc::now);
        let id = hex_id(report);
        let Some(e) = dir.purge_execution(&id).await.map_err(store)? else {
            let state = pm::members_report_removed(dir.as_ref(), gid, report, now).await;
            if !matches!(state, Ok(ciris_persist::present::k5::moderation::ReportState::Removed)) {
                return Ok(false);
            }
            let node = self.holder_key().await.ok_or_else(|| undecided("this node's key", "not readable"))?;
            let t = pm::members_action_tombstone(dir.as_ref(), gid, report, &node, at)
                .await
                .map_err(|e| undecided("persist ask::moderation::members_action_tombstone", e))?;
            tracing::info!(report = %&id[..12], records = t.records.len(), "reports: nobody answered one; what it was about is taken away here");
            return Ok(t.tombstoned);
        };
        if e.finalized_at.is_some() || ciris_persist::ask::takedown::settles_at(&e) > at {
            return Ok(false);
        }
        self.engine.purge_finalize_at(&id, at).await.map_err(store)?;
        tracing::info!(report = %&id[..12], "reports: what a report took away is deleted");
        Ok(true)
    }
}

fn act_in<'a>(room: &'a RoomView, head: &'a Digest32, speaks: &'a super::SpeaksAs) -> RoomAct<'a> {
    RoomAct { kind: GroupKind::Community, group: &room.group, head, voice: speaks.room_voice(), asserted_at_ms: super::now_ms() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_persist::federation::edition2::emit::family_of_dimension;
    use ciris_verify_core::namespace_match::family_id;

    /// What is looked for is what was written. Until 2027-01-02 a vote was looked for by
    /// its dimension: nobody was told their own vote, and a changed one left the first.
    #[test]
    fn a_vote_and_an_objection_are_found_by_the_family_they_are_written_under() {
        for (family, dimension) in [(VOTES, "ballot:moderation_action:v1"), (OBJECTIONS, "objection:raised:v1")] {
            assert_eq!(Some(family_id(family)), family_of_dimension(dimension), "{dimension}");
        }
    }
}
