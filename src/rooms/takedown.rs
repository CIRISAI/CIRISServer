//! **A moderator removes an item for everybody** (CC 4.5.3, 4.5.5; CIRISServer#910).
//!
//! A withhold keeps an item behind a curtain that each reader can lift. A removal is a
//! notice of a holder of the duty `takedown`, and each member's device carries it out:
//! what the item says, or the bytes of the file, is withheld at once and deleted after
//! 30 days. Who wrote it and when stays. Within that time the members can lift it
//! (`super::members_check`).
//!
//! `takedown` is a duty of its own. The rooms are founded with `moderate` alone, so the
//! only moderator of a room gives it to themselves with the first removal, and gives it
//! along with the offer to moderate ([`super::moderators`]).

use ciris_persist::ask::produce::{self as pr, GroupKind, TakedownNotice};
use ciris_persist::ask::takedown;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

use super::{first_statement, now_ms, row_hex, rows, said, store, write_failed, Refusal, RoomView, RoomsHost, Writer, FOUNDING_DUTY};

/// The duty a removal is done under.
pub const TAKEDOWN: &str = "takedown";

/// The duties that go along with moderating: removing, and deciding an appeal.
pub(super) const ALONG: [&str; 2] = [TAKEDOWN, super::appeal::REVIEW];

/// A room's own standards, the only basis a moderator states here: 30 days, and not the
/// laws' bases, some of which delete at once.
const BASIS: &str = "community_standards";

/// The family of every notice, whatever its basis.
#[must_use]
pub fn notice_family() -> String {
    family_id("takedown_notice:{basis}")
}

/// An item and its edits: more than this many are not followed.
const MOST_EDITS: usize = 200;

/// What a notice names of a row: a file's bytes, or the words of a message.
fn digest_of(payload: &Value) -> Option<[u8; 32]> {
    let file = payload.get_text("body").and_then(|b| b.get_text("digest")).and_then(Value::as_text).and_then(|d| {
        let mut out = [0u8; 32];
        hex::decode_to_slice(d.strip_prefix("sha256:")?, &mut out).ok()?;
        Some(out)
    });
    file.or_else(|| ciris_persist::federation::erasable::digests(payload).into_iter().next())
}

impl RoomsHost {
    /// **Remove `item` of `room` for everybody**, as `person`, who moderates it. Answers
    /// the notice; what was removed already answers the one there is.
    ///
    /// # Errors
    /// 403 `community.not_a_moderator`; 404 `moderation.item_not_found`; 409
    /// `moderation.removal_needs_the_others` where several moderate and the caller was not
    /// given this duty; 409 `moderation.nothing_to_remove` where the item holds nothing.
    pub async fn take_down(&self, room: &RoomView, person: &Writer, item: &RowId, why: Option<&str>) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        self.room_item(room, item).await?;
        if !self.duties_held(room, w.iss()).await?.iter().any(|d| d == FOUNDING_DUTY || d == TAKEDOWN) {
            return Err(said(403, "community.not_a_moderator", "Only a moderator of this group can do that.", format!("{} holds no duty in {}", w.iss(), room.group)));
        }
        let dir = self.engine.federation_directory();
        if let Some(there) = takedown::taken_down(dir.as_ref(), item).await.map_err(store)?.first() {
            return Ok(*there);
        }
        if !self.give_self(room, &w, TAKEDOWN).await? {
            return Err(said(
                409,
                "moderation.removal_needs_the_others",
                "This group has several moderators, and you weren't given the right to remove something for everybody. You can still withhold it.",
                format!("{} holds no {TAKEDOWN} in {}", w.iss(), room.group),
            ));
        }
        let why = why.map(str::trim).filter(|w| !w.is_empty()).unwrap_or("against the rules of this group");
        let mut first = None;
        for row in self.with_edits(item).await? {
            let Some(r) = self.row_here(&row).await? else { continue };
            let Some(digest) = digest_of(&r.payload) else { continue };
            let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
            let d = pr::takedown_notice(
                &w.pen,
                &TakedownNotice {
                    legal_basis: BASIS,
                    kind: GroupKind::Community,
                    group: &room.group,
                    head: &head,
                    content_row: &row.0,
                    content_sha256: &digest,
                    content_holders: &[],
                    claimant: w.iss(),
                    // ISO 3166's word for "not stated".
                    jurisdiction: "ZZ",
                    good_faith_statement: "stated in good faith by a moderator of this group",
                    claim_text: why,
                    counter_notice_channel: None,
                    expires_at_ms: None,
                    voice: speaks.room_voice(),
                    asserted_at_ms: now_ms(),
                },
            )
            .map_err(|e| write_failed("takedown_notice", e))?;
            let (id, _) = self.sign_put(&w, &d, "takedown_notice").await?;
            self.take_round(room, &w, &id).await?;
            let done = self.engine.takedown_tombstone(&id).await.map_err(|e| write_failed("takedown_tombstone", e))?;
            tracing::info!(room = %crate::connect_requests::short(&room.group), notice = %&done.notice_id[..12], "moderation: an item is removed for everybody");
            first.get_or_insert(id);
        }
        first.ok_or_else(|| said(409, "moderation.nothing_to_remove", "There is nothing left in this message to remove.", row_hex(item)))
    }

    /// The row `id` as the store holds it.
    pub(super) async fn row_here(&self, id: &RowId) -> Result<Option<AdmittedRow>, Refusal> {
        Ok(first_statement(&self.engine, id).await?.and_then(|st| rows::decode_statement(&st).ok()))
    }

    /// `item` and every edit of it: an edit is a row with words of its own.
    pub(super) async fn with_edits(&self, item: &RowId) -> Result<Vec<RowId>, Refusal> {
        let dir = self.engine.federation_directory();
        let mut all = vec![*item];
        let mut at = 0;
        while at < all.len() && all.len() < MOST_EDITS {
            for id in dir.edition2_rows_naming(&all[at], "target").await.map_err(store)? {
                if self.row_here(&id).await?.is_some_and(|r| r.row_type == "supersedes") && !all.contains(&id) {
                    all.push(id);
                }
            }
            at += 1;
        }
        Ok(all)
    }

    /// The duties `key` holds in `room` now.
    pub(super) async fn duties_held(&self, room: &RoomView, key: &str) -> Result<Vec<String>, Refusal> {
        let held = self.duties(&room.group).await.map_err(|e| said(503, "community.undecided", "The room has no member list yet.", format!("duty_holders({}): {e}", room.group)))?;
        Ok(held.into_iter().filter(|(_, k)| k.contains(key)).map(|(d, _)| d).collect())
    }

    /// Whether `w` holds `duty` in `room`. The only moderator of a room gives it to
    /// themselves here: a lone holder gives a duty alone (CC 4.5.4).
    pub(super) async fn give_self(&self, room: &RoomView, w: &Writer, duty: &str) -> Result<bool, Refusal> {
        if self.duties_held(room, w.iss()).await?.iter().any(|d| d == duty) {
            return Ok(true);
        }
        let now = self.moderators(room).await?.now;
        if now.len() != 1 || !now.contains(w.iss()) {
            return Ok(false);
        }
        self.give_duty(room, w, w.iss(), duty, None).await?;
        Ok(self.duties_held(room, w.iss()).await?.iter().any(|d| d == duty))
    }

    /// **The notices of what was removed from `item` and its edits**, in force or not.
    pub(super) async fn notices_on(&self, item: &RowId) -> Result<Vec<RowId>, Refusal> {
        let dir = self.engine.federation_directory();
        let family = notice_family();
        let mut out = Vec::new();
        for id in dir.edition2_rows_naming(item, "target").await.map_err(store)? {
            if self.row_here(&id).await?.is_some_and(|r| r.family == family) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// **Carry out the notices held here, and delete what was removed 30 days ago.**
    /// `now_ms` is the time it is, and a test's way past the 30 days. Answers how many
    /// are finished now.
    ///
    /// # Errors
    /// The notices can't be listed. One that can't be finished stops no other.
    pub async fn settle_takedowns(&self, now_ms: i64) -> Result<usize, Refusal> {
        self.engine.takedown_sweep().await.map_err(store)?;
        let dir = self.engine.federation_directory();
        let at = chrono::DateTime::from_timestamp_millis(now_ms).unwrap_or_else(chrono::Utc::now);
        let mut done = 0;
        for id in dir.edition2_rows_of_family(&notice_family()).await.map_err(store)? {
            let id = row_hex(&id);
            let Some(e) = dir.purge_execution(&id).await.map_err(store)? else { continue };
            if e.finalized_at.is_some() || takedown::settles_at(&e) > at {
                continue;
            }
            match self.engine.purge_finalize_at(&id, at).await {
                Ok(_) => {
                    tracing::info!(notice = %&id[..12], "moderation: what a moderator removed is deleted");
                    done += 1;
                }
                Err(e) => tracing::info!(notice = %&id[..12], error = %e, "moderation: what a moderator removed is not deleted yet"),
            }
        }
        Ok(done)
    }
}
