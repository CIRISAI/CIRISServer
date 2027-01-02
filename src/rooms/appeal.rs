//! **The author asks another moderator to look again** (CC 4.5.5, 4.5.3;
//! CIRISServer#1183): what a moderator removed for everybody is withheld for 30 days and
//! then deleted. Within that time its author can appeal, and a holder of the duty `review`
//! decides it. A reversal brings it back on every device.
//!
//! Nobody decides about their own: not who removed it, and not its author (CC 4.5.4).
//! `review` goes along with the offer to moderate, as `takedown` does. In a group with one
//! moderator nobody can decide an appeal, and the members' objection is the way
//! ([`super::members_check`]).

use ciris_persist::ask::produce::{self as pr, GroupKind, Reconsideration};
use ciris_persist::federation::edition2::names::RowId;

use super::{now_ms, row_hex, said, store, text_of, to_sign::Waits, write_failed, Refusal, RoomView, RoomsHost, Writer};

/// The duty an appeal is decided under.
pub const REVIEW: &str = "review";

/// One removal of an item or of an edit of it, and what was said against it.
struct Removal {
    notice: RowId,
    /// The moderator's key.
    by: String,
    /// The author's appeal.
    appeal: Option<RowId>,
    /// What somebody who may decide said.
    decided: Option<String>,
}

/// An appeal against a removal, as one member sees it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AppealView {
    /// The author asked.
    pub asked: bool,
    /// `reversed`, `partial` or `upheld`; null while nobody decided.
    pub outcome: Option<String>,
    /// The caller wrote the item, and can ask.
    pub i_can_ask: bool,
    /// The caller can decide it.
    pub i_can_decide: bool,
}

impl RoomsHost {
    /// The removals of `item` and its edits, in force or not.
    async fn removals_of(&self, room: &RoomView, item: &RowId, author: &str) -> Result<Vec<Removal>, Refusal> {
        let dir = self.engine.federation_directory();
        let reviewers = self.duties(&room.group).await.map_err(store)?.remove(REVIEW).unwrap_or_default();
        let mut out = Vec::new();
        for row in self.with_edits(item).await? {
            for notice in self.notices_on(&row).await? {
                let Some(n) = self.row_here(&notice).await? else { continue };
                let mut r = Removal { notice, by: n.iss, appeal: None, decided: None };
                for id in dir.edition2_rows_naming(&notice, "target").await.map_err(store)? {
                    let Some(a) = self.row_here(&id).await? else { continue };
                    if !text_of(&a.payload, "dimension").is_some_and(|d| d.starts_with("reconsideration:")) {
                        continue;
                    }
                    match text_of(&a.payload, "outcome") {
                        None if a.iss == author => r.appeal = Some(id),
                        Some(o) if reviewers.contains(&a.iss) && a.iss != r.by && a.iss != author => r.decided = Some(o),
                        _ => {}
                    }
                }
                out.push(r);
            }
        }
        Ok(out)
    }

    async fn author_of(&self, item: &RowId) -> Result<String, Refusal> {
        let r = self.row_here(item).await?;
        r.map(|r| r.iss).ok_or_else(|| said(404, "moderation.item_not_found", "That message or file isn't in this room.", row_hex(item)))
    }

    /// Whether another moderator took the removal `notice` of `item` back on an appeal.
    ///
    /// # Errors
    /// The store can't be read.
    pub(super) async fn was_reversed(&self, room: &RoomView, item: &RowId, notice: &RowId) -> Result<bool, Refusal> {
        let author = self.author_of(item).await?;
        let all = self.removals_of(room, item, &author).await?;
        Ok(all.iter().any(|r| r.notice == *notice && r.decided.as_deref() == Some("reversed")))
    }

    /// The appeal against the removal of `item`, as the key `me` sees it. `None`: it was
    /// not removed.
    ///
    /// # Errors
    /// The store can't be read.
    pub async fn appeal_of(&self, room: &RoomView, item: &RowId, me: &str) -> Result<Option<AppealView>, Refusal> {
        let author = self.author_of(item).await?;
        let all = self.removals_of(room, item, &author).await?;
        if all.is_empty() {
            return Ok(None);
        }
        let asked = all.iter().any(|r| r.appeal.is_some());
        let outcome = all.iter().find_map(|r| r.decided.clone());
        let i_can_decide = asked && outcome.is_none() && me != author && all.iter().all(|r| r.by != me) && self.duties_held(room, me).await?.iter().any(|d| d == REVIEW);
        Ok(Some(AppealView { asked, i_can_ask: me == author && !asked, i_can_decide, outcome }))
    }

    /// **Ask another moderator to look again** at the removal of `item`, which the caller
    /// wrote. Again answers what is there.
    ///
    /// # Errors
    /// 403 `moderation.not_your_item`; 409 `moderation.not_removed`.
    pub async fn appeal(&self, room: &RoomView, person: &Writer, item: &RowId, grounds: &str) -> Result<Vec<RowId>, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let author = self.author_of(item).await?;
        if author != w.iss() {
            return Err(said(403, "moderation.not_your_item", "Only the person who wrote this can ask for another look.", row_hex(item)));
        }
        let all = self.removals_of(room, item, &author).await?;
        if all.is_empty() {
            return Err(said(409, "moderation.not_removed", "This wasn't removed.", row_hex(item)));
        }
        let mut out = Vec::new();
        for r in all {
            if let Some(there) = r.appeal {
                out.push(there);
                continue;
            }
            let (_, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
            out.push(self.reconsider(room, &w, &Reconsideration { grounds, outcome: None, kind: GroupKind::Community, group: &room.group, head: None, notice: &r.notice.0, voice: speaks.room_voice(), asserted_at_ms: now_ms() }).await?);
        }
        Ok(out)
    }

    /// **Decide the appeal** against the removal of `item`: `reversed` brings it back for
    /// everybody, `upheld` leaves it removed.
    ///
    /// # Errors
    /// 403 `moderation.not_yours_to_decide`; 409 `moderation.no_appeal`.
    pub async fn decide_appeal(&self, room: &RoomView, person: &Writer, item: &RowId, reversed: bool) -> Result<Vec<RowId>, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let author = self.author_of(item).await?;
        let Some(there) = self.appeal_of(room, item, w.iss()).await?.filter(|a| a.asked && a.outcome.is_none()) else {
            return Err(said(409, "moderation.no_appeal", "Nobody is waiting for an answer about this.", row_hex(item)));
        };
        if !there.i_can_decide {
            return Err(said(403, "moderation.not_yours_to_decide", "Another moderator has to decide this.", format!("{} on {}", w.iss(), row_hex(item))));
        }
        let mut out = Vec::new();
        for r in self.removals_of(room, item, &author).await?.into_iter().filter(|r| r.appeal.is_some()) {
            let grounds = match &r.appeal {
                Some(a) => self.grounds_of(a).await?,
                None => continue,
            };
            let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
            let outcome = Some(if reversed { "reversed" } else { "upheld" });
            out.push(self.reconsider(room, &w, &Reconsideration { grounds, outcome, kind: GroupKind::Community, group: &room.group, head: Some(&head), notice: &r.notice.0, voice: speaks.room_voice(), asserted_at_ms: now_ms() }).await?);
        }
        Ok(out)
    }

    /// The ground an appeal names, for the answer to it.
    async fn grounds_of(&self, appeal: &RowId) -> Result<&'static str, Refusal> {
        let named = self.row_here(appeal).await?.and_then(|r| text_of(&r.payload, "dimension"));
        Ok(pr::RECONSIDERATION_GROUNDS.into_iter().find(|g| named.as_deref().is_some_and(|d| d.contains(g))).unwrap_or(pr::RECONSIDERATION_GROUNDS[0]))
    }

    async fn reconsider(&self, room: &RoomView, w: &Writer, r: &Reconsideration<'_>) -> Result<RowId, Refusal> {
        let d = pr::reconsideration(&w.pen, r).map_err(|e| write_failed("reconsideration", e))?;
        let (id, _) = self.sign_put(w, &d, "reconsideration").await?;
        self.take_round(room, w, &id).await?;
        Ok(id)
    }

    /// The appeals in `room` that wait for the word of the key `me`.
    pub(super) async fn appeals_to_decide(&self, room: &RoomView, me: &str) -> Result<Vec<Waits>, Refusal> {
        let notices = self.engine.federation_directory().edition2_rows_of_family(&super::takedown::notice_family()).await.map_err(store)?;
        if notices.is_empty() || !self.duties_held(room, me).await?.iter().any(|d| d == REVIEW) {
            return Ok(Vec::new());
        }
        let mut out: Vec<Waits> = Vec::new();
        for n in notices {
            let Some(r) = self.row_here(&n).await? else { continue };
            if text_of(&r.payload, "community_id").as_deref() != Some(room.group.as_str()) {
                continue;
            }
            // The removal of an edit is decided with its message.
            let Some(item) = r.names.iter().find(|n| n.role == "target").map(|n| n.row) else { continue };
            let Some(a) = self.row_here(&item).await?.filter(|i| i.row_type != "supersedes") else { continue };
            if !self.appeal_of(room, &item, me).await?.is_some_and(|a| a.i_can_decide) {
                continue;
            }
            for asked in self.removals_of(room, &item, &a.iss).await?.into_iter().filter_map(|r| r.appeal).take(1) {
                out.push(Waits { id: row_hex(&asked), what: "appeal".to_owned(), room: Some(room.group.clone()), item: Some(row_hex(&item)), until_ms: None });
            }
        }
        out.dedup_by(|a, b| a.id == b.id);
        Ok(out)
    }
}
