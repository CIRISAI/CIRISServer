//! 0.7.7: **a room moderator's flag, its clear, and a member's choice to see
//! a flagged item** (CIRISServer#911, step 2 of the moderation tracker
//! CIRISServer#1035), on persist's moderation lane (`ask::moderation`).
//!
//! Every row is persist's producer's, signed by the person's key in the room
//! (their room key in a private room): `content_class_flag` for a flag,
//! `content_withdraw` over the flag for a clear (only its own signer can
//! withdraw it), `view_consent` for a member's choice to see the item (CC
//! 4.5.13 with 3.1.9.2: the viewer's own row, nobody signs one for another,
//! of the flag's class), and a withdrawal of that consent for taking it back.
//! The read is persist's `content_class_flags`: for each flag naming the
//! item, whether its signer held `moderate` over the room at the head the
//! flag names. The server writes no verdict over it.
//!
//! Whether an item is withheld from a given reader is persist's
//! `items_view` (63.4.0), asked on the read path by
//! `crate::room_moderation::held_for_viewer`.

use super::{first_statement, pr, rows, seats, store, Digest32, Refusal, Retraction, RoomView, RoomVoice, RoomsHost, RowId, Voice, Writer};
use ciris_persist::ask::moderation::{self as pm, Flag, FlagReading, RoomAct};
use ciris_persist::ask::produce::GroupKind;

/// The flag classes a client may send (`content_class:{class}`; Server 0.5's
/// two words, the app's `moderateRoomItem`). The vocabulary is open at the
/// door (CC 3.3.12); the server takes these two so a typo is not a new class.
pub const FLAG_CLASSES: [&str; 2] = [REPORTED, "infohazard"];

/// The class that is a proposal to the room when a member with no `moderate`
/// seat signs it ([`RoomsHost::flag_item`]).
const REPORTED: &str = "reported";

/// One flag naming an item, as persist reads it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FlagView {
    /// The flag row, hex.
    pub flag_attestation_id: String,
    /// Its class.
    pub class: String,
    /// The key that signed it (the moderator's room key in a private room).
    pub flagged_by: String,
    /// Persist's answer: the signer held `moderate` over the room at the
    /// head the flag names (`content_class_flags`, Kernel `seat::members_at`).
    pub by_moderator: bool,
    /// Held withdrawals naming the flag, hex. Persist lists them and does not
    /// judge them; the clear this server writes is the flag signer's own.
    pub retractions: Vec<String>,
    /// A withdrawal names the flag (`retractions` is not empty).
    pub cleared: bool,
    /// The flag's signed instant (`asserted_at`), ms; 0 where its row is not
    /// held here.
    pub asserted_at_ms: u64,
}

/// The flags of one item in one room.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ItemFlagsView {
    /// The room.
    pub community_id: String,
    /// The item, hex.
    pub item_attestation_id: String,
    /// Every held flag naming the item.
    pub flags: Vec<FlagView>,
    /// Flags naming the item that persist did not read yet, hex.
    pub waiting: Vec<String>,
}

fn hex_id(r: &RowId) -> String {
    hex::encode(r.0)
}

fn undecided(what: &str, e: impl std::fmt::Display) -> Refusal {
    Refusal::new(503, "moderation.undecided", format!("{what}: {e}"))
}

fn view_of(f: &FlagReading, asserted_at_ms: u64) -> FlagView {
    FlagView {
        flag_attestation_id: hex_id(&f.flag),
        class: f.class.clone(),
        flagged_by: f.signer.clone(),
        by_moderator: f.by_moderator,
        retractions: f.retractions.iter().map(hex_id).collect(),
        cleared: !f.retractions.is_empty(),
        asserted_at_ms,
    }
}

/// The flag family as the door files it (`content_class:{class}`), the one
/// persist's `content_class_flags` reads.
pub(crate) fn flag_family() -> String {
    ciris_verify_core::namespace_match::family_id("content_class:{class}")
}

impl RoomsHost {
    /// The item's statement, when it is a message or a file of `room`
    /// (`community_id` names the room). Anything else is not found: a flag
    /// names a content row of the room it is raised in.
    async fn room_item(&self, room: &RoomView, item: &RowId) -> Result<ciris_persist::federation::edition2::door::AdmittedRow, Refusal> {
        let nf = || Refusal::new(404, "moderation.item_not_found", format!("no message or file {} in room {}", hex_id(item), room.group));
        let st = first_statement(&self.engine, item).await?.ok_or_else(nf)?;
        let r = rows::decode_statement(&st).map_err(store)?;
        let in_room = r.payload.get_text("community_id").and_then(|v| v.as_text()) == Some(room.group.as_str());
        let dim = r
            .payload
            .get_text(ciris_persist::federation::envelope::paths::DIMENSION)
            .and_then(|v| v.as_text());
        let content = matches!(dim, Some(d) if d == super::CHAT_DIMENSION || d == super::FILE_DIMENSION);
        if !in_room || !content || (r.row_type != "scores" && r.row_type != "supersedes") {
            return Err(nf());
        }
        Ok(r)
    }

    /// Where an act of `w` in `room` is exercised: the room's roster head and
    /// whom the row speaks as (the room key's voice head in a private room).
    async fn act_facts(&self, room: &RoomView, w: &Writer, voice: Option<&Voice>) -> Result<(Digest32, super::SpeaksAs), Refusal> {
        let head = self.head(&room.group).await?;
        let vhead = voice.map(Voice::head).transpose().map_err(store)?;
        let speaks = self.speaks_as(w, vhead.as_ref()).await?;
        Ok((head, speaks))
    }

    /// **The flags naming `item` in `room`** (persist `content_class_flags`):
    /// each flag with whether its signer held `moderate` at the head it names.
    ///
    /// # Errors
    /// `moderation.item_not_found` when the item is no message or file of the
    /// room; `moderation.undecided` when persist cannot read the room yet.
    pub async fn item_flags(&self, room: &RoomView, item: &RowId) -> Result<ItemFlagsView, Refusal> {
        self.room_item(room, item).await?;
        self.flags_view(room, item).await
    }

    async fn flags_view(&self, room: &RoomView, item: &RowId) -> Result<ItemFlagsView, Refusal> {
        let readings = self.flag_readings(room, item).await?;
        let mut flags = Vec::with_capacity(readings.flags.len());
        for f in &readings.flags {
            let at = match first_statement(&self.engine, &f.flag).await? {
                Some(st) => rows::decode_statement(&st).map(|r| r.asserted_at_ms).unwrap_or(0),
                None => 0,
            };
            flags.push(view_of(f, at));
        }
        Ok(ItemFlagsView {
            community_id: room.group.clone(),
            item_attestation_id: hex_id(item),
            flags,
            waiting: readings.waiting.iter().map(hex_id).collect(),
        })
    }

    /// **Every flagged item of `room`**, each with its flags as
    /// [`Self::item_flags`] reads them: who flagged what, the class, when,
    /// cleared or not. The flags are found by the door's family index
    /// (`edition2_rows_of_family`) and kept where they are placed in this
    /// room; the items are those they name under `also:cites`.
    ///
    /// # Errors
    /// `chat.store_unavailable` when the index cannot be read; as
    /// [`Self::item_flags`] for each item.
    pub async fn room_flags(&self, room: &RoomView) -> Result<Vec<ItemFlagsView>, Refusal> {
        let dir = self.engine.federation_directory();
        let ids = dir.edition2_rows_of_family(&flag_family()).await.map_err(store)?;
        let mut items: Vec<RowId> = Vec::new();
        for id in ids {
            let Some(st) = first_statement(&self.engine, &id).await? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            if r.payload.get_text("community_id").and_then(|v| v.as_text()) != Some(room.group.as_str()) {
                continue;
            }
            for n in r.names.iter().filter(|n| n.role == "also:cites") {
                if !items.contains(&n.row) {
                    items.push(n.row);
                }
            }
        }
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            // A flag in a private room also cites its voice's key-list
            // entries; only a message or file of the room is an item.
            if self.room_item(room, item).await.is_err() {
                continue;
            }
            out.push(self.flags_view(room, item).await?);
        }
        Ok(out)
    }

    async fn flag_readings(&self, room: &RoomView, item: &RowId) -> Result<pm::ItemFlags, Refusal> {
        let gid = seats::group_id32(&room.group)
            .ok_or_else(|| Refusal::new(404, "community.not_found", room.group.clone()))?;
        let dir = self.engine.federation_directory();
        pm::content_class_flags(dir.as_ref(), &gid, item)
            .await
            .map_err(|e| undecided("persist ask::moderation::content_class_flags", e))
    }

    /// **Flag an item** (`content_class:{class}`, persist
    /// `content_class_flag`), signed by `person`'s key in the room, at the
    /// room's current roster head. Whether it holds anything is persist's
    /// reading of the signer's `moderate` seat at that head: a flag by a
    /// member with no such duty is written and holds nothing.
    ///
    /// **`reported` is a moderator's word here until the room can vote**
    /// (0.7.9). By a member with no `moderate` seat it is not a flag but a
    /// proposal: it opens the members' 48-hour window (CC 4.5.13), and where
    /// nobody's vote carries the item is removed for everyone. This server has
    /// no door for a vote yet, nor for a moderator's keep (CIRISServer#665,
    /// #873), so one member could take away anybody's message and nobody could
    /// say no. It is refused before anything is signed.
    ///
    /// # Errors
    /// `moderation.class_unknown` for a class outside [`FLAG_CLASSES`];
    /// `moderation.report_not_served` (501) for `reported` by a member who
    /// holds no `moderate` seat;
    /// `moderation.item_not_found`; `community.not_found` for a person not
    /// seated in the room; `chat.write_failed` when the door refuses the row.
    pub async fn flag_item(&self, room: &RoomView, person: &Writer, item: &RowId, class: &str) -> Result<RowId, Refusal> {
        if !FLAG_CLASSES.contains(&class) {
            return Err(Refusal::new(
                400,
                "moderation.class_unknown",
                format!("a flag's class is one of {FLAG_CLASSES:?}, not {class:?}"),
            ));
        }
        let (w, voice) = self.writer_in(room, person).await?;
        let r = self.room_item(room, item).await?;
        if class == REPORTED {
            let dir = self.engine.federation_directory();
            let holds = ciris_persist::ask::in_force::holds_duty(dir.as_ref(), &room.group, &w.pen.iss, super::FOUNDING_DUTY)
                .await
                .map_err(|e| undecided("persist ask::in_force::holds_duty", e))?;
            if !holds {
                return Err(Refusal::new(
                    501,
                    "moderation.report_not_served",
                    "For now, only someone who moderates this room can report what is in it.",
                ));
            }
        }
        let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
        // What was decided on this item before answers every report but one that
        // names it: a withhold that ended, a moderator's keep, a count of votes (CC
        // 4.5.13).
        let gid = seats::group_id32(&room.group)
            .ok_or_else(|| Refusal::new(404, "community.not_found", room.group.clone()))?;
        let decided = pm::new_report_names(self.engine.federation_directory().as_ref(), &gid, item)
            .await
            .map_err(|e| undecided("persist ask::moderation::new_report_names", e))?;
        if !decided.left_out.is_empty() {
            self.note(format!("a report in {} can't name {} row(s) of what was decided before", room.group, decided.left_out.len()));
        }
        let after: Vec<_> = decided.cites.iter().map(|row| row.0).collect();
        let act = RoomAct {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            voice: speaks.room_voice(),
            asserted_at_ms: super::now_ms(),
        };
        let d = pm::content_class_flag(
            &w.pen,
            &act,
            &Flag {
                item: &item.0,
                after: &after,
                author: &r.sub,
                class,
            },
        )
        .map_err(|e| Refusal::new(400, "moderation.malformed", e.to_string()))?;
        Ok(self.sign_put(&w, &d, "content_class_flag").await?.0)
    }

    /// **Clear the caller's own flags on an item**: a `content_withdraw` of
    /// each flag naming the item that `person`'s key in the room signed and
    /// that no withdrawal names yet. Another holder's flag is not cleared
    /// here: a withdrawal is its signer's (persist `content_withdraw`).
    ///
    /// # Errors
    /// `moderation.nothing_to_clear` (409) when the caller has no standing
    /// flag on the item; as [`Self::flag_item`] otherwise.
    pub async fn clear_item(&self, room: &RoomView, person: &Writer, item: &RowId) -> Result<Vec<RowId>, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        self.room_item(room, item).await?;
        let readings = self.flag_readings(room, item).await?;
        let mine: Vec<RowId> = readings
            .flags
            .iter()
            .filter(|f| f.signer == w.pen.iss && f.retractions.is_empty())
            .map(|f| f.flag)
            .collect();
        if mine.is_empty() {
            return Err(Refusal::new(
                409,
                "moderation.nothing_to_clear",
                format!("no flag of yours stands on {} in room {}", hex_id(item), room.group),
            ));
        }
        let mut out = Vec::with_capacity(mine.len());
        for f in &mine {
            out.push(self.retract(room, person, f, false).await?);
        }
        Ok(out)
    }

    /// **A member's choice to see a flagged item** (CC 4.5.13: "I consent to
    /// view this material reported as a potential infohazard"): one
    /// `view_consent:{class}` row of `person`'s own (persist `view_consent`)
    /// for each class a flag on the item names that no withdrawal names. It
    /// binds nobody but the viewer.
    ///
    /// # Errors
    /// `moderation.nothing_to_reveal` (409) when no flag stands on the item;
    /// `moderation.cannot_be_shown` (409) when persist holds it with no class
    /// a consent can answer; as [`Self::flag_item`] otherwise.
    pub async fn reveal_item(&self, room: &RoomView, person: &Writer, item: &RowId) -> Result<Vec<RowId>, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        self.room_item(room, item).await?;
        // What persist answers this reader (`items_view`, the reader's key in
        // the room): held with no class a consent can answer (a report that
        // closed undefended) is refused, and no consent row is written (an app
        // that does not read `may_reveal` still offers the choice).
        let hold = crate::room_moderation::held_for_viewer(self, room, &[*item], &w.pen.iss).await;
        let asked = match hold.get(item) {
            Some(crate::room_moderation::Hold::Held { classes, .. }) if classes.is_empty() => {
                return Err(Refusal::new(
                    409,
                    "moderation.cannot_be_shown",
                    format!("{} in room {} is held and no consent opens it", hex_id(item), room.group),
                ));
            }
            Some(crate::room_moderation::Hold::Held { classes, .. }) => Some(classes.clone()),
            _ => None,
        };
        let readings = self.flag_readings(room, item).await?;
        // The classes persist says a consent must answer; else those of the
        // flags that stand (an undecided read).
        let mut classes: Vec<String> = asked.unwrap_or_else(|| {
            readings
                .flags
                .iter()
                .filter(|f| f.retractions.is_empty())
                .map(|f| f.class.clone())
                .collect()
        });
        classes.sort();
        classes.dedup();
        if classes.is_empty() {
            return Err(Refusal::new(
                409,
                "moderation.nothing_to_reveal",
                format!("no flag stands on {} in room {}", hex_id(item), room.group),
            ));
        }
        let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
        let act = RoomAct {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            voice: speaks.room_voice(),
            asserted_at_ms: super::now_ms(),
        };
        let mut out = Vec::with_capacity(classes.len());
        for class in &classes {
            let d = pm::view_consent(&w.pen, &act, class, &item.0)
                .map_err(|e| Refusal::new(400, "moderation.malformed", e.to_string()))?;
            out.push(self.sign_put(&w, &d, "view_consent").await?.0);
        }
        Ok(out)
    }

    /// **A member takes back their choice to see a flagged item** (CC 4.5.13:
    /// "a withdrawal of that consent withholds it again"): a
    /// `content_withdraw` of each of `person`'s own `view_consent` rows naming
    /// the item that no withdrawal of theirs names yet. The consent names no
    /// voice head (persist `view_consent` writes `refs.also.cites` alone), so
    /// its withdrawal states none either: persist's `content_withdraw` asks
    /// the retraction's privacy to be the target's.
    ///
    /// # Errors
    /// `moderation.nothing_to_hide` (409) when no consent of the caller's
    /// stands on the item; as [`Self::flag_item`] otherwise.
    pub async fn hide_item(&self, room: &RoomView, person: &Writer, item: &RowId) -> Result<Vec<RowId>, Refusal> {
        let (w, _) = self.writer_in(room, person).await?;
        self.room_item(room, item).await?;
        let dir = self.engine.federation_directory();
        let consent = ciris_verify_core::namespace_match::family_id("view_consent:{class}");
        let named = dir.edition2_rows_naming(item, "also:cites").await.map_err(store)?;
        let head = self.head(&room.group).await?;
        let mut out = Vec::new();
        for id in named {
            let Some(st) = first_statement(&self.engine, &id).await? else { continue };
            let Ok(r) = rows::decode_statement(&st) else { continue };
            if r.family != consent || r.iss != w.pen.iss {
                continue;
            }
            let mut ended = false;
            for e in dir.edition2_rows_naming(&id, "target").await.map_err(store)? {
                let Some(est) = first_statement(&self.engine, &e).await? else { continue };
                if rows::decode_statement(&est).is_ok_and(|x| x.row_type == "withdraws" && x.iss == w.pen.iss) {
                    ended = true;
                }
            }
            if ended {
                continue;
            }
            let d = pr::content_withdraw(
                &w.pen,
                &Retraction {
                    target_statement: &st,
                    head: &head,
                    voice: RoomVoice::Public,
                    asserted_at_ms: super::now_ms(),
                },
            )
            .map_err(|e| Refusal::new(400, "moderation.malformed", e.to_string()))?;
            out.push(self.sign_put(&w, &d, "view_consent withdraw").await?.0);
        }
        if out.is_empty() {
            return Err(Refusal::new(
                409,
                "moderation.nothing_to_hide",
                format!("no choice of yours to see {} stands in room {}", hex_id(item), room.group),
            ));
        }
        Ok(out)
    }
}
