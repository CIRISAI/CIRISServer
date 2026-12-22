//! 0.7.7: **a room moderator's flag, its clear, and a member's choice to see
//! a flagged item** (CIRISServer#911, step 2 of the moderation tracker
//! CIRISServer#1035), on persist's moderation lane (`ask::moderation`).
//!
//! Every row is persist's producer's, signed by the person's key in the room
//! (their room key in a private room): `content_class_flag` for a flag,
//! `content_withdraw` over the flag for a clear (only its own signer can
//! withdraw it), `view_consent` for a member's choice to see the item (CC
//! 4.5.13 with 3.1.9.2: the viewer's own row, nobody signs one for another).
//! The read is persist's `content_class_flags`: for each flag naming the
//! item, whether its signer held `moderate` over the room at the head the
//! flag names. The server writes no verdict over it.
//!
//! NOT HERE: whether the item is withheld from a given reader. Persist
//! v63.3.0 reads every flag as a members' report (`item_view` passes no
//! moderator's withhold to the Kernel's `report_state`) and keeps the one
//! reading of a reader's own consent private (`view_of`), so the hold on the
//! read path waits on a persist reading (reported on CIRISServer#1035).

use super::{first_statement, rows, seats, store, Digest32, Refusal, RoomView, RoomsHost, RowId, Voice, Writer};
use ciris_persist::ask::moderation::{self as pm, Flag, FlagReading, RoomAct};
use ciris_persist::ask::produce::GroupKind;

/// The flag classes a client may send (`content_class:{class}`; Server 0.5's
/// two words, the app's `moderateRoomItem`). The vocabulary is open at the
/// door (CC 3.3.12); the server takes these two so a typo is not a new class.
pub const FLAG_CLASSES: [&str; 2] = ["reported", "infohazard"];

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

fn view_of(f: &FlagReading) -> FlagView {
    FlagView {
        flag_attestation_id: hex_id(&f.flag),
        class: f.class.clone(),
        flagged_by: f.signer.clone(),
        by_moderator: f.by_moderator,
        retractions: f.retractions.iter().map(hex_id).collect(),
    }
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
        let readings = self.flag_readings(room, item).await?;
        Ok(ItemFlagsView {
            community_id: room.group.clone(),
            item_attestation_id: hex_id(item),
            flags: readings.flags.iter().map(view_of).collect(),
            waiting: readings.waiting.iter().map(hex_id).collect(),
        })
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
    /// # Errors
    /// `moderation.class_unknown` for a class outside [`FLAG_CLASSES`];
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
        let (head, speaks) = self.act_facts(room, &w, voice.as_ref()).await?;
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
    /// as [`Self::flag_item`] otherwise.
    pub async fn reveal_item(&self, room: &RoomView, person: &Writer, item: &RowId) -> Result<Vec<RowId>, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        self.room_item(room, item).await?;
        let readings = self.flag_readings(room, item).await?;
        let mut classes: Vec<String> = readings
            .flags
            .iter()
            .filter(|f| f.retractions.is_empty())
            .map(|f| f.class.clone())
            .collect();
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
}
