//! **What waits for a person's own word in their rooms** (CIRISServer#1183, #1184): an
//! open report nobody of theirs voted on, an offer to moderate, the word that they are an
//! adult, where they accepted one without it, and in a group without a moderator the vote
//! and its outcome; a moderator whom the others want to stop.
//!
//! They stood in the lists of their room only, where nobody looks. A report nobody
//! answers takes the message away for everybody after 48 hours, so each member has to
//! hear of it in time. `crate::notification_routes` tells each once
//! (`to_sign` among the events) and lists them (`GET /v1/self/to-sign`).

use super::{family_of_dimension, rows, text_of, Refusal, RoomView, RoomsHost};
use ciris_persist::federation::self_at_login::DIMENSION_DELEGATES_TO;

/// One thing that waits for the person.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Waits {
    /// Its row, hex: the same on each of the person's devices.
    pub id: String,
    /// `report`, `moderator_offer`, `moderator_statement`, `moderator_vote`, `moderator_won`,
    /// `moderator_recall` or `appeal`; the accord's kinds keep their names
    /// (`crate::accord_waiting`).
    pub what: String,
    /// The room it is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The item a report is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// Until when an answer counts, ms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<i64>,
}

/// Whether a row of `family` can be something a person is asked about.
pub(super) fn may_ask(family: &str) -> bool {
    family == super::flags::flag_family()
        || family == ciris_persist::present::root::GRANT_FAMILY
        || family.starts_with("accord:")
        || super::election::may_change_one(family)
        || family.starts_with("reconsideration:")
        || Some(family) == family_of_dimension(DIMENSION_DELEGATES_TO).as_deref()
}

impl RoomsHost {
    /// **What waits for `person`'s word** in the rooms they are in. A room that doesn't
    /// read now is left out, and looked at again with the next row.
    ///
    /// # Errors
    /// The rooms or the reports can't be listed.
    pub async fn waits_for_word(&self, person: &str) -> Result<Vec<Waits>, Refusal> {
        let reported = self.reports_by_room().await?;
        let mut out = Vec::new();
        for room in self.rooms_of(person).await? {
            let found = async {
                let mut found = Vec::new();
                if reported.contains_key(&room.group) {
                    found.extend(self.reports_to_answer(&room, person).await?);
                }
                found.extend(self.offers_to(&room, person).await?);
                found.extend(self.votes_for(&room, person).await?);
                Ok::<_, Refusal>(found)
            };
            match found.await {
                Ok(f) => out.extend(f),
                Err(e) => tracing::info!(room = %crate::connect_requests::short(&room.group), reason = e.reason, detail = %e.detail, "what waits for a person's word in a room doesn't read yet"),
            }
        }
        Ok(out)
    }

    async fn reports_to_answer(&self, room: &RoomView, person: &str) -> Result<Vec<Waits>, Refusal> {
        let open = self.reports(room, person).await?.reports;
        Ok(open
            .into_iter()
            .filter(|r| !r.mine && r.my_vote.is_none())
            .map(|r| Waits {
                id: r.report_id,
                what: "report".to_owned(),
                room: Some(room.group.clone()),
                item: r.item_attestation_id,
                until_ms: Some(r.closes_at_ms),
            })
            .collect())
    }

    /// The vote of a group without a moderator, the moderators others want to stop, and the
    /// appeals this person decides.
    async fn votes_for(&self, room: &RoomView, person: &str) -> Result<Vec<Waits>, Refusal> {
        // A chat of two has no vote: it goes on in a new room.
        if self.pair_with(&room.group).await.is_some() {
            return Ok(Vec::new());
        }
        let Some(me) = self.speaker(room, person).await? else { return Ok(Vec::new()) };
        let waits = |id: String, what: &str, until_ms| Waits { id, what: what.to_owned(), room: Some(room.group.clone()), item: None, until_ms };
        let mut out = Vec::new();
        if let Some(e) = self.election(room, person).await? {
            if e.i_won {
                // Who is under 18 is not asked: the day to answer passes them over.
                if !self.is_a_minor(person).await? {
                    out.push(waits(format!("{}:won", e.election_id), "moderator_won", None));
                }
            } else if !e.over && e.my_ranks.is_empty() && !e.candidates.is_empty() {
                out.push(waits(e.election_id, "moderator_vote", e.ends_at_ms));
            }
        }
        out.extend(self.appeals_to_decide(room, &me).await?);
        out.extend(self.recalls(room, &me).await?.into_iter().filter(|r| r.key_id != me && !r.i_agreed).map(|r| waits(r.attestation_id, "moderator_recall", None)));
        Ok(out)
    }

    async fn is_a_minor(&self, person: &str) -> Result<bool, Refusal> {
        let minor = crate::self_age::holds_a_minors_band(&self.engine, person).await;
        minor.map_err(|e| super::said(503, "self.age_unreadable", "Your age couldn't be read on this device right now.", e))
    }

    async fn offers_to(&self, room: &RoomView, person: &str) -> Result<Vec<Waits>, Refusal> {
        let Some(me) = self.speaker(room, person).await? else { return Ok(Vec::new()) };
        // Who moderates is asked only where something about this person speaks of duties.
        let Some(family) = family_of_dimension(DIMENSION_DELEGATES_TO) else { return Ok(Vec::new()) };
        let about = self.engine.federation_directory().edition2_statements_about(&family, &me).await.map_err(super::store)?;
        let here = |st: &Vec<u8>| rows::decode_statement(st).is_ok_and(|r| text_of(&r.payload, "community_id").as_deref() == Some(room.group.as_str()));
        if !about.iter().any(here) {
            return Ok(Vec::new());
        }
        // Nobody under 18 is asked to say that they are an adult.
        if self.is_a_minor(person).await? {
            return Ok(Vec::new());
        }
        let waits = |row: &super::RowId, what: &str| Waits { id: super::row_hex(row), what: what.to_owned(), room: Some(room.group.clone()), item: None, until_ms: None };
        if let Some(row) = self.statement_owed(room, &me).await? {
            return Ok(vec![waits(&row, "moderator_statement")]);
        }
        let offers = self.moderators(room).await?.offers;
        Ok(offers.iter().filter(|o| o.to == me && !o.accepted).map(|o| waits(&o.row, "moderator_offer")).collect())
    }
}
