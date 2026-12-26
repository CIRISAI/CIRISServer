//! **The invitations this device sent for a room, and what became of each**
//! (0.7.9; CIRISServer#1109, CIRISClient#742).
//!
//! An invitation is a sealed envelope, not a row of the room, so nothing in
//! the store lists the ones that were sent. From 0.6 on `GET
//! /v1/communities/{id}/invites` answered an empty list, and a no reached the
//! inviter's device without any route that showed it.
//!
//! One note is kept in the sealed store for each person invited to a room:
//! the newest invitation, when it ends, and what is known of its answer. It
//! stays on this device: the other devices of the person did not send it, and
//! the other members are not told whom somebody invited.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use super::{now_ms, row_hex, store, Refusal, RoomView, RoomsHost, RowId, Voices};

/// The newest invitation of one person to a room.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentInvitation {
    /// Its proposal (row id, hex).
    pub proposal: String,
    /// The person who invited: this device's.
    pub by: String,
    /// The person invited.
    pub invitee: String,
    pub sent_ms: u64,
    /// When a yes to it no longer counts.
    pub expires_ms: u64,
    /// When their signed no was read here.
    #[serde(default)]
    pub declined_ms: Option<u64>,
    /// When their yes was read here (0.7.10): from then on the members decide.
    #[serde(default)]
    pub accepted_ms: Option<u64>,
    /// When it turned out that their yes can't be used: a new invitation is
    /// needed.
    #[serde(default)]
    pub lapsed_ms: Option<u64>,
    /// When they were first seen in the room.
    #[serde(default)]
    pub joined_ms: Option<u64>,
}

impl SentInvitation {
    /// The word the app reads (its `InviteState`). `None`: they joined, and
    /// are not in the room any more, so this is no invitation now.
    #[must_use]
    pub fn state(&self, seated: bool, now: u64) -> Option<&'static str> {
        if seated {
            Some("joined")
        } else if self.joined_ms.is_some() {
            None
        } else if self.declined_ms.is_some() {
            Some("declined")
        } else if self.accepted_ms.is_some() {
            // Their time was for the answer; it came.
            Some("accepted")
        } else if now >= self.expires_ms {
            Some("expired")
        } else {
            Some("pending")
        }
    }
}

impl SentInvitation {
    /// They had said yes, are not in, and that yes can't be used any more.
    #[must_use]
    pub fn accepted_lapsed(&self, state: &str) -> bool {
        self.lapsed_ms.is_some() && matches!(state, "pending" | "expired")
    }
}

impl Voices {
    async fn put_sent_invitation(&self, room: &str, i: &SentInvitation) -> Result<()> {
        self.kv
            .put(format!("sent_inv/{room}/{}", i.invitee).as_bytes(), &serde_json::to_vec(i)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn sent_invitation(&self, room: &str, invitee: &str) -> Result<Option<SentInvitation>> {
        let v = self.kv.get(format!("sent_inv/{room}/{invitee}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| serde_json::from_slice(&v).ok()))
    }

    async fn sent_invitations(&self, room: &str) -> Result<Vec<SentInvitation>> {
        let rows = self.kv.list(format!("sent_inv/{room}/").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows.into_iter().filter_map(|(_, v)| serde_json::from_slice(&v).ok()).collect())
    }
}

impl RoomsHost {
    /// `by` invited `invitee` to `room` with `proposal`. A newer invitation of
    /// the same person takes the place of the one before. Not kept: the
    /// invitation goes out all the same, and is only missing from the list.
    pub(super) async fn note_sent_invitation(&self, room: &str, by: &str, invitee: &str, proposal: &RowId) {
        let proposal = row_hex(proposal);
        let kept = async {
            let voices = self.voices().await.map_err(|e| anyhow!("{e}"))?;
            let sent_ms = now_ms();
            let expires_ms = voices.proposal(&proposal).await?.map_or(sent_ms, |p| p.expires_at_ms);
            let i = SentInvitation {
                proposal: proposal.clone(),
                by: by.to_owned(),
                invitee: invitee.to_owned(),
                sent_ms,
                expires_ms,
                declined_ms: None,
                accepted_ms: None,
                lapsed_ms: None,
                joined_ms: None,
            };
            voices.put_sent_invitation(room, &i).await
        };
        if let Err(e) = kept.await {
            tracing::warn!(room, error = %e, "rooms: a sent invitation is not kept in the list of this room's invitations");
        }
    }

    /// `invitee` said no to `proposal`, by a signed row this node checked.
    pub(super) async fn sent_invitation_declined(&self, room: &str, invitee: &str, proposal: &RowId) {
        let Ok(voices) = self.voices().await else { return };
        let Ok(Some(mut i)) = voices.sent_invitation(room, invitee).await else { return };
        if i.proposal != row_hex(proposal) || i.declined_ms.is_some() {
            return;
        }
        i.declined_ms = Some(now_ms());
        if let Err(e) = voices.put_sent_invitation(room, &i).await {
            tracing::warn!(room, error = %e, "rooms: that an invitation was declined is not kept");
        }
    }

    /// `invitee` said yes, with a key proven to be theirs, and is not in `room`
    /// yet.
    pub(super) async fn sent_invitation_accepted(&self, room: &str, invitee: &str) {
        self.set_answer(room, invitee, |i| {
            let new = i.accepted_ms.is_none();
            if new {
                (i.accepted_ms, i.lapsed_ms) = (Some(now_ms()), None);
            }
            new
        })
        .await;
    }

    /// The yes of `invitee` can't be used any more, and a new invitation is
    /// needed. `theirs`: false where it was not shown to be theirs at all; then
    /// only a yes that was in the list is taken back.
    pub(super) async fn sent_invitation_lapsed(&self, room: &str, invitee: &str, theirs: bool) {
        self.set_answer(room, invitee, |i| {
            let was = theirs || i.accepted_ms.is_some();
            if was {
                (i.accepted_ms, i.lapsed_ms) = (None, Some(now_ms()));
            }
            was
        })
        .await;
    }

    /// Change what is kept of the invitation; `change` answers whether it did.
    async fn set_answer(&self, room: &str, invitee: &str, change: impl FnOnce(&mut SentInvitation) -> bool) {
        let Ok(voices) = self.voices().await else { return };
        let Ok(Some(mut i)) = voices.sent_invitation(room, invitee).await else { return };
        if !change(&mut i) {
            return;
        }
        if let Err(e) = voices.put_sent_invitation(room, &i).await {
            tracing::warn!(room, error = %e, "rooms: what became of a yes to an invitation is not kept");
        }
    }

    /// The invitations `by` sent from this device for `room`, the newest
    /// first, each with the word for what became of it.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn sent_invitations(&self, room: &RoomView, by: &str) -> Result<Vec<(SentInvitation, &'static str)>, Refusal> {
        let voices = self.voices().await?;
        let mut out = Vec::new();
        for mut i in voices.sent_invitations(&room.group).await.map_err(store)? {
            if i.by != by {
                continue;
            }
            let seated = room
                .roster
                .iter()
                .any(|k| *k == i.invitee || self.person_behind(&room.group, k).as_deref() == Some(i.invitee.as_str()));
            let Some(state) = i.state(seated, now_ms()) else { continue };
            if seated && i.joined_ms.is_none() {
                i.joined_ms = Some(now_ms());
                let _ = voices.put_sent_invitation(&room.group, &i).await;
            }
            out.push((i, state));
        }
        out.sort_by(|a, b| b.0.sent_ms.cmp(&a.0.sent_ms).then_with(|| a.0.invitee.cmp(&b.0.invitee)));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent() -> SentInvitation {
        SentInvitation {
            proposal: "p".into(),
            by: "alice".into(),
            invitee: "bob".into(),
            sent_ms: 10,
            expires_ms: 100,
            declined_ms: None,
            accepted_ms: None,
            lapsed_ms: None,
            joined_ms: None,
        }
    }

    #[test]
    fn an_invitation_says_what_became_of_it() {
        assert_eq!(sent().state(false, 50), Some("pending"));
        assert_eq!(sent().state(false, 100), Some("expired"));
        assert_eq!(sent().state(true, 500), Some("joined"));
        let no = SentInvitation { declined_ms: Some(20), ..sent() };
        assert_eq!(no.state(false, 50), Some("declined"));
        assert_eq!(no.state(false, 500), Some("declined"), "a no stays a no");
        // Their yes came in time: what takes long now is the members' answer.
        let yes = SentInvitation { accepted_ms: Some(20), ..sent() };
        assert_eq!(yes.state(false, 50), Some("accepted"));
        assert_eq!(yes.state(false, 500), Some("accepted"), "never expired after a yes");
        assert_eq!(yes.state(true, 500), Some("joined"));
        let lapsed = SentInvitation { lapsed_ms: Some(30), ..sent() };
        assert_eq!(lapsed.state(false, 50), Some("pending"));
        assert!(lapsed.accepted_lapsed("pending") && lapsed.accepted_lapsed("expired"));
        assert!(!lapsed.accepted_lapsed("joined") && !lapsed.accepted_lapsed("accepted") && !sent().accepted_lapsed("pending"));
        // Kept by 0.7.9, which had no such mark.
        let old: SentInvitation = serde_json::from_str(r#"{"proposal":"p","by":"a","invitee":"b","sent_ms":1,"expires_ms":9}"#).expect("reads");
        assert_eq!(old.state(false, 5), Some("pending"));
        // They came in later all the same, by another member's invitation.
        assert_eq!(no.state(true, 50), Some("joined"));
        let was_in = SentInvitation { joined_ms: Some(30), ..sent() };
        assert_eq!(was_in.state(false, 50), None, "who joined and left is no open invitation");
    }
}
