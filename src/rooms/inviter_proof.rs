//! 0.7.7: **who an invitation is from: the claim is proven first.**
//!
//! The proof is made of signed rows the invitation carries, and of rows about
//! the person held here:
//!
//! 1. the proposal is signed by the inviting key, for this room, and the answer
//!    key is the one on that key's own record;
//! 2. for a chat of two, the signed founding says the room is one;
//! 3. the in-room owner binding is signed by the inviting key AND by a node: that
//!    node vouches for the key (every sender since 0.6.7 carries it, #962);
//! 4. that node's one live owner, by the rows held here, is the person claimed.
//!
//! Once both are in the room, the person's own answer to this node's challenge
//! ([`crate::room_binding::OpenedBindings`]) takes the place of 3 and 4.
//!
//! Read anew each time: a row that lands, or an owner who ends a binding,
//! changes the answer. [`RoomsHost::inviter_proven_lately`] is for lists.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use ciris_persist::ask::admit::VoiceReading;
use ciris_persist::federation::edition2::group_id::check_group_roster_founding;
use ciris_persist::federation::edition2::verdict::{row_state, RowState};
use ciris_verify_core::namespace_match::family_id;

use super::{
    identity_ref, now_ms, row_of_hex, rows, store, text_of, Digest32, Invitation, Refusal, RoomsHost, RowId, Value, Voices, Writer,
    PAIR_ROOM_NAME, PROPOSAL_TTL_MS,
};
use crate::connect_requests::{self as requests, short};

/// How long a list may show the last reading: a proof found, and one not found.
const PROVEN_STANDS: Duration = Duration::from_secs(30);
const UNPROVEN_STANDS: Duration = Duration::from_secs(5);
/// The most readings kept for the lists.
const PROOFS_KEPT: usize = 1_024;
/// How long an accepted chat waits for the proof of whose it is.
const ACCEPTED_WAITS_MS: u64 = 4 * PROPOSAL_TTL_MS;

/// Whether an invitation is from the person it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InviterProof {
    /// It is.
    Proven,
    /// The rows held here say otherwise, or it carries nothing that could say
    /// so. The words are for the log.
    Unproven(String),
    /// Rows that decide it are not here. Not "probably".
    Waiting(String),
}

impl InviterProof {
    /// For the app: `true`, `false`, or `null` while it waits.
    #[must_use]
    pub fn told(&self) -> Option<bool> {
        match self {
            Self::Proven => Some(true),
            Self::Unproven(_) => Some(false),
            Self::Waiting(_) => None,
        }
    }
}

/// The invitation a request may accept.
pub(crate) enum Theirs {
    /// None that this person would accept.
    None,
    /// The person's, proven.
    Proven(Box<Invitation>),
    /// One says it is theirs, and the rows that would prove it are not here.
    Waits,
}

/// What a node named by an invitation says of the inviting key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Vouch {
    /// It vouches for it; its owner as known here.
    Yes(Option<String>),
    /// Its word, or its owner, does not read yet.
    Waits,
    /// It does not.
    No,
}

/// Whether a held statement is signed as it says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Signed {
    Yes,
    Waits,
    No,
}

/// The one person the invitation says it is from. `Err`: it names two.
fn claimed(inv: &Invitation) -> Result<Option<&str>, ()> {
    match (inv.pair_with.as_deref(), inv.inviter_person.as_deref()) {
        (Some(a), Some(b)) if a != b => Err(()),
        (Some(p), _) | (None, Some(p)) => Ok(Some(p)),
        (None, None) => Ok(None),
    }
}

/// The nodes' words about the inviting key, against the person claimed.
fn judge(claimed: &str, said: &[(String, Vouch)]) -> InviterProof {
    let (mut waits, mut no) = (None, None);
    for (node, v) in said {
        let n = short(node);
        match v {
            Vouch::Yes(Some(owner)) if owner == claimed => return InviterProof::Proven,
            Vouch::Yes(Some(_)) => no = Some(format!("node {n} vouches for it and is somebody else's")),
            Vouch::Yes(None) => waits = Some(format!("whose node {n} is, is not known here yet")),
            Vouch::Waits => waits = Some(format!("what node {n} says of it does not read yet")),
            Vouch::No => no = Some(format!("node {n} did not vouch for it")),
        }
    }
    match (waits, no) {
        (Some(w), _) => InviterProof::Waiting(w),
        (None, Some(n)) => InviterProof::Unproven(n),
        (None, None) => InviterProof::Unproven("no node vouches for it".to_owned()),
    }
}

impl Voices {
    /// A chat this person accepted while whose it is was not settled.
    async fn put_unsettled_pair(&self, owner: &str, inv: &Invitation) -> Result<()> {
        self.kv
            .put(format!("pair_unsettled/{owner}/{}", inv.room).as_bytes(), &serde_json::to_vec(inv)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn unsettled_pairs(&self, owner: &str) -> Result<Vec<Invitation>> {
        let rows = self.kv.list(format!("pair_unsettled/{owner}/").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows.into_iter().filter_map(|(_, v)| serde_json::from_slice(&v).ok()).collect())
    }

    async fn drop_unsettled_pair(&self, owner: &str, room: &str) -> Result<()> {
        self.kv.delete(format!("pair_unsettled/{owner}/{room}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }
}

impl RoomsHost {
    /// **Whether `inv` is from the person it says it is from** (see the module),
    /// read now.
    pub(crate) async fn inviter_proven(&self, inv: &Invitation) -> InviterProof {
        let Ok(claimed) = claimed(inv) else {
            return InviterProof::Unproven("it names two people".to_owned());
        };
        let Some(claimed) = claimed else {
            return InviterProof::Waiting("it does not say who it is from".to_owned());
        };
        let signer = match self.signed_by_the_inviter(inv).await {
            Ok(kid) => kid,
            Err(p) => return p,
        };
        if !inv.private {
            // A public room is invited to by the person's own key.
            return if inv.inviter == claimed {
                InviterProof::Proven
            } else {
                InviterProof::Unproven("another person's key signed it".to_owned())
            };
        }
        match self.kem_of(&identity_ref(&signer)).await {
            Ok(Some(k)) if hex::encode(&k) == inv.inviter_kem => {}
            Ok(Some(_)) => return InviterProof::Unproven("its answer key is not the one on the record of the key that signed it".to_owned()),
            Ok(None) | Err(_) => return InviterProof::Waiting("the record of the key that signed it is not here".to_owned()),
        }
        if inv.pair_with.is_some() {
            if let Err(p) = self.founded_for_two(inv).await {
                return p;
            }
        }
        if let Some(b) = self.bindings.get(&inv.room, &inv.inviter) {
            return if b.person == claimed {
                InviterProof::Proven
            } else {
                InviterProof::Unproven(format!("its key answered this device's question as {}", short(&b.person)))
            };
        }
        // The nodes the invitation's bindings named, and the one noted for the
        // key (an invitation held since before 0.7.7 kept no claims).
        let nodes: BTreeSet<String> = inv
            .claims
            .iter()
            .filter(|c| **c != inv.inviter && c.as_str() != claimed)
            .cloned()
            .chain(self.bindings.noted_node(&inv.room, &inv.inviter))
            .collect();
        let mut said = Vec::new();
        for node in nodes {
            let v = self.vouch(&node, &inv.room, &inv.inviter).await;
            said.push((node, v));
        }
        judge(claimed, &said)
    }

    /// [`Self::inviter_proven`] for a list, which is read every few seconds:
    /// the last reading for a short while.
    pub(crate) async fn inviter_proven_lately(&self, inv: &Invitation) -> InviterProof {
        // Everything the reading rests on that is not signed.
        let key = requests::id_from(&format!(
            "{} {} {} {:?} {:?} {} {}",
            inv.room, inv.proposal_row, inv.inviter, inv.pair_with, inv.inviter_person, inv.inviter_kem, inv.founding
        ));
        if let Some((at, p)) = requests::lock(&self.connect.proofs).get(&key) {
            let stands = if *p == InviterProof::Proven { PROVEN_STANDS } else { UNPROVEN_STANDS };
            if at.elapsed() < stands {
                return p.clone();
            }
        }
        let p = self.inviter_proven(inv).await;
        let mut all = requests::lock(&self.connect.proofs);
        if all.len() >= PROOFS_KEPT {
            all.retain(|_, (at, _)| at.elapsed() < PROVEN_STANDS);
        }
        if all.len() < PROOFS_KEPT {
            all.insert(key, (Instant::now(), p.clone()));
        }
        p
    }

    /// The key (thumbprint) that signed the proposal of `inv` as its inviter,
    /// for its room.
    async fn signed_by_the_inviter(&self, inv: &Invitation) -> Result<Digest32, InviterProof> {
        let Some(row) = row_of_hex(&inv.proposal_row) else {
            return Err(InviterProof::Unproven("it carries no proposal".to_owned()));
        };
        let dir = self.engine.federation_directory();
        let held = dir.edition2_voices(&row).await.unwrap_or_default();
        let mut waits = held.is_empty();
        for st in &held {
            let Ok(r) = rows::decode_statement(st) else { continue };
            if r.iss != inv.inviter || text_of(&r.payload, "group").as_deref() != Some(inv.room.as_str()) {
                continue;
            }
            match self.signed(&row, &r.statement_id).await {
                Signed::Yes => return Ok(r.kid),
                Signed::Waits => waits = true,
                Signed::No => {}
            }
        }
        Err(if waits {
            InviterProof::Waiting("its signature can't be checked yet".to_owned())
        } else {
            InviterProof::Unproven("the key it names did not sign it".to_owned())
        })
    }

    /// Whether the room of `inv` was founded as a chat of two, by its signed
    /// founding.
    async fn founded_for_two(&self, inv: &Invitation) -> Result<(), InviterProof> {
        let no = || InviterProof::Unproven("its room was not founded as a chat of two".to_owned());
        let f = hex::decode(&inv.founding).ok().and_then(|st| rows::decode_statement(&st).ok()).ok_or_else(no)?;
        let p = &f.payload;
        // The FIRST version of its roster, signed by its one member: only that
        // one is checked against the room's id.
        let first = p.get_text("refs").and_then(|r| r.get_text("head")).is_none();
        let by_its_founder = matches!(p.get_text("members"), Some(Value::Array(ms))
            if ms.len() == 1 && ms[0].get_text("key").and_then(Value::as_text) == Some(f.iss.as_str()));
        let is_one = first
            && by_its_founder
            && text_of(p, "group").as_deref() == Some(inv.room.as_str())
            && check_group_roster_founding(p).is_ok()
            && text_of(p, "membership").as_deref() == Some("private")
            && text_of(p, "name").as_deref() == Some(PAIR_ROOM_NAME);
        if !is_one {
            return Err(no());
        }
        match self.signed(&f.row_id, &f.statement_id).await {
            Signed::Yes => Ok(()),
            Signed::Waits => Err(InviterProof::Waiting("its room's founding can't be checked yet".to_owned())),
            Signed::No => Err(no()),
        }
    }

    /// Whether the held statement `id` of `row` is signed by the key it says
    /// (persist `voice_readings`). One that is not held is a wait.
    pub(super) async fn signed(&self, row: &RowId, id: &Digest32) -> Signed {
        let Ok(all) = self.engine.voice_readings(&row.0).await else { return Signed::Waits };
        match all.into_iter().find(|(s, _)| s == id) {
            Some((_, VoiceReading::Proven)) => Signed::Yes,
            Some((_, VoiceReading::Invalid(_))) => Signed::No,
            _ => Signed::Waits,
        }
    }

    /// What `node` says of the room key `voice` in `room`: its own signature on
    /// the in-room owner binding, which persist concludes only with both.
    pub(super) async fn vouch(&self, node: &str, room: &str, voice: &str) -> Vouch {
        let dir = self.engine.federation_directory();
        let own = family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
        let Ok(ids) = rows::rows_about_in_family(dir.as_ref(), &own, node).await else { return Vouch::Waits };
        let mut waits = false;
        for id in ids {
            let Ok(held) = dir.edition2_voices(&id).await else {
                waits = true;
                continue;
            };
            let is_it = held.iter().any(|st| {
                crate::room_binding::in_room_binding_of(st).is_some_and(|(a, n, r)| a == voice && n == node && r == room)
            });
            if !is_it {
                continue;
            }
            match row_state(dir.as_ref(), &id).await {
                Ok(RowState::Concluded) => {
                    return match crate::auth::ownership::owner_of(dir.as_ref(), node).await {
                        Ok(owner) => Vouch::Yes(owner),
                        // The owner's rows are here in part.
                        Err(_) => Vouch::Waits,
                    };
                }
                Ok(RowState::Absent) => {}
                Ok(RowState::Held(_)) | Err(_) => waits = true,
                // Kept and not concluded, waiting on nothing: a signature of
                // the two is missing. The node's own is the one that matters.
                Ok(RowState::KeptUnconcluded) => {
                    waits |= held.iter().filter_map(|st| rows::decode_statement(st).ok()).any(|r| r.iss == node);
                }
            }
        }
        if waits {
            Vouch::Waits
        } else {
            Vouch::No
        }
    }

    // ─── A chat accepted before it was proven ───────────────────────────────

    /// This person accepted `inv`, the invitation to a chat of two. Proven, it
    /// is their chat with that person from now on. Otherwise the room is theirs
    /// as any room is, and whose chat it is, is settled when it is proven
    /// ([`Self::settle_accepted_pairs`]).
    ///
    /// # Errors
    /// The sealed store.
    pub(super) async fn accepted_a_chat(&self, owner: &str, inv: &Invitation) -> Result<(), Refusal> {
        let Some(other) = inv.pair_with.as_deref() else { return Ok(()) };
        if self.inviter_proven(inv).await == InviterProof::Proven
            && matches!(self.chat_is_with(owner, other, &inv.room).await, Ok(true))
        {
            return Ok(());
        }
        self.voices().await?.put_unsettled_pair(owner, inv).await.map_err(store)
    }

    /// `room`, which this person accepted, is their chat with `other`, proven.
    /// Where this person has begun a room for the two as well, the rule of
    /// `settle_pair_races` stands: the lower id is kept, unless no invitation
    /// into theirs ever left. The higher one is kept only once both are in it
    /// and nobody came to the other. `false`: not to be told yet.
    async fn chat_is_with(&self, owner: &str, other: &str, room: &str) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let Some(mine) = voices.pair(owner, other).await.map_err(store)? else {
            voices.put_pair(owner, other, room).await.map_err(store)?;
            return Ok(true);
        };
        if mine == room {
            return Ok(true);
        }
        let people = |v: Option<super::RoomView>| v.map_or(0, |r| r.roster.len());
        if people(self.view(&mine).await?) >= 2 {
            return Ok(true);
        }
        let theirs_wins = room < mine.as_str()
            || !voices.proposed_into(&mine).await.map_err(store)?
            || people(self.view(room).await.unwrap_or(None)) >= 2;
        if theirs_wins {
            voices.put_pair(owner, other, room).await.map_err(store)?;
            voices.put_superseded(&mine, room).await.map_err(store)?;
        }
        Ok(theirs_wins)
    }

    /// The chats this person accepted and that were not settled then: read again
    /// (with every mail pass; the readings are kept a few seconds).
    pub(super) async fn settle_accepted_pairs(&self, owner: &str) {
        let Ok(voices) = self.voices().await else { return };
        for inv in voices.unsettled_pairs(owner).await.unwrap_or_default() {
            let other = inv.pair_with.as_deref().unwrap_or_default();
            let settled = match self.inviter_proven_lately(&inv).await {
                InviterProof::Proven => {
                    let done = matches!(self.chat_is_with(owner, other, &inv.room).await, Ok(true));
                    if done {
                        tracing::info!(target: requests::LOG_TARGET, "room {}, accepted earlier, is proven to be a chat with {}", short(&inv.room), short(other));
                    }
                    done
                }
                InviterProof::Unproven(why) => {
                    tracing::info!(target: requests::LOG_TARGET, "room {}, accepted earlier, is not a chat with {}: {why}", short(&inv.room), short(other));
                    true
                }
                InviterProof::Waiting(_) => false,
            };
            if settled || now_ms().saturating_sub(inv.received_at_ms) > ACCEPTED_WAITS_MS {
                let _ = voices.drop_unsettled_pair(owner, &inv.room).await;
            }
        }
    }

    // ─── Accepting by itself ────────────────────────────────────────────────

    /// The other's own invitation to a room of two, when connecting means
    /// accepting it: PROVEN to be theirs. Every invitation that names them is
    /// looked at. With no room of this person's own it is accepted; with one, the
    /// LOWER room id is kept on both sides (`settle_pair_races`). One case more
    /// than that rule: a room of ours that is the lower, into which no
    /// invitation ever left (their key was never found), is not known to them,
    /// so theirs is taken instead of both waiting for ever.
    pub(crate) async fn their_invitation(&self, other: &str, own: Option<&super::RoomView>) -> Theirs {
        let mut waits = false;
        for inv in self.invitations().await.unwrap_or_default() {
            if inv.pair_with.as_deref() != Some(other) {
                continue;
            }
            if let Some(mine) = own {
                if mine.group == inv.room || mine.roster.len() >= 2 {
                    continue;
                }
                if inv.room.as_str() >= mine.group.as_str() {
                    let known_to_them = match self.voices().await {
                        Ok(v) => v.proposed_into(&mine.group).await.unwrap_or(true),
                        Err(_) => true,
                    };
                    if known_to_them {
                        continue;
                    }
                }
            }
            match self.inviter_proven(&inv).await {
                InviterProof::Proven => return Theirs::Proven(Box::new(inv)),
                InviterProof::Waiting(_) => waits = true,
                InviterProof::Unproven(_) => {}
            }
        }
        if waits {
            Theirs::Waits
        } else {
            Theirs::None
        }
    }

    /// Whether an invitation still says it is from `other` with the proof not
    /// here.
    pub(crate) async fn waits_for_proof(&self, other: &str) -> bool {
        for inv in self.invitations().await.unwrap_or_default() {
            if inv.pair_with.as_deref() == Some(other) && matches!(self.inviter_proven(&inv).await, InviterProof::Waiting(_)) {
                return true;
            }
        }
        false
    }

    /// Accept `inv` as it was proven. Refused as not found when what is held for
    /// its room is another invitation by now.
    ///
    /// # Errors
    /// As [`RoomsHost::answer`].
    pub(crate) async fn accept_proven(&self, person: &Writer, inv: &Invitation) -> Result<String, Refusal> {
        let same = self.invitations().await?.into_iter().any(|i| {
            i.room == inv.room && i.proposal_row == inv.proposal_row && i.inviter == inv.inviter && i.inviter_kem == inv.inviter_kem
        });
        if !same {
            return Err(Refusal::new(404, "membership.invite_not_found", inv.room.clone()));
        }
        self.answer_as(person, inv.clone(), true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: &str = "urn:ietf:params:oauth:ckt:sha-256:BobKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const EVE: &str = "urn:ietf:params:oauth:ckt:sha-256:EveKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn inv(pair_with: Option<&str>, person: Option<&str>) -> Invitation {
        Invitation {
            room: "room-1".into(),
            name: None,
            private: true,
            inviter: "urn:key".into(),
            inviter_kem: String::new(),
            founding: String::new(),
            proposal_row: String::new(),
            received_at_ms: 0,
            pair_with: pair_with.map(str::to_owned),
            inviter_person: person.map(str::to_owned),
            claims: Vec::new(),
        }
    }

    /// Only a node that vouches for the key and is the claimed person's proves
    /// it. One proof is enough; a wait is never a no, nor a yes.
    #[test]
    fn only_the_persons_own_node_proves_it() {
        let n = |id: &str, v: Vouch| (format!("urn:ietf:params:oauth:ckt:sha-256:{id}zzzz"), v);
        let bobs = n("BobDev", Vouch::Yes(Some(BOB.into())));
        let eves = n("EveDev", Vouch::Yes(Some(EVE.into())));
        assert_eq!(judge(BOB, std::slice::from_ref(&bobs)), InviterProof::Proven);
        assert_eq!(judge(BOB, std::slice::from_ref(&eves)).told(), Some(false));
        assert_eq!(judge(BOB, &[eves.clone(), bobs]), InviterProof::Proven);
        assert_eq!(judge(BOB, &[n("NewDev", Vouch::Yes(None))]).told(), None, "a node nobody here knows");
        assert_eq!(judge(BOB, &[eves, n("NewDev", Vouch::Waits)]).told(), None);
        assert_eq!(judge(BOB, &[n("BobDev", Vouch::No)]).told(), Some(false), "named, and it did not sign");
        assert_eq!(judge(BOB, &[]).told(), Some(false), "nobody vouches");
        // Six characters of a node, never the whole id.
        let InviterProof::Unproven(why) = judge(BOB, &[n("EveDev", Vouch::Yes(Some(EVE.into())))]) else { panic!() };
        assert!(why.contains("EveDev") && !why.contains("EveDevz") && !why.contains("EveKey"), "{why}");
    }

    /// A sender before 0.7.7 names the person once (`pair_with`); one that names
    /// two different people is no proof of either.
    #[test]
    fn who_it_says_it_is_from() {
        assert_eq!(claimed(&inv(Some(BOB), None)), Ok(Some(BOB)));
        assert_eq!(claimed(&inv(Some(BOB), Some(BOB))), Ok(Some(BOB)));
        assert_eq!(claimed(&inv(None, Some(BOB))), Ok(Some(BOB)));
        assert_eq!(claimed(&inv(Some(BOB), Some(EVE))), Err(()));
        assert_eq!(claimed(&inv(None, None)), Ok(None));
    }
}
