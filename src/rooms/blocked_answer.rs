//! 0.7.7: **somebody blocked here who says yes to an invitation from before the
//! block is not let in.**
//!
//! A block leaves the room of two. In a room of more it does not end an
//! invitation that is already with the other person, and their yes used to seat
//! them. So their answer is asked the same question as an invitation from them
//! is ([`crate::peer_block::gate_claims`], CC 3.4 rc24: "a claim is enough to
//! refuse, proven or not"), at both of its steps in a private room: before this
//! node proposes the room key they offer, and before the row that seats it.
//!
//! They are told nothing: to them the invitation stays unanswered. The proposal
//! kept here goes, and the room remembers that their yes came while they were
//! blocked, so neither a second copy of it nor an unblock seats them.
//!
//! A new invitation does. Their node holds a key for the room by then and shows
//! no further invitation into it (`leave::invitation_held`: a key held is read
//! as a seat), so they could not say yes again: the yes they gave, kept here,
//! answers the new invitation.

use std::collections::BTreeSet;

use anyhow::{anyhow, Result};

use super::{bytes_of, cde, said, store, text_of, Proposed, Refusal, RoomSealed, RoomView, RoomsHost, Value, Voices, Writer};
use crate::connect_requests::{self as requests, reason};
use crate::peer_block::ClaimGate;

/// Who an answer that offers a room key says stands behind it: the person of its
/// claim, and the node of its in-room owner binding.
fn behind(v: &Value) -> (Option<String>, Option<String>) {
    let person = bytes_of(v, "sealed").and_then(|b| RoomSealed::decode(&b).ok()).and_then(|r| r.claim).map(|c| c.person);
    let node = match v.get_text("owner_binding") {
        Some(Value::Array(sts)) => sts
            .iter()
            .filter_map(Value::as_bytes)
            .find_map(crate::room_binding::in_room_binding_of)
            .map(|(_, node, _)| node),
        _ => None,
    };
    (person, node)
}

impl Voices {
    /// The answer in which `key` asked into `room`, from when it came until its
    /// acceptance is acted on. The acceptance names neither the person nor the
    /// node, and may be read after a restart.
    async fn put_offer(&self, room: &str, key: &str, v: &Value) -> Result<()> {
        self.kv
            .put(format!("answer_offer/{room}/{key}").as_bytes(), &cde::encode(v))
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn offer(&self, room: &str, key: &str) -> Result<Option<Value>> {
        let v = self.kv.get(format!("answer_offer/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| cde::decode(&v).ok()))
    }

    async fn drop_offer(&self, room: &str, key: &str) -> Result<()> {
        self.kv.delete(format!("answer_offer/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    /// The answers to `room` read while their sender was blocked: (the id it
    /// came under, the person).
    async fn refused_answers(&self, room: &str) -> Result<Vec<(String, String)>> {
        let prefix = format!("answer_refused/{room}/");
        let rows = self.kv.list(prefix.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, v)| {
                let id = String::from_utf8(k).ok()?.strip_prefix(&prefix)?.to_owned();
                Some((id, String::from_utf8_lossy(&v).into_owned()))
            })
            .collect())
    }

    async fn put_refused_answer(&self, room: &str, id: &str, person: &str) -> Result<()> {
        self.kv
            .put(format!("answer_refused/{room}/{id}").as_bytes(), person.as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Drop what is kept of the invitations into `room` that name one of `who`.
    /// Answers the request id the last of them went by.
    async fn drop_invitations_to(&self, room: &str, who: &BTreeSet<String>) -> Result<Option<String>> {
        let mut last: Option<(u64, String)> = None;
        for (k, v) in self.kv.list(b"proposal/").await.map_err(|e| anyhow!("{e}"))? {
            let Ok(p) = serde_json::from_slice::<Proposed>(&v) else { continue };
            if p.room != room || !who.contains(&p.invitee) {
                continue;
            }
            let Some(row) = String::from_utf8(k).ok().and_then(|k| k.strip_prefix("proposal/").map(str::to_owned)) else {
                continue;
            };
            // A group invitation carries no id. The receiver makes one of the
            // room and the proposal (`RoomsHost::hold_invitation`), and this
            // is the same one: both logs name it alike.
            let carried = self
                .invitation(&row)
                .await?
                .and_then(|(_, pt)| cde::decode(&pt).ok())
                .and_then(|v| text_of(&v, "request_id"))
                .as_deref()
                .and_then(requests::read_id);
            let id = carried.unwrap_or_else(|| requests::id_from(&format!("{room} {row}")));
            // The proposal of their room key has no invitation of its own.
            let is_invitation = self.kv.get(format!("invitation/{row}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?.is_some();
            if is_invitation && last.as_ref().is_none_or(|(at, _)| *at < p.expires_at_ms) {
                last = Some((p.expires_at_ms, id));
            }
            self.kv.delete(format!("invitation/{row}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
            self.kv.delete(format!("proposal/{row}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        }
        Ok(last.map(|(_, id)| id))
    }
}

impl RoomsHost {
    /// Whether `joiner`, who answered an invitation into `room`, may be let in.
    /// Asked before each of the two writes that let them in: with the answer
    /// that offers their key (`offer`), and with the acceptance.
    ///
    /// # Errors
    /// `connect.blocked`: this node refuses them, or did when they answered. The
    /// refusal ends in this node's log; no caller sends it.
    /// `block.refusal_unreadable`: the store did not answer (fail closed).
    pub(super) async fn let_in_unless_blocked(&self, room: &str, joiner: &str, offer: Option<&Value>) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        if let Some(v) = offer {
            voices.put_offer(room, joiner, v).await.map_err(store)?;
        }
        let kept = match offer {
            Some(v) => behind(v),
            None => voices.offer(room, joiner).await.map_err(store)?.as_ref().map(behind).unwrap_or_default(),
        };
        let person = self.bindings.person_claimed(room, joiner).or(kept.0);
        let mut who: BTreeSet<String> = BTreeSet::from([joiner.to_owned()]);
        who.extend(person.clone());
        who.extend(self.bindings.noted_node(room, joiner).or(kept.1));
        if !self.refuses_one_of(&who).await? {
            let before = voices.refused_answers(room).await.map_err(store)?;
            if before.iter().any(|(id, _)| who.contains(id)) {
                return Err(Refusal::new(
                    409,
                    reason::BLOCKED,
                    format!("{room}: {joiner} answered while blocked here; only a new invitation lets them in"),
                ));
            }
            if offer.is_none() {
                // Nothing asks for it again.
                let _ = voices.drop_offer(room, joiner).await;
            }
            return Ok(());
        }
        let named = person.clone().unwrap_or_else(|| joiner.to_owned());
        // First the mark: with it an unblock seats nobody even if the rest is
        // cut short.
        for id in [Some(joiner.to_owned()), person].into_iter().flatten() {
            voices.put_refused_answer(room, &id, &named).await.map_err(store)?;
        }
        // Not the node: it is no invitee.
        let invited = BTreeSet::from([named.clone(), joiner.to_owned()]);
        let id = voices
            .drop_invitations_to(room, &invited)
            .await
            .map_err(store)?
            .unwrap_or_else(|| requests::id_from(&format!("{room} {named}")));
        requests::say_out(
            &id,
            &named,
            &format!(
                "they said yes to the invitation into room {}, and they are blocked on this device: they are not let in and are told \
                 nothing; after an unblock it takes a new invitation",
                requests::short(room)
            ),
        );
        Err(Refusal::new(409, reason::BLOCKED, format!("{room}: {joiner} is blocked here and is not let in")))
    }

    /// `invitee` was invited into `room` anew: a yes of theirs that came while
    /// they were blocked no longer stands against them, and answers this
    /// invitation (see the module). Asked again whether they are blocked.
    pub(super) async fn invited_anew(&self, person: &Writer, room: &RoomView, invitee: &str) {
        let Ok(voices) = self.voices().await else { return };
        let mut theirs: Vec<String> = voices.refused_answers(&room.group).await.unwrap_or_default().into_iter()
            .filter(|(id, named)| named == invitee || id == invitee)
            .map(|(id, _)| id)
            .collect();
        // Every mark first: one that is left refuses the yes below.
        for id in &theirs {
            if let Err(e) = voices.kv.delete(format!("answer_refused/{}/{id}", room.group).as_bytes()).await {
                tracing::warn!(error = %e, "rooms: an answer refused during a block is still marked; the new invitation's yes may be refused too");
            }
        }
        // An answer is kept under the room key it offers, never under a person.
        theirs.retain(|id| id != invitee);
        for key in theirs {
            let Ok(Some(offer)) = voices.offer(&room.group, &key).await else { continue };
            match self.on_key_offer(person, room, &key, &offer).await {
                Ok(()) => self.note(format!("{invitee} is invited into {} again: the yes they gave earlier is taken up", room.group)),
                Err(r) => self.note(format!("{invitee} is invited into {} again: the yes they gave earlier is not acted on: {r}", room.group)),
            }
        }
    }

    /// Whether this node refuses one of `who` (a person, their room key, the
    /// node they answer from).
    async fn refuses_one_of(&self, who: &BTreeSet<String>) -> Result<bool, Refusal> {
        let ids: Vec<String> = who.iter().cloned().collect();
        match crate::peer_block::gate_claims(&self.engine, &ids).await {
            ClaimGate::Take => return Ok(false),
            ClaimGate::Refused { .. } => return Ok(true),
            ClaimGate::Unreadable(e) => {
                return Err(said(
                    503,
                    "block.refusal_unreadable",
                    "This device couldn't check whether you blocked the person who sent this. Nothing was sent.",
                    e,
                ))
            }
            ClaimGate::Waiting(_) => {}
        }
        // Persist's reading waits on rows not here yet. An answer is read once,
        // so somebody nobody blocked must not lose theirs to that: it is
        // refused where what it names, or a binding held of that node, is a
        // blocked person's own word, and taken otherwise.
        let refused = crate::peer_block::refused_here(&self.engine).await;
        if !refused.is_disjoint(who) {
            return Ok(true);
        }
        let dir = self.engine.federation_directory();
        for peer in &refused {
            let nodes = crate::auth::ownership::owner_binding_candidates(dir.as_ref(), peer).await.map_err(store)?;
            if !nodes.is_disjoint(who) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
