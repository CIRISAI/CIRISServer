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
//! They are told nothing: to them the invitation stays unanswered. What was kept
//! of it here goes, and the room remembers that their yes came while they were
//! blocked, so neither a second copy of it nor an unblock seats them. A new
//! invitation does.

use std::collections::BTreeSet;

use anyhow::{anyhow, Result};

use super::{cde, said, store, text_of, Proposed, Refusal, RoomsHost, Voices};
use crate::connect_requests::{self as requests, reason};
use crate::peer_block::ClaimGate;

/// Who stands behind a room key that wants in: the person and the node its
/// answer named. The acceptance that follows names neither, and may be read
/// after a restart.
type Behind = (Option<String>, Option<String>);

impl Voices {
    async fn put_behind(&self, room: &str, key: &str, b: &Behind) -> Result<()> {
        self.kv
            .put(format!("answer_by/{room}/{key}").as_bytes(), &serde_json::to_vec(b)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn behind(&self, room: &str, key: &str) -> Result<Behind> {
        let v = self.kv.get(format!("answer_by/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| serde_json::from_slice(&v).ok()).unwrap_or_default())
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
    /// Asked before each of the two writes that let them in.
    ///
    /// # Errors
    /// `connect.blocked`: this node refuses them, or did when they answered. The
    /// refusal ends in this node's log; no caller sends it.
    /// `block.refusal_unreadable`: the store did not answer (fail closed).
    pub(super) async fn let_in_unless_blocked(&self, room: &str, joiner: &str) -> Result<(), Refusal> {
        let voices = self.voices().await?;
        let (person, node) = voices.behind(room, joiner).await.map_err(store)?;
        let person = self.bindings.person_claimed(room, joiner).or(person);
        let node = self.bindings.noted_node(room, joiner).or(node);
        let mut who: BTreeSet<String> = BTreeSet::from([joiner.to_owned()]);
        who.extend(person.clone());
        who.extend(node.clone());
        let blocked = self.refuses_one_of(&who).await?;
        if !blocked {
            let before = voices.refused_answers(room).await.map_err(store)?;
            if before.iter().any(|(id, _)| who.contains(id)) {
                return Err(Refusal::new(
                    409,
                    reason::BLOCKED,
                    format!("{room}: {joiner} answered while blocked here; only a new invitation lets them in"),
                ));
            }
            // Read again with the acceptance, after a restart too.
            voices.put_behind(room, joiner, &(person, node)).await.map_err(store)?;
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

    /// `invitee` is invited into `room` anew: an earlier yes that came while
    /// they were blocked no longer stands against them.
    pub(super) async fn invited_anew(&self, room: &str, invitee: &str) {
        let Ok(voices) = self.voices().await else { return };
        for (id, person) in voices.refused_answers(room).await.unwrap_or_default() {
            if person == invitee || id == invitee {
                if let Err(e) = voices.kv.delete(format!("answer_refused/{room}/{id}").as_bytes()).await {
                    tracing::warn!(error = %e, "rooms: an answer refused during a block is still marked; the new invitation's yes may be refused too");
                }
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
