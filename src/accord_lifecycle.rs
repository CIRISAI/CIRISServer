//! **The holders confirm a halt, or end it** (CC 4.2.1.1, CC 4.2.1.3; CIRISServer#1183).
//!
//! One holder stops every assistant; a strict majority of the holders keeps that past the
//! fuse (`accord:lifecycle:confirmed`) or ends it (`accord:lifecycle:active`). Until 0.7.13 a
//! holder could do the first from the app and nobody could do the second: the waiting list
//! said `confirm_or_resume`, and no route drafted either row.
//!
//! **One row, several holders.** Such a row is counted: every holder signs the SAME payload.
//! A second holder who drafted their own would make another row, and the two voices would
//! never add up. So a holder is first given the row that is already open for a halt in force
//! here ([`Open::draft_for`]), and a new one is drafted only where none is.
//!
//! This module reads and drafts. The count is the store's
//! (`federation::edition2::halt::put_lifecycle`), and the signing is done by
//! [`crate::accord_device`] (on the holder's own device) or [`crate::accord_invoke`] (a token
//! in this machine).

use std::collections::BTreeSet;

use axum::http::StatusCode;
use ciris_persist::ask::pending::PendingKind;
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::federation::edition2::halt::{self, lifecycle_draft, InvokeKind, LifecycleKind, LifecycleTerms};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::prelude::Engine;
use ciris_verify_core::cde::{self, Value as Cde};

use crate::accord_device::{refusal, Refusal};
use crate::accord_invoke::Drafted;

/// What a holder does: an act of their own, or a voice on a row the holders count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Invoke(InvokeKind),
    Answer(LifecycleKind),
}

impl From<InvokeKind> for Act {
    fn from(k: InvokeKind) -> Self {
        Self::Invoke(k)
    }
}

impl From<LifecycleKind> for Act {
    fn from(k: LifecycleKind) -> Self {
        Self::Answer(k)
    }
}

impl Act {
    /// The word the routes answer with.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Invoke(InvokeKind::Constitutional) => "halt",
            Self::Invoke(InvokeKind::Drill) => "drill",
            Self::Invoke(InvokeKind::Notify) => "notify",
            Self::Answer(LifecycleKind::Confirmed) => "confirm",
            Self::Answer(LifecycleKind::Active) => "resume",
        }
    }
}

/// `valid_until` of a new row. It decides nothing here: a counted row is taken whenever the
/// count is met, and it names one halt, so it can't be used for another.
const STATED_FOR_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// A row that is short of its count.
struct Short {
    row: RowId,
    statement: Vec<u8>,
    halt: RowId,
    voices_held: Vec<String>,
    voices_needed: usize,
}

/// What can be answered here now: the halts in force, and the rows already open on them.
pub struct Open {
    kind: LifecycleKind,
    /// The halts that stand here, in the order this node latched them. Never empty.
    standing: Vec<RowId>,
    /// The trust root in force, which the row is counted over.
    head: [u8; 32],
    /// The holders it seats: who they are, and the thumbprint of the key each signs with (a
    /// new one after a recovery, under the same identity).
    holders: Vec<(String, [u8; 32])>,
    /// Those of `kind` over a halt in `standing` and over `head`.
    short: Vec<Short>,
}

/// A holder's draft of an answer, with what they are to be shown.
pub struct Answer {
    pub drafted: Drafted,
    /// The halt it confirms or ends.
    pub halt: RowId,
    /// Who has signed this row already (identity references).
    pub voices_held: Vec<String>,
    pub voices_needed: usize,
    pub asserted_at_ms: u64,
    pub valid_until_ms: u64,
}

fn not_readable(what: &str, e: impl std::fmt::Display) -> Refusal {
    refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        "accord.lifecycle.not_readable",
        format!("This device couldn't read the halt right now, so nothing was prepared. Try again shortly. ({what}: {e})"),
    )
}

/// **Read what a holder can answer with `kind` here.**
///
/// # Errors
/// `accord.lifecycle.no_halt`: nothing is halted here. `accord.lifecycle.already_confirmed`.
/// `accord.lifecycle.not_readable`: a read failed, never answered as "no halt".
pub async fn open(engine: &Engine, kind: LifecycleKind) -> Result<Open, Refusal> {
    let dir = engine.federation_directory();
    let held = halt::halt_in_force(dir.as_ref(), crate::accord_halt_status::ACCORD_FAMILY_KEY_ID, chrono::Utc::now())
        .await
        .map_err(|e| not_readable("the halt in force", e))?;
    let no_halt = || {
        refusal(
            StatusCode::CONFLICT,
            "accord.lifecycle.no_halt",
            "No halt is in force on this device, so there's nothing to confirm or end. A halt that has run out needs a new halt.",
        )
    };
    let held = held.ok_or_else(no_halt)?;
    if kind == LifecycleKind::Confirmed && held.confirmed {
        return Err(refusal(
            StatusCode::CONFLICT,
            "accord.lifecycle.already_confirmed",
            "A majority of the holders has confirmed this halt already. It stays until a majority ends it.",
        ));
    }
    let standing = held.standing;
    if standing.is_empty() {
        // A halt of the earlier form: no row names it, so none ends it.
        return Err(no_halt());
    }
    let head = engine
        .genesis_in_force()
        .await
        .map_err(|e| not_readable("the trust root in force", e))?
        .head
        .ok_or_else(|| not_readable("the trust root in force", "this device holds no single one"))?
        .object_id;
    let holders: Vec<(String, [u8; 32])> = engine
        .accord_holders()
        .await
        .map_err(|e| not_readable("the holders", e))?
        .into_iter()
        .map(|h| (h.identity_ref, h.kid))
        .collect();
    let all: BTreeSet<String> = holders.iter().map(|(who, _)| who.clone()).collect();
    let mut short = Vec::new();
    for p in engine.pending_for(&all).await.map_err(|e| not_readable("the rows that wait on a holder", e))? {
        let PendingKind::AccordLifecycle { kind: word, halt: Some(target) } = &p.kind else { continue };
        if word != kind.as_str() || !standing.contains(target) {
            continue;
        }
        let statements = dir.edition2_voices(&p.row).await.map_err(|e| not_readable("a row's voices", e))?;
        // One over a trust root that was replaced counts nowhere: the holders begin again.
        let Some(statement) = statements.into_iter().next().filter(|s| halt::named_head(s) == Some(head)) else { continue };
        short.push(Short { row: p.row, statement, halt: *target, voices_held: p.voices_held, voices_needed: p.voices_needed });
    }
    // Every holder's device picks the same one: the most voices, then the lowest name.
    short.sort_by(|a, b| b.voices_held.len().cmp(&a.voices_held.len()).then(a.row.0.cmp(&b.row.0)));
    Ok(Open { kind, standing, head, holders, short })
}

impl Open {
    /// **The draft for the holder whose key's thumbprint is `kid`**: their voice on the open
    /// row, or the first voice of a new one.
    ///
    /// # Errors
    /// `accord.device.not_a_holder`. `accord.lifecycle.already_yours`: they signed the open row; it waits on the others.
    /// `accord.device.draft_failed`.
    pub fn draft_for(&self, kid: &[u8; 32], now_ms: u64) -> Result<Answer, Refusal> {
        let Some((holder, _)) = self.holders.iter().find(|(_, k)| k == kid).cloned() else {
            return Err(refusal(
                StatusCode::FORBIDDEN,
                "accord.device.not_a_holder",
                "That key isn't one of the accord's holder keys, so it can't run a drill or a halt.",
            ));
        };
        let failed = |e: String| refusal(StatusCode::BAD_GATEWAY, "accord.device.draft_failed", format!("The act could not be drafted: {e}"));
        if let Some(s) = self.short.iter().find(|s| !s.voices_held.contains(&holder)) {
            let draft = further_voice(&s.statement, &Pen { kid: *kid, iss: holder.clone() }).map_err(|e| failed(e.to_string()))?;
            return self.answer(draft, holder, s.halt, s.voices_held.clone(), s.voices_needed).map_err(failed);
        }
        if let Some(s) = self.short.first() {
            return Err(refusal(
                StatusCode::CONFLICT,
                "accord.lifecycle.already_yours",
                format!("You have signed this already. It waits on the other holders: {} of {} so far.", s.voices_held.len(), s.voices_needed),
            ));
        }
        let halt = self.standing[0];
        let mut nonce = [0u8; 32];
        ciris_crypto::random::fill(&mut nonce).map_err(|e| failed(format!("no randomness for the nonce: {e}")))?;
        let terms = LifecycleTerms {
            kind: self.kind,
            accord_root: crate::accord_halt_status::ACCORD_FAMILY_KEY_ID.to_owned(),
            halt: halt.0,
            head: self.head,
            invocation_id: format!("lc-{}", uuid::Uuid::new_v4().simple()),
            nonce,
            asserted_at_ms: now_ms,
            valid_until_ms: now_ms + STATED_FOR_MS,
        };
        let draft = lifecycle_draft(&terms, &holder, kid).map_err(|e| failed(e.to_string()))?;
        // Shown to the person only; the store counts.
        self.answer(draft, holder, halt, Vec::new(), self.holders.len() / 2 + 1).map_err(failed)
    }

    fn answer(
        &self,
        draft: ciris_persist::federation::edition2::emit::Draft,
        holder: String,
        halt: RowId,
        voices_held: Vec<String>,
        voices_needed: usize,
    ) -> Result<Answer, String> {
        let stated = cde::decode(&draft.payload).map_err(|e| format!("the drafted payload does not read back: {e}"))?;
        let text = |k: &str| stated.get_text(k).and_then(Cde::as_text).unwrap_or_default().to_owned();
        let ms = |k: &str| stated.get_text(k).and_then(Cde::as_u64).unwrap_or_default();
        let (asserted_at_ms, valid_until_ms, invocation_id) = (ms("asserted_at"), ms("valid_until"), text("invocation_id"));
        Ok(Answer {
            drafted: Drafted { holder, invocation_id, draft },
            halt,
            voices_held,
            voices_needed,
            asserted_at_ms,
            valid_until_ms,
        })
    }
}
