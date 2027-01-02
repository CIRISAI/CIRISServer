//! The SHARE path (0.6 rev 15): a trace re-stamped to federation level for
//! sharing. Only here is a trace scrubbed: persist's `seal_trace_row` scrubs
//! it at its level, takes the JCS of the scrubbed copy as the blob, and the
//! agent's key signs the `trace:complete:v1` row over it (Eric's ruling:
//! "scrub only should happen for traces re-stamped to federation level for
//! sharing"). The row and blob then go through persist's batch door, where
//! the row is a federation-tier statement edge may replicate.
//!
//! **The trigger is the agent's own consent** (CIRISServer#931, #900): every
//! captured trace is kept locally ([`super::store::keep_local`]); it is ALSO
//! shared ([`share_if_consented`]) while the key that signs traces (the
//! agent) holds a standing grant of `analyze:capacity`, as persist reads it
//! ([`consent_to_analysis`]). That consent is the OWNER's to state and
//! withdraw (Eric, 2026-10-16: consent is authored by the human, never by
//! the agent's or the node's key): [`grant_analysis`] / [`revoke_analysis`]
//! write the owner's `consent:state:granted:v1` / `consent:state:revoked:v1`
//! rows for the agent's key, signed by the owner's own key and standing on
//! the owner binding. The agent only reads the stance. No grant, no shared
//! row.

use serde_json::Value;

use super::seal::{self, SealError, SealedTrace};
use super::store::{self, Stored};

fn level_of(trace: &Value) -> Result<&str, SealError> {
    trace
        .get("trace_level")
        .and_then(Value::as_str)
        .ok_or_else(|| SealError {
            kind: "trace_statement_invalid".into(),
            detail: "the trace states no trace_level".into(),
        })
}

/// Seal `trace` for sharing under `signer` (the agent's composite key):
/// scrubbed at the trace's own level, signed. No store.
///
/// # Errors
/// persist's refusals by token ([`seal::seal`]).
pub async fn seal_for_sharing(
    engine: &ciris_persist::Engine,
    trace: &Value,
) -> Result<SealedTrace, SealError> {
    let (signer, heads) = signer_and_owner(engine, "ciris_server.seal_trace_for_sharing").await?;
    seal::seal_naming_owner(signer, trace, level_of(trace)?, &heads).await
}

/// The open engine's signer and the live owner bindings of the key it signs
/// as (the agent, on an agent install): what a shared trace row names in
/// `refs.head` / `refs.further_heads` (persist 62.0.5, CC ruling T1).
async fn signer_and_owner<'e>(
    engine: &'e ciris_persist::Engine,
    purpose: &'static str,
) -> Result<(&'e ciris_persist::signing::LocalSigner, ciris_persist::ask::seats::OwnerHeads), SealError> {
    let refuse = |kind: &str, detail: String| SealError { kind: kind.to_owned(), detail };
    let signer = engine
        .composite_signer(purpose)
        .map_err(|e| refuse(e.kind(), e.to_string()))?;
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| refuse("trace_signer_unreadable", e.to_string()))?;
    let agent = ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&key));
    let heads = engine
        .trace_owner_heads(&agent)
        .await
        .map_err(|e| refuse("trace_owner_unreadable", e.to_string()))?;
    Ok((signer, heads))
}

/// **Share `trace`**: seal it for sharing under the open engine's key (on an
/// agent install, the agent's) and put the row and blob through persist's
/// batch door. `consent_timestamp` is the batch's.
///
/// # Errors
/// persist's refusals by token: the seal's, and the door's
/// (`trace_signer_not_agent`, `schema_unsupported_version`, ...).
pub async fn share(
    engine: &ciris_persist::Engine,
    trace: &Value,
    consent_timestamp: &str,
) -> Result<Stored, SealError> {
    let level = level_of(trace)?;
    let (signer, heads) = signer_and_owner(engine, "ciris_server.traces.share").await?;
    let sealed = seal::seal_naming_owner(signer, trace, level, &heads).await?;
    let stamp = trace
        .get("trace_schema_version")
        .and_then(Value::as_str)
        .unwrap_or_else(|| super::trace_schema_version());
    let batch = seal::batch_bytes(&sealed, level, consent_timestamp, stamp, &chrono::Utc::now().to_rfc3339());
    store::persist_batch(engine, &batch).await
}


/// The consent scope a shared trace is for: its rows feed the capacity
/// evidence (crc-v1e).
pub const ANALYZE_SCOPE: &str = "analyze:capacity";

fn refuse(kind: &str, detail: impl std::fmt::Display) -> SealError {
    SealError { kind: kind.to_owned(), detail: detail.to_string() }
}

/// The identity reference of the open engine's key (the agent, on an agent
/// install): the key that signs traces.
///
/// # Errors
/// The signer's refusal.
pub async fn trace_signer(engine: &ciris_persist::Engine) -> Result<String, SealError> {
    let signer = engine.composite_signer("ciris_server.traces.consent").map_err(|e| refuse(e.kind(), &e))?;
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| refuse("trace_signer_unreadable", e))?;
    Ok(ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&key)))
}

/// Does consent cover `analyze:capacity` for `agent` now, as persist reads
/// it for `scorer` (the node that would score; a key never scores itself).
///
/// # Errors
/// The consent read's refusal.
pub async fn consent_to_analysis_of(
    engine: &ciris_persist::Engine,
    scorer: &str,
    agent: &str,
) -> Result<ciris_persist::federation::hard_case::ConsentState, SealError> {
    engine
        .capacity_consent(scorer, agent, None, Some(chrono::Utc::now().timestamp_millis()))
        .await
        .map(|c| c.stance)
        .map_err(|e| refuse("consent_unreadable", e))
}

/// [`consent_to_analysis_of`] for the key that signs this engine's traces.
///
/// # Errors
/// The signer's or the consent read's refusal.
pub async fn consent_to_analysis(
    engine: &ciris_persist::Engine,
    scorer: &str,
) -> Result<ciris_persist::federation::hard_case::ConsentState, SealError> {
    let agent = trace_signer(engine).await?;
    consent_to_analysis_of(engine, scorer, &agent).await
}

/// The owner lets an agent's traces be analysed.
const GRANTED: &str = "consent:state:granted:v1";
/// The owner takes it back.
const REVOKED: &str = "consent:state:revoked:v1";

/// The families of both.
pub(crate) fn consent_families() -> Vec<String> {
    [GRANTED, REVOKED].into_iter().filter_map(ciris_persist::federation::edition2::emit::family_of_dimension).collect()
}

/// The owner's word on the analysis of `agent`'s traces, to be signed with `pen`:
/// `grant` allows it, else it is taken back.
///
/// # Errors
/// `consent_signer_not_owner` when the pen's person holds no owner binding over
/// `agent`; the read's or the producer's refusal.
pub(crate) async fn consent_draft(
    engine: &ciris_persist::Engine,
    pen: &ciris_persist::ask::produce::Pen,
    agent: &str,
    grant: bool,
) -> Result<ciris_persist::federation::edition2::emit::Draft, SealError> {
    use ciris_persist::ask::produce::{consent_row, ClaimScope, ConsentStatement};
    let refs = engine
        .consent_refs(&pen.iss, agent)
        .await
        .map_err(|e| refuse("consent_unreadable", e))?;
    let (head, voice, prev) = (refs.head.map(|h| h.0), refs.voice.map(|h| h.0), refs.prev.map(|h| h.0));
    if head.is_none() {
        return Err(refuse(
            "consent_signer_not_owner",
            format!("{} holds no owner binding over {agent}: only the owner states this consent", pen.iss),
        ));
    }
    let cites: Vec<[u8; 32]> = refs.cites.iter().map(|c| c.0).collect();
    consent_row(
        pen,
        &ConsentStatement {
            dimension: if grant { GRANTED } else { REVOKED },
            subject: &pen.iss,
            consent_scope: grant.then_some(ANALYZE_SCOPE),
            for_key: Some(agent),
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        },
    )
    .map_err(|e| refuse("consent_row_invalid", e))
}

/// Keep the owner's signed word; its row id.
async fn keep_consent(engine: &ciris_persist::Engine, statement: &[u8]) -> Result<String, SealError> {
    engine
        .put_edition2_statement(statement, None)
        .await
        .map_err(|e| refuse("consent_put_refused", format!("{e:?}")))?;
    crate::mesh_runtime::wake_store().await;
    let id = ciris_persist::federation::edition2::names::RowId::of_statement(statement)
        .ok_or_else(|| refuse("consent_row_invalid", "the signed row has no id"))?;
    Ok(id.hex())
}

async fn owner_consent_statement(
    engine: &ciris_persist::Engine,
    owner: &crate::rooms::Writer,
    agent: &str,
    grant: bool,
) -> Result<String, SealError> {
    let draft = consent_draft(engine, &owner.pen, agent, grant).await?;
    let statement = owner.sign(&draft).await.map_err(|e| refuse("consent_sign_failed", e))?;
    keep_consent(engine, &statement).await
}

/// **This node takes what its owner signed on another device** about the traces of
/// the agent that runs here (CIRISServer#1174).
///
/// # Errors
/// `consent_row_invalid` for a row that isn't `owner`'s own word on this agent's
/// analysis; the door's refusal.
pub(crate) async fn take_consent(engine: &ciris_persist::Engine, owner: &str, statement: &[u8]) -> Result<String, SealError> {
    use ciris_verify_core::cde::Value as Cde;
    let agent = trace_signer(engine).await?;
    let row = ciris_persist::ask::rows::decode_statement(statement).map_err(|e| refuse("consent_row_invalid", e))?;
    let text = |member: &str| row.payload.get_text(member).and_then(Cde::as_text);
    let said = match text("dimension") {
        Some(GRANTED) => text("scope") == Some(ANALYZE_SCOPE),
        Some(REVOKED) => true,
        _ => false,
    };
    if !said || row.iss != owner || text("for_key_id") != Some(agent.as_str()) {
        return Err(refuse(
            "consent_row_invalid",
            format!("not the word of this node's owner on the analysis of the agent that runs here (signed by {})", row.iss),
        ));
    }
    let id = keep_consent(engine, statement).await?;
    crate::own_facts::kept::here().delete(crate::own_facts::kept::CONSENT_ASKED, &agent);
    Ok(id)
}

/// The owner said on this node, where their key is not, that `agent`'s traces may be
/// analysed (`grant`) or no longer. It is asked of them until it is signed.
pub(crate) fn ask_owner(agent: &str, grant: bool) {
    crate::own_facts::kept::here().put(crate::own_facts::kept::CONSENT_ASKED, agent, &grant);
}

/// What was said with [`ask_owner`] and is not signed yet: the agent, and what its
/// owner wants.
///
/// # Errors
/// The signer's or the consent read's refusal.
pub(crate) async fn asked_of_owner(engine: &ciris_persist::Engine, scorer: &str) -> Result<Option<(String, bool)>, SealError> {
    use ciris_persist::federation::hard_case::ConsentState;
    let kept = crate::own_facts::kept::here();
    let agent = trace_signer(engine).await?;
    let Some(grant) = kept.get::<bool>(crate::own_facts::kept::CONSENT_ASKED, &agent) else { return Ok(None) };
    if (consent_to_analysis_of(engine, scorer, &agent).await? == ConsentState::Granted) == grant {
        kept.delete(crate::own_facts::kept::CONSENT_ASKED, &agent);
        return Ok(None);
    }
    Ok(Some((agent, grant)))
}

/// **The owner grants `analyze:capacity` for `agent`**: the owner's
/// `consent:state:granted:v1` row, for the agent's key, signed by `owner`.
/// `Ok(None)` when consent already stands for `scorer` (nothing written).
///
/// # Errors
/// `consent_signer_not_owner` when `owner` holds no owner binding over
/// `agent`; the read's, the producer's, the signer's or the door's refusal.
pub async fn grant_analysis(
    engine: &ciris_persist::Engine,
    owner: &crate::rooms::Writer,
    agent: &str,
    scorer: &str,
) -> Result<Option<String>, SealError> {
    use ciris_persist::federation::hard_case::ConsentState;
    if consent_to_analysis_of(engine, scorer, agent).await? == ConsentState::Granted {
        return Ok(None);
    }
    owner_consent_statement(engine, owner, agent, true).await.map(Some)
}

/// **The owner withdraws it**: the owner's `consent:state:revoked:v1` row
/// for the agent's key. `Ok(None)` when no grant stands (nothing written).
///
/// # Errors
/// As [`grant_analysis`].
pub async fn revoke_analysis(
    engine: &ciris_persist::Engine,
    owner: &crate::rooms::Writer,
    agent: &str,
    scorer: &str,
) -> Result<Option<String>, SealError> {
    use ciris_persist::federation::hard_case::ConsentState;
    if consent_to_analysis_of(engine, scorer, agent).await? != ConsentState::Granted {
        return Ok(None);
    }
    owner_consent_statement(engine, owner, agent, false).await.map(Some)
}

/// What the trigger did with one kept trace.
#[derive(Debug, Clone, PartialEq)]
pub enum Shared {
    /// The signed row and blob went through the batch door.
    Shared(Stored),
    /// No standing grant: nothing left the local store. The stance, as read.
    NotConsented(&'static str),
    /// Consent stands and the share was refused (the seal's or the door's
    /// token, for example a trace blob over the store's cap).
    Refused(SealError),
}

impl Shared {
    /// One word for a log line or the Python answer.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            Self::Shared(_) => "shared".into(),
            Self::NotConsented(s) => format!("not_consented:{s}"),
            Self::Refused(e) => format!("refused:{}", e.kind),
        }
    }
}

/// **The share trigger**: share `trace` iff the trace signer's consent to
/// `analyze:capacity` stands for this node. Never fails the capture: a
/// refusal is an answer.
pub async fn share_if_consented(engine: &ciris_persist::Engine, trace: &Value, consent_timestamp: &str) -> Shared {
    match crate::node_key::this_node_id(engine).await {
        Ok(scorer) => share_if_consented_for(engine, &scorer, trace, consent_timestamp).await,
        Err(e) => Shared::Refused(refuse("node_unreadable", e)),
    }
}

/// [`share_if_consented`] with the scoring node named.
pub async fn share_if_consented_for(engine: &ciris_persist::Engine, scorer: &str, trace: &Value, consent_timestamp: &str) -> Shared {
    use ciris_persist::federation::hard_case::ConsentState;
    // One key for the node and the agent: there is no separate agent to
    // analyse, and a key never scores itself (CC 3.4.5).
    match trace_signer(engine).await {
        Ok(agent) if agent == scorer => return Shared::NotConsented("single_key"),
        Ok(_) => {}
        Err(e) => return Shared::Refused(e),
    }
    match consent_to_analysis(engine, &scorer).await {
        Ok(ConsentState::Granted) => {}
        Ok(ConsentState::Revoked) => return Shared::NotConsented("revoked"),
        Ok(ConsentState::Expired) => return Shared::NotConsented("expired"),
        Ok(_) => return Shared::NotConsented("unspecified"),
        Err(e) => return Shared::Refused(e),
    }
    match share(engine, trace, consent_timestamp).await {
        Ok(s) => Shared::Shared(s),
        Err(e) => {
            tracing::warn!(kind = %e.kind, detail = %e.detail, "trace share refused; the trace is kept locally only");
            Shared::Refused(e)
        }
    }
}
