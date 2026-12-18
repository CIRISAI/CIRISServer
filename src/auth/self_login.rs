//! Self-at-login (§8.1.12.7) — the login ceremony of the auth subsystem.
//!
//! Composes persist v8.4.0's [`Engine::self_at_login`] (CIRISPersist#183): an
//! **app** occurrence (`device_class: phone | laptop`) and an **agent**
//! occurrence (`device_class: agent`) are co-admitted as two occurrences of ONE
//! user identity, self-DEK-cascaded, partnered, delegated (user → agent), and
//! promoted to the federation tier. The substrate does the flow; this is the
//! wiring.
//!
//! It is the prerequisite for **user-managed consent** (the 2.x → 3.x shift):
//! once the user's own occurrence is admitted + active, CEG consent (and
//! `withdraws`/erasure — GDPR Art. 17) are signed by the user's self-occurrence,
//! not by the agent.
//!
//! Endpoint: `POST /v1/self/login`, federation-signed by the user's identity
//! **or any admitted occurrence of it** (the corrected §5.6.8.8 admission — the
//! consenting user and the generating agent are both valid signers). Verified
//! through [`super::verify`], default [`HybridPolicy::Strict`].

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::engine::{SelfAtLoginInput, SelfAtLoginOccurrence};
use crate::gone::persist::federation::EncryptionPubkeys;
use crate::gone::persist::prelude::{Engine, HybridPolicy};
use serde::{Deserialize, Serialize};

use super::refusal::refuse;
use super::verify::{self, VerifyError};

#[derive(Clone)]
struct SelfLoginState {
    engine: Arc<Engine>,
    policy: HybridPolicy,
    /// Admin-eligible federation `key_id`s (the auto-mint eligibility allowlist),
    /// resolved at boot from the `auth.admin_key_ids` config:* object (Server 0.5
    /// — no env). Threaded into [`super::bootstrap::is_admin_eligible`].
    admin_key_ids: Arc<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct EncPubkeysDto {
    x25519_base64: String,
    ml_kem_768_base64: String,
}

impl From<EncPubkeysDto> for EncryptionPubkeys {
    fn from(d: EncPubkeysDto) -> Self {
        EncryptionPubkeys {
            x25519_base64: d.x25519_base64,
            ml_kem_768_base64: d.ml_kem_768_base64,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OccurrenceDto {
    occurrence_key_id: String,
    /// `phone | laptop` for the app, `agent` for the agent.
    device_class: String,
    #[serde(default)]
    hardware_attestation: Option<String>,
    #[serde(default)]
    encryption_pubkeys: Option<EncPubkeysDto>,
    #[serde(default)]
    transport_destinations: Vec<(String, String)>,
}


#[derive(Debug, Deserialize)]
struct SelfLoginRequest {
    identity_key_id: String,
    app: OccurrenceDto,
    agent: OccurrenceDto,
    bilateral_pair_id: String,
    #[serde(default)]
    delegation_scope: Option<Vec<String>>,
}


async fn self_login(State(st): State<SelfLoginState>, headers: HeaderMap, body: Bytes) -> Response {
    // EVERY refusal below is typed + logged via `refuse` (CIRISServer#389).
    // These six arms were the SILENT ones: a signed login ceremony could be
    // refused with a bare string and nothing in the node's log to say the
    // request had even arrived — the exact shape that cost the #1028 adoption.
    //
    // (1) Verify the request signature over its exact body bytes.
    let caller = match verify::verify_request(&st.engine, &headers, &body, st.policy).await {
        Ok(c) => c,
        Err(VerifyError::MissingHeader(h)) => {
            return refuse(
                StatusCode::UNAUTHORIZED,
                "auth.self_login.missing_signature_header",
                format!("missing {h}"),
            )
        }
        Err(VerifyError::AwaitsPersist) => return crate::auth::verify::awaits_persist(),
        Err(VerifyError::NoDirectory) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth.self_login.no_directory",
                "no federation directory",
            )
        }
        Err(VerifyError::SignatureInvalid(e)) => {
            return refuse(
                StatusCode::UNAUTHORIZED,
                "auth.self_login.signature_invalid",
                format!("signature verification failed: {e}"),
            )
        }
    };

    // (2) Parse.
    let req: SelfLoginRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "auth.self_login.malformed_body",
                format!("bad request body: {e}"),
            )
        }
    };

    // (3) Admission (§5.6.8.8): the signer must be the identity itself or an
    // admitted occurrence of it — the consenting user OR the generating agent.
    if !verify::signer_acts_for(&st.engine, &caller.key_id, &req.identity_key_id).await {
        return refuse(
            StatusCode::FORBIDDEN,
            "auth.self_login.signer_not_admitted",
            "signer is neither the identity key nor an admitted occurrence of it",
        );
    }

    // (4) 0.6 rev 17: persist 62 has no `self_at_login` ceremony (the
    // partnership grant + delegation + self-DEK cascade in one act).
    let _ = (req.app, req.agent, req.bilateral_pair_id, req.delegation_scope);
    refuse(
        StatusCode::NOT_IMPLEMENTED,
        "auth.self_login_awaits_persist",
        "Signing in this way isn't available on this device yet.",
    )
}

/// The `/v1/self/login` router — merge onto the read-API listener alongside
/// `/v1/identity`. Default [`HybridPolicy::Strict`] (no classical-only path).
///
/// `admin_key_ids` is the boot-resolved `auth.admin_key_ids` config:* allowlist
/// (Server 0.5 — replaces the `CIRIS_ADMIN_KEY_IDS` / `CIRIS_ROOT_KEY_ID` env):
/// an identity in it is auto-minted as ROOT → SYSTEM_ADMIN on first self-login.
pub fn router(engine: Arc<Engine>, policy: HybridPolicy, admin_key_ids: Vec<String>) -> Router {
    Router::new()
        .route("/v1/self/login", axum::routing::post(self_login))
        .with_state(SelfLoginState {
            engine,
            policy,
            admin_key_ids: Arc::new(admin_key_ids),
        })
}
