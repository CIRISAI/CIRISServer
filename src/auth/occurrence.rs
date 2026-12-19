//! Self-occurrence **enrollment** — "add a second device (e.g. a phone) as an
//! occurrence of my self", and its inverse, "revoke the lost / stolen one"
//! (CIRISServer#76, CEG §5.6.8.8 / §11.7).
//!
//! A "self" is a roster of `identity_occurrence` rows over ONE root identity
//! key. [`super::verify::signer_acts_for`] treats any ACTIVE occurrence as a
//! full stand-in for the self, so adding a second device makes the founder's
//! fed-ID survive the loss of the first device — the OR-of-N redundancy a
//! single hardware-sealed key cannot give you.
//!
//! This is the **clean, single-purpose** version of what today can only be done
//! by abusing the `app` occurrence slot of `POST /v1/self/login` (which co-admits
//! an app + an agent + a partnership + a delegation in one ceremony). Enrolling
//! a backup *device* is none of that: it is one occurrence binding + the Self-DEK
//! cascade so the new device decrypts the self's at-rest content.
//!
//! Three routes, on the read-API listener (the signature is the gate — no
//! loopback), default [`HybridPolicy::Strict`]:
//!
//!   1. `POST /v1/self/occurrence` — ADD an occurrence, by a 0.5 signed request.
//!      It answers a named 501: no 0.6 node checks such a request, and the 0.5
//!      occurrence row it wrote is gone from persist 63. A device is added by
//!      [`crate::add_device`].
//!   2. `POST /v1/self/occurrence/revoke` — REVOKE a (lost/stolen) occurrence.
//!      Auth: a SURVIVING active occurrence (or the root). For a *stolen* device
//!      you MUST sign with a different surviving key — never the compromised one
//!      (CEG §11.7.4). A *voluntary* self-revoke (signer == revoked) is allowed.
//!      **Moved in 0.5.218** to [`crate::self_devices`] (CSD-037): the owner's
//!      session authorises it, the owner's pen signs it through persist's
//!      SIGNED, replicating door, and it is the same act as a node release
//!      (`self_devices::evict_device`). This router no longer serves it.
//!   3. `GET /v1/self/occurrences?identity_key_id=…` — LIST the active
//!      occurrences of a self (for the client identity page's device list).
//!      Read-only; unauthenticated by design (an occurrence roster is public
//!      §5.6.8.8 binding metadata — pubkeys + device_class — and a peer must be
//!      able to read it to resolve who-acts-for-whom; there is nothing secret to
//!      gate, same posture as `GET /v1/federation/self-key-record`).
//!      `include_revoked=true` adds the revoked ones (`revoked: true`); the
//!      identity's own owner session also sees each device's `label`
//!      (`crate::self_devices`, 0.5.216).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::federation::types::IdentityOccurrence;
use crate::gone::persist::prelude::{Engine, HybridPolicy};
use serde::{Deserialize, Serialize};

use super::verify::{self, VerifyError};

#[derive(Clone)]
struct OccurrenceState {
    engine: Arc<Engine>,
    policy: HybridPolicy,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

// ─── shared DTOs ─────────────────────────────────────────────────────────────

// ─── POST /v1/self/occurrence (ADD) ──────────────────────────────────────────

async fn add_occurrence(
    State(st): State<OccurrenceState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match verify::verify_request(&st.engine, &headers, &body, st.policy).await {
        Err(VerifyError::MissingHeader(h)) => err(StatusCode::UNAUTHORIZED, format!("missing {h}")),
        _ => crate::auth::verify::awaits_persist(),
    }
}

// ─── POST /v1/self/occurrence/revoke — MOVED (0.5.218) ───────────────────────
//
// The revoke lived here until 0.5.218, authorised by a request hybrid-signed by a
// surviving device key and written through persist's trusted-LOCAL door
// (`put_identity_occurrence_revocation_local`): unsigned, EXCLUDED from the signed
// replication read, so the revocation never left the node that wrote it (the
// #227 S2 carriage gap), and unreachable from the app, which authenticates with a
// bearer and got 401 on every call (CSD-037). It is now
// `crate::self_devices::revoke_occurrence`, which authorises the OWNER's session,
// signs the revocation with the owner's pen through persist's SIGNED door, and
// shares one implementation with node release (`self_devices::evict_device`).
// `tests/occurrence.rs` gates that the local door has no caller in `src/`.

// ─── GET /v1/self/occurrences (LIST) ─────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct ListQuery {
    identity_key_id: String,
    /// `true` also lists REVOKED occurrences (each with `revoked: true`), so a
    /// device-history page can show what was removed and when it was bound
    /// (`FSD/ROSTER_AND_DRIVE_CRUD.md` §2). Default: the active roster only.
    #[serde(default)]
    include_revoked: bool,
}

#[derive(Debug, Serialize)]
struct OccurrenceView {
    occurrence_key_id: String,
    device_class: String,
    /// `true` when this occurrence registered content-encryption pubkeys (i.e. it
    /// is a Self-DEK recipient and can decrypt the self's at-rest content).
    has_encryption_pubkeys: bool,
    /// Present when the occurrence carries hardware attestation.
    #[serde(skip_serializing_if = "Option::is_none")]
    hardware_attestation: Option<String>,
    /// RFC-3339 binding-asserted time.
    asserted_at: String,
    /// `true` for an occurrence a revocation has taken out of the self. Only
    /// ever `true` under `include_revoked=true`.
    revoked: bool,
    /// `true` when persist COUNTS this binding from the occurrence's side: the
    /// identity is among `active_identities_for_occurrence(occurrence)`, so the
    /// device's rows resolve to this person (authorization, consent, rooms).
    /// A row can be active on the roster and still `false`: an identity-signed
    /// binding the occurrence never agreed to resolves nothing
    /// (CIRISPersist#932; CIRISServer#871, where an agent listed here was its
    /// own key for every seat check). Always `false` for a revoked row.
    agreed: bool,
    /// The owner's display label for this device (`POST /v1/self/occurrence/label`).
    /// Returned ONLY to the identity's own owner session. The roster is public
    /// only for the nodes the owner announced (CIRISServer#655); the name a
    /// person gave their phone is never public.
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListOccurrencesResponse {
    identity_key_id: String,
    /// `owner` — the identity's own session read every row, labels included.
    /// `public` — everyone else: only the occurrences that are nodes the owner
    /// ANNOUNCED (CIRISServer#655). An owner with no announced node and an
    /// unknown identity get the identical `public` empty answer.
    audience: &'static str,
    /// The currently-ACTIVE occurrences (admitted, not revoked) — the device list
    /// — followed, under `include_revoked=true`, by the revoked ones.
    occurrences: Vec<OccurrenceView>,
}

fn occurrence_view(
    o: IdentityOccurrence,
    revoked: bool,
    agreed: bool,
    labels: &std::collections::HashMap<String, String>,
) -> OccurrenceView {
    OccurrenceView {
        agreed,
        label: labels.get(&o.occurrence_key_id).cloned(),
        occurrence_key_id: o.occurrence_key_id,
        device_class: o.device_class,
        has_encryption_pubkeys: o.encryption_pubkeys.is_some(),
        hardware_attestation: o.hardware_attestation,
        asserted_at: o.asserted_at.to_rfc3339(),
        revoked,
    }
}

/// Who a roster read is served to (CIRISServer#655, the maintainer's ruling of
/// 2026-09-25 under the lightnet/darknet split — CC 5.4.6).
enum RosterAudience {
    /// The identity's own owner session on this node: every row, with labels.
    Owner,
    /// Anyone else. They see the occurrences that ARE announced nodes — the
    /// devices the person chose to announce, that people can contact them
    /// through — and nothing else. With no announced node that is the empty
    /// answer an unknown identity gets, so the read does not reveal that the
    /// person exists.
    Public,
}

impl RosterAudience {
    fn token(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Public => "public",
        }
    }
}

/// The occurrence keys a stranger may see for `owner`: their ANNOUNCED nodes
/// (federation-scope owner-bindings — announce is per node), each widened to
/// every key of THIS node when it is this node, because a split install binds
/// the node key while its content occurrence is the actor's (the same fold
/// `peer::own_keys_of_this_node` exists for).
async fn public_occurrence_keys(
    engine: &Engine,
    owner: &str,
) -> Result<std::collections::HashSet<String>, String> {
    let announced = crate::auth::ownership::announced_nodes_of(engine, owner).await?;
    let mut keys: std::collections::HashSet<String> = announced.iter().cloned().collect();
    if let Ok(engine_key) = engine.local_derived_key_id().await {
        let own = crate::peer::own_keys_of_this_node(&engine_key);
        if own.iter().any(|k| keys.contains(k)) {
            keys.extend(own);
        }
    }
    Ok(keys)
}

async fn list_occurrences(
    State(st): State<OccurrenceState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    let directory = st.engine.federation_directory();
    // WHO IS ASKING decides WHAT they see. The roster is public — people must be
    // contactable — but not EXPOSED: a stranger sees only the devices the person
    // chose to announce. Everything else is the owner's.
    let audience = match crate::owner_gate::owner_caller(&st.engine, &headers, true).await {
        Ok(c) if c.owner_key_id == q.identity_key_id => RosterAudience::Owner,
        _ => RosterAudience::Public,
    };
    let empty = || {
        (
            StatusCode::OK,
            Json(ListOccurrencesResponse {
                identity_key_id: q.identity_key_id.clone(),
                audience: RosterAudience::Public.token(),
                occurrences: Vec::new(),
            }),
        )
            .into_response()
    };
    let public_ids: Option<std::collections::HashSet<String>> = match audience {
        RosterAudience::Owner => None,
        RosterAudience::Public => {
            match public_occurrence_keys(&st.engine, &q.identity_key_id).await {
                Ok(keys) if keys.is_empty() => return empty(),
                Ok(keys) => Some(keys),
                // Fail CLOSED, and silently to the caller: an error answer would
                // differ from the unknown-identity one.
                Err(e) => {
                    tracing::warn!(
                        identity = %q.identity_key_id,
                        error = %e,
                        "occurrence roster: could not read which nodes the owner announced — \
                         serving the empty public answer"
                    );
                    return empty();
                }
            }
        }
    };
    let visible = |o: &IdentityOccurrence| {
        public_ids
            .as_ref()
            .is_none_or(|ids| ids.contains(&o.occurrence_key_id))
    };
    let active = match directory
        .list_identity_occurrences_active(&q.identity_key_id)
        .await
    {
        Ok(occs) => occs,
        Err(e) => {
            if public_ids.is_some() {
                return empty();
            }
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("list_identity_occurrences_active: {e}"),
            );
        }
    };
    // Labels are the OWNER's, and only the owner reads them.
    let labels = match audience {
        RosterAudience::Owner => {
            crate::self_devices::labels_for(&st.engine, &q.identity_key_id).await
        }
        _ => std::collections::HashMap::new(),
    };
    let active_ids: std::collections::HashSet<String> =
        active.iter().map(|o| o.occurrence_key_id.clone()).collect();
    let mut occurrences: Vec<OccurrenceView> = Vec::new();
    for o in active.into_iter().filter(|o| visible(o)) {
        let agreed = directory
            .active_identities_for_occurrence(&o.occurrence_key_id)
            .await
            .is_ok_and(|ids| ids.iter().any(|i| i == &q.identity_key_id));
        occurrences.push(occurrence_view(o, false, agreed, &labels));
    }
    if q.include_revoked {
        let all = match directory
            .list_identity_occurrences_for(&q.identity_key_id)
            .await
        {
            Ok(all) => all,
            Err(e) => {
                if public_ids.is_some() {
                    return empty();
                }
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("list_identity_occurrences_for: {e}"),
                );
            }
        };
        let mut seen = std::collections::HashSet::new();
        occurrences.extend(
            all.into_iter()
                .filter(|o| !active_ids.contains(&o.occurrence_key_id))
                .filter(|o| visible(o))
                .filter(|o| seen.insert(o.occurrence_key_id.clone()))
                .map(|o| occurrence_view(o, true, false, &labels)),
        );
    }
    (
        StatusCode::OK,
        Json(ListOccurrencesResponse {
            identity_key_id: q.identity_key_id,
            audience: audience.token(),
            occurrences,
        }),
    )
        .into_response()
}

/// The self-occurrence-enrollment router — merge onto the read-API listener
/// beside `self_login::router`. Default [`HybridPolicy::Strict`] (no
/// classical-only path). The signature is the gate (no loopback layer) — exactly
/// the posture of `self_login`.
pub fn router(engine: Arc<Engine>, policy: HybridPolicy) -> Router {
    Router::new()
        .route("/v1/self/occurrence", axum::routing::post(add_occurrence))
        .route("/v1/self/occurrences", axum::routing::get(list_occurrences))
        .with_state(OccurrenceState { engine, policy })
}
