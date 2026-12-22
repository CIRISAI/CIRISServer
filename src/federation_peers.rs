//! **`/v1/federation/peers*`** — the agent-compat federation-peers surface
//! (CIRISServer Network card): the READ half (list + detail) plus, since
//! CIRISServer#261, the per-peer WRITE SIDEBAND (trust / appearance / SAS
//! verification) the CIRISAgent wave-2 DRY purge deletes from Python.
//!
//! The CIRIS desktop/mobile client's Network card lists the node's known
//! federation peers. On the Python agent this was served by
//! `FederationPeerListResponse` / `FederationPeerDetailResponse` +
//! `routes/federation/{peers,sas}.py`; in server mode the same data lives in
//! persist's `federation_directory` (`federation_keys` rows). This module
//! exposes it on the SAME wire contract the client expects (`LocalPeerState`),
//! so the card works unchanged. The deleted agent route files ARE the wire
//! spec — shapes below mirror them field-for-field.
//!
//! ## Wire contract (mirrors the agent)
//!
//!   - `GET /v1/federation/peers` → `{ "peers": [LocalPeerState…], "total": N }`
//!     (bare object — the client's `decodeFederationEnvelope` tolerates either a
//!     `{data:…}` wrapper or the bare body; the bare body is simplest).
//!   - `GET /v1/federation/peers/{key_id}` →
//!     `{ "peer": LocalPeerState, "reachability": null }` (the client tolerates a
//!     null `reachability` — server mode holds no Edge transport stats).
//!   - `PUT /v1/federation/peers/{key_id}/trust` (OWNER) — body
//!     `{ "trust": "trusted"|"untrusted"|"blocked"|"unknown" }` → `{ "data":
//!     LocalPeerState }` (the agent's `SuccessResponse(data=updated)` envelope;
//!     the client's `decodeFederationEnvelope` unwraps `data`). Served from
//!     0.7.7 by [`crate::peer_block`] on the chat state: `blocked` with
//!     `"refuse": true` refuses the peer and leaves the rooms of two
//!     (CIRISServer#1023); a plain `blocked` and the other words are the label
//!     written here ([`write_trust_label`]) until `peer:block` is named.
//!   - `PUT /v1/federation/peers/{key_id}/appearance` (OWNER) — body
//!     `{ "appearance": { "icon"?, "fg_color"?, "bg_color"? } }` → same envelope.
//!   - `GET /v1/federation/peers/{key_id}/sas` → `{ "data": { "key_id",
//!     "words": [5 BIP39 words], "digits": "6 digits" } }` — the Signal-style
//!     Short Authentication String, derived EXACTLY as the agent's Edge PyO3
//!     `peer_sas` does (`ciris_edge::sas`, protocol constant
//!     `ciris-edge::peer-sas::v1`), so both sides of a call read the same words.
//!   - `PUT /v1/federation/peers/{key_id}/sas` (OWNER) — body
//!     `{ "verified": bool }` records the out-of-band SAS comparison outcome
//!     (the "SAS verification state" leg of CIRISServer#261; the agent had no
//!     PUT — this is the server-native completion of the T-E5 "promote after
//!     SAS verification" flow). Responds `{ "data": { "key_id", "verified",
//!     "verified_at" } }`.
//!
//! `LocalPeerState` JSON: `key_id`, `pubkey_ed25519_base64`, `canonical` (bool),
//! `trust` ("trusted"|…), `first_seen` (RFC3339), `appearance` / `alias_override`
//! / `notes` / `last_seen`. The sideband fields default to null until the owner
//! writes them (below); `last_seen` stays null in server mode (presence is a
//! property of attempted contact — no Edge transport stats are projected here).
//!
//! ## Data source
//!
//! Modeled on [`crate::accord::list_holders`]: it reads
//! `engine.federation_directory().list_keys_by_identity_type(…)`. The
//! `FederationDirectory` trait has no "all keys" enumerator, so this UNIONs the
//! peer-relevant identity types (nodes, stewards, agents, accord holders, wise
//! authorities, partners, witnesses) and de-dups by `key_id`. Each
//! [`ciris_persist::federation::types::KeyRecord`] maps to a `LocalPeerState`:
//!
//!   - `key_id` / `pubkey_ed25519_base64`  ← record fields verbatim.
//!   - `canonical`  ← the `identity_type` set contains `canonical` (the
//!     authoritative `admission::is_canonical` predicate — earned via
//!     anchor-scrub, not guessed from role/key_id).
//!   - `trust`  ← `"blocked"` while a refusal of the peer stands
//!     ([`crate::peer_block::refused_here`]), else the owner's sideband label
//!     if one exists, else `"trusted"` (a directory row is an admitted key).
//!   - `refused`  ← whether a refusal of the peer stands (a `blocked` label
//!     alone refuses nothing).
//!   - `first_seen`  ← record `valid_from` (RFC3339).
//!   - `appearance`  ← the owner's sideband annotation (Sideband convention:
//!     appearance is a LOCAL-user annotation, never trusted from the wire).
//!
//! ## Sideband persistence (#261)
//!
//! Per-peer user sideband (trust override, appearance, SAS verification) is
//! persisted through [`crate::graph_config`] — one signed `config:{key}:v1` CEG row
//! per peer under `federation.peer_sideband.<key_id>` (a `Dict` value). This
//! deliberately reuses the config-as-CEG store instead of a bespoke table:
//! the rows are owner-authored node-local annotations (exactly config's
//! shape), they survive reseed/replication like any CEG object, and the
//! latest-wins fold gives us update semantics for free. The PUTs are gated
//! the SAME two ways `/v1/config` writes are (serve-only floor + owner
//! session); reads stay unauthenticated like the rest of this read surface.
//!
//! The node's OWN self key is excluded from the list.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::gone::persist::federation::types::{identity_type, KeyRecord};
use crate::gone::persist::prelude::Engine;

use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::{resolve_bearer, SessionCaller};
use crate::graph_config::{self, ConfigScope, ConfigValue};

/// The peer-relevant `identity_type`s the directory is queried across (the
/// trait has no list-all method, so we union these). Ordered most-canonical
/// first; de-dup by `key_id` keeps the first sighting.
const PEER_IDENTITY_TYPES: &[&str] = &[
    identity_type::NODE,
    identity_type::STEWARD,
    identity_type::WISE_AUTHORITY,
    identity_type::ACCORD_HOLDER,
    identity_type::PARTNER,
    identity_type::WITNESS,
    identity_type::AGENT,
];

#[derive(Clone)]
struct PeersState {
    engine: Arc<Engine>,
}

fn err(code: StatusCode, error: &str) -> Response {
    (code, Json(serde_json::json!({ "error": error }))).into_response()
}

/// The node's own derived federation `key_id` — the key excluded from the peer
/// list, the node whose owner-binding gates the sideband writes, and the
/// granter of the reciprocal consent below.
///
/// **Resolved from the engine, never accepted as a parameter**
/// (CIRISServer#372 Level 2). This module already knew the difference: the
/// test-anchor admit path derived it explicitly and warned in a comment that
/// "passing `st.self_key_id` (the composed `cfg.key_id`) risks a mismatch that
/// would make the idempotency read miss and the grant land under the wrong
/// granter". With no parameter left there is no second value to mismatch.
async fn self_key_id(st: &PeersState) -> Result<String, Response> {
    crate::self_identity::resolve(&st.engine, "federation_peers")
        .await
        .map_err(|e| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("{} ({e})", crate::self_identity::MESSAGE_TEXT),
            )
        })
}

/// The agent's 404 body for a sideband write on an unknown peer — mirrors
/// `routes/federation/peers.py`'s `PEER_NOT_FOUND` envelope verbatim
/// (`{"error", "key_id", "detail"}`), so a client that pattern-matches the
/// agent shape keeps working against the node.
pub(crate) fn peer_not_found(key_id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": "PEER_NOT_FOUND",
            "key_id": key_id,
            "detail": format!("peer {key_id:?} is not in the federation directory"),
        })),
    )
        .into_response()
}

// ─── Owner gate (#261) — IDENTICAL posture to /v1/config writes ─────────────
//
// The per-peer sideband PUTs are owner-authority acts on the node's local
// annotation store, so they are gated the SAME two ways a config write is
// (see [`crate::config_api`], which itself mirrors [`crate::federation_admin`]):
//
//   1. the serve-only floor ([`crate::auth::gate::require_owner_bound`]): an
//      owner-UNBOUND node refuses every sideband write (no responsible party
//      to root the authority in), and
//   2. the SYSTEM_ADMIN (owner) session gate (`resolve_bearer` →
//      `SessionCaller` → role+permission), matching the agent's
//      `require_system_admin` dependency on the deleted `peers.py` routes.

/// Owner-authority session gate — requires the `SYSTEM_ADMIN` (owner) role AND
/// [`Permission::FullAccess`]. Returns the verified caller, or a `401`/`403`/
/// `503` response to short-circuit. `pub(crate)` so the operator gate
/// ([`crate::auth::operator_gate`]) shares ONE gate implementation.
pub(crate) async fn require_owner_session(
    engine: &Arc<Engine>,
    headers: &HeaderMap,
) -> Result<SessionCaller, Response> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = token else {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "missing bearer session token",
        ));
    };
    match resolve_bearer(engine, token).await {
        Ok(Some(caller))
            if caller.role == UserRole::SystemAdmin
                && caller.permissions.contains(&Permission::FullAccess) =>
        {
            Ok(caller)
        }
        Ok(Some(_)) => Err(err(
            StatusCode::FORBIDDEN,
            "federation peer sideband writes require the owner (SYSTEM_ADMIN) role",
        )),
        Ok(None) => Err(err(StatusCode::UNAUTHORIZED, "invalid or expired session")),
        Err(e) => Err(err(StatusCode::SERVICE_UNAVAILABLE, &format!("store: {e}"))),
    }
}

/// The serve-only-floor gate (CC 3.2 / CC 1.13.5) — an owner-UNBOUND node
/// refuses every sideband write. Mirrors the config handler's check.
async fn require_owner_bound(st: &PeersState) -> Result<(), Response> {
    let self_key_id = self_key_id(st).await?;
    if crate::auth::gate::require_owner_bound(&st.engine, &self_key_id)
        .await
        .is_err()
    {
        return Err(err(
            StatusCode::FORBIDDEN,
            "this node has no responsible party (owner-binding) — peer sideband writes \
             refused (CC 3.2 / CC 1.13.5). Claim ownership first via POST /v1/setup/root.",
        ));
    }
    Ok(())
}

// ─── Per-peer sideband store (#261) — config-as-CEG, one Dict row per peer ──

/// Config-key prefix for the per-peer sideband rows. One key per peer:
/// `federation.peer_sideband.<key_id>` → [`PeerSideband`] as a `Dict` value.
const SIDEBAND_KEY_PREFIX: &str = "federation.peer_sideband.";

/// The per-peer user sideband — the owner's LOCAL annotations on a peer.
/// Persisted as one `config:{key}:v1` Dict row per peer (see module doc). All
/// fields optional so a partial write (trust only, appearance only, SAS
/// only) round-trips without clobbering siblings — the PUT handlers do a
/// read-modify-write on the whole struct.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PeerSideband {
    /// Trust override: "trusted"|"untrusted"|"blocked"|"unknown" (the
    /// agent's `PeerTrustState` vocabulary, locked to Edge's `EdgePeerTrust`).
    #[serde(skip_serializing_if = "Option::is_none")]
    trust: Option<String>,
    /// The `(icon, fg_color, bg_color)` appearance tuple — local UI sugar.
    #[serde(skip_serializing_if = "Option::is_none")]
    appearance: Option<PeerAppearance>,
    /// Whether the owner has confirmed the SAS words out-of-band.
    #[serde(skip_serializing_if = "Option::is_none")]
    sas_verified: Option<bool>,
    /// RFC3339 timestamp of the most recent SAS verification write.
    #[serde(skip_serializing_if = "Option::is_none")]
    sas_verified_at: Option<String>,
}

/// The agent's `PeerAppearance` (canonical_peer.py) — `extra="forbid"` there,
/// so `deny_unknown_fields` here keeps the two ends equally strict.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerAppearance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fg_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bg_color: Option<String>,
}

fn sideband_config_key(key_id: &str) -> String {
    format!("{SIDEBAND_KEY_PREFIX}{key_id}")
}

/// Read the sideband row for one peer (None if never written / tombstoned).
async fn load_sideband(st: &PeersState, key_id: &str) -> Result<Option<PeerSideband>, Response> {
    let entry = graph_config::get_config(&st.engine, &sideband_config_key(key_id))
        .await
        .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &format!("sideband: {e}")))?;
    Ok(entry.and_then(|e| {
        serde_json::to_value(&e.value)
            .ok()
            .and_then(|v| serde_json::from_value::<PeerSideband>(v).ok())
    }))
}

/// Read ALL peers' sideband rows in one prefix-scan (for the list overlay).
/// Best-effort: a store error degrades to "no overlay" rather than failing the
/// whole peer list — the directory rows are the load-bearing data.
async fn load_all_sidebands(st: &PeersState) -> HashMap<String, PeerSideband> {
    let mut out = HashMap::new();
    match graph_config::list_configs(&st.engine, Some(SIDEBAND_KEY_PREFIX)).await {
        Ok(map) => {
            for (key, entry) in map {
                let Some(peer_key_id) = key.strip_prefix(SIDEBAND_KEY_PREFIX) else {
                    continue;
                };
                if let Some(sb) = serde_json::to_value(&entry.value)
                    .ok()
                    .and_then(|v| serde_json::from_value::<PeerSideband>(v).ok())
                {
                    out.insert(peer_key_id.to_string(), sb);
                }
            }
        }
        Err(e) => {
            tracing::warn!("peer sideband prefix-scan failed (serving bare rows): {e}");
        }
    }
    out
}

/// Write the sideband row for one peer (signed `config:{key}:v1`, latest-wins).
async fn store_sideband(
    st: &PeersState,
    key_id: &str,
    sideband: &PeerSideband,
    updated_by: &str,
) -> Result<(), Response> {
    let value = match serde_json::to_value(sideband) {
        Ok(serde_json::Value::Object(map)) => ConfigValue::Dict(map),
        _ => {
            return Err(err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sideband serialization failed",
            ))
        }
    };
    graph_config::set_config(
        &st.engine,
        &sideband_config_key(key_id),
        value,
        updated_by,
        ConfigScope::Local,
    )
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("sideband: {e}")))?;
    Ok(())
}

/// The client-facing `LocalPeerState` (server-mode projection of a `KeyRecord`).
#[derive(Debug, Serialize)]
struct LocalPeerState {
    key_id: String,
    pubkey_ed25519_base64: String,
    /// The ML-DSA-65 half (present on a hybrid-complete row; `None` on a legacy
    /// bookmark). Projected so the accord admit-node card can auto-fill BOTH of a
    /// selected owned node's pubkeys from the local directory — no manual paste.
    #[serde(skip_serializing_if = "Option::is_none")]
    pubkey_ml_dsa_65_base64: Option<String>,
    canonical: bool,
    /// One of "trusted"|"untrusted"|"blocked"|"unknown". A directory row is an
    /// admitted key ⇒ "trusted", unless the owner wrote a sideband override.
    trust: String,
    /// Whether a refusal of the peer stands on this node (CIRISServer#1023):
    /// `trust: "blocked"` alone may be a label that refuses nothing.
    refused: bool,
    /// RFC3339 — the record's `valid_from`.
    first_seen: String,
    // Per-peer user sideband (#261) — overlaid from the config-as-CEG rows
    // when present; null until the owner writes them.
    appearance: Option<PeerAppearance>,
    alias_override: Option<String>,
    notes: Option<String>,
    last_seen: Option<String>,
}

/// `true` if the key is a canonical / founding bootstrap server, **and the quorum
/// has not withdrawn that role**.
///
/// # This was a second opinion, and it disagreed with the first
///
/// It read set-membership alone and its doc called that "the AUTHORITATIVE
/// predicate `admission::is_canonical` uses". That was true at persist v13.0.0.
/// v13.1.0 (CIRISPersist#377) superseded it: `Engine::is_canonical` now resolves
/// through `is_canonical_effective`, which is set-membership AND
/// `lookup_canonical_withdrawal(key_id).is_none()` — in persist's words, "a
/// WITHDRAWN canonical reads false (the raw set-membership still carries the role
/// token, but the quorum revoked it)".
///
/// So one node answered this two ways depending which surface you asked:
/// `accord_provision` already calls the tombstone-aware `engine.is_canonical`,
/// while this rendered `"canonical": true` for a key the accord had de-canonicalised
/// — on `GET /v1/federation/peers`, the surface an operator would check the
/// withdrawal ON, and in the canonical tally beside it. The withdraw plane is live
/// here (`list_canonical_withdrawals`, `supersede_canonical`), so this was not
/// hypothetical: a successful de-canonicalisation looked like a failed one.
///
/// It takes the directory now because the answer is not in the row.
async fn is_canonical(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    rec: &KeyRecord,
) -> bool {
    if !identity_type::set_contains(&rec.identity_type, identity_type::CANONICAL) {
        return false;
    }
    // A read failure is NOT "not canonical" — that would silently demote every
    // canonical peer during a store outage. Fall back to the role token and let
    // the outage surface elsewhere, rather than inventing a de-canonicalisation.
    match dir.lookup_canonical_withdrawal(&rec.key_id).await {
        Ok(w) => w.is_none(),
        Err(e) => {
            tracing::warn!(
                key_id = %rec.key_id, error = %e,
                "could not read the canonical-withdrawal tombstone — reporting the role token as \
                 carried. A withdrawn canonical may read `true` until the store answers again"
            );
            true
        }
    }
}

/// The `trust` word a peer reads as: `blocked` while a refusal stands
/// (CIRISServer#1023, CC 3.4), else the owner's label (a `blocked` label reads
/// `blocked`, as before 0.7.7), else `default`. Whether a refusal stands is
/// [`LocalPeerState::refused`].
fn trust_word(sideband: Option<&PeerSideband>, refused: bool, default: &str) -> String {
    if refused {
        return "blocked".to_string();
    }
    sideband
        .and_then(|s| s.trust.clone())
        .unwrap_or_else(|| default.to_string())
}

async fn to_peer(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    rec: KeyRecord,
    sideband: Option<&PeerSideband>,
    refused: bool,
) -> LocalPeerState {
    let canonical = is_canonical(dir, &rec).await;
    LocalPeerState {
        key_id: rec.key_id,
        pubkey_ed25519_base64: rec.pubkey_ed25519_base64,
        pubkey_ml_dsa_65_base64: rec.pubkey_ml_dsa_65_base64,
        canonical,
        trust: trust_word(sideband, refused, "trusted"),
        refused,
        first_seen: rec.valid_from.to_rfc3339(),
        appearance: sideband.and_then(|s| s.appearance.clone()),
        alias_override: None,
        notes: None,
        last_seen: None,
    }
}

/// Collect every peer-relevant directory key (union of [`PEER_IDENTITY_TYPES`]),
/// de-duped by `key_id`, EXCLUDING the node's own self key. The owner's
/// sideband rows are overlaid per peer (trust override + appearance).
async fn collect_peers(st: &PeersState) -> Result<Vec<LocalPeerState>, Response> {
    let self_key_id = self_key_id(st).await?;
    let sidebands = load_all_sidebands(st).await;
    let refused = crate::peer_block::refused_here(&st.engine).await;
    let dir = st.engine.federation_directory();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut peers: Vec<LocalPeerState> = Vec::new();
    for ty in PEER_IDENTITY_TYPES {
        let rows = dir
            .list_keys_by_identity_type(ty)
            .await
            .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &format!("store: {e}")))?;
        for rec in rows {
            if rec.key_id == self_key_id {
                continue; // exclude self
            }
            if !seen.insert(rec.key_id.clone()) {
                continue; // already collected under an earlier identity_type
            }
            let sideband = sidebands.get(&rec.key_id);
            let is_refused = refused.contains(&rec.key_id);
            peers.push(to_peer(dir.as_ref(), rec, sideband, is_refused).await);
        }
    }

    // ── Announced-but-not-admitted peers (CIRISServer#289) ──────────────────
    //
    // edge has been WRITING these rows all along — `reticulum.rs record_announced_peer`,
    // whose own comment names `GET /v1/federation/peers` as the intended consumer
    // (CIRISEdge#362) — and nothing here ever read them. A node you have heard
    // announce, but never admitted, was invisible in the peer list.
    //
    // These are NOT keys. The rows carry no provenance and must never reach a
    // verification path; they project as `canonical=false, trust="unknown"`,
    // which is the honest rendering of "heard, not vouched for".
    //
    // `to_peer` is deliberately BYPASSED: it resolves trust and canonicality
    // from the directory, and these keys are by definition absent from it.
    match dir.list_announced_peers().await {
        Ok(rows) => {
            for a in rows {
                if a.key_id == self_key_id || !seen.insert(a.key_id.clone()) {
                    // An admitted key wins: it has provenance, this row has none.
                    continue;
                }
                let sideband = sidebands.get(&a.key_id);
                let is_refused = refused.contains(&a.key_id);
                peers.push(LocalPeerState {
                    key_id: a.key_id,
                    pubkey_ed25519_base64: a.pubkey_ed25519_base64,
                    pubkey_ml_dsa_65_base64: a.pubkey_ml_dsa_65_base64,
                    canonical: false,
                    // "unknown" is the DEFAULT, not a constant: an owner who has
                    // explicitly marked this key (say `blocked`) means it, and a
                    // bookmark is exactly where that matters most.
                    trust: trust_word(sideband, is_refused, "unknown"),
                    refused: is_refused,
                    first_seen: a.first_seen_at.to_rfc3339(),
                    appearance: sideband.and_then(|s| s.appearance.clone()),
                    alias_override: None,
                    notes: None,
                    // The liveness signal an admitted row does not carry.
                    last_seen: Some(a.last_seen_at.to_rfc3339()),
                });
            }
        }
        // NOT the 503 the loop above uses. The trait default is
        // `Error::Unsupported`, so mapping this to SERVICE_UNAVAILABLE would take
        // the ENTIRE peers endpoint down on any backend without the table — a
        // strictly worse outcome than the omission this fixes.
        Err(e) => {
            tracing::warn!(
                error = %e,
                "announced-peer bookmarks unavailable — listing admitted peers only. \
                 Peers this node has heard announce but not admitted will not appear."
            );
        }
    }

    Ok(peers)
}

/// `GET /v1/federation/peers` → `{ "peers": [LocalPeerState…], "total": N }`.
async fn list_peers(State(st): State<PeersState>) -> Response {
    match collect_peers(&st).await {
        Ok(peers) => {
            let total = peers.len();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "peers": peers, "total": total })),
            )
                .into_response()
        }
        Err(resp) => resp,
    }
}

/// `GET /v1/federation/peers/{key_id}` →
/// `{ "peer": LocalPeerState, "reachability": null }` (404 if unknown).
/// `GET /v1/federation/allegiance` — this node's own allegiance facts (its and
/// its owner's key records; the owner-binding and root-acceptance rows), for a
/// peer to CARRY at first contact (CIRISServer#632 / CIRISEdge#671). Public,
/// like `/v1/federation/peers`: every row is signed and self-published, and the
/// reader admits each through persist's own doors.
async fn allegiance(State(st): State<PeersState>) -> Response {
    match crate::mesh_genesis::allegiance_facts(&st.engine).await {
        Ok(facts) => (
            StatusCode::OK,
            Json(serde_json::json!({ "allegiance": facts })),
        )
            .into_response(),
        Err(e) => err(StatusCode::SERVICE_UNAVAILABLE, &format!("allegiance: {e}")),
    }
}

/// `GET /v1/federation/people/{fed_id}/nodes` — the nodes this person chose to
/// announce, for a device that holds only their fedID (steward 2026-11-04:
/// add-device must dial "any nodes registered with the canonical, especially if
/// they only used a fedid"). Public, like the rest of the lightnet: announced =
/// public, per node (CIRISServer#655). A person who announced nothing and a key
/// nobody has heard of get the SAME empty answer, so this read cannot be used
/// to tell them apart. Hints, not authority: a caller still needs each node's
/// signed route, and the join is answered under the person's own signature.
async fn person_nodes(State(st): State<PeersState>, Path(fed_id): Path<String>) -> Response {
    match crate::auth::ownership::announced_nodes_of(&st.engine, &fed_id).await {
        Ok(nodes) => {
            (StatusCode::OK, Json(serde_json::json!({ "nodes": nodes }))).into_response()
        }
        // A store whose directory can't answer: a flat token, never a bare 503.
        Err(e) if crate::auth::erasure::is_unsupported(&e) => crate::auth::refusal::refuse_detail(
            StatusCode::NOT_IMPLEMENTED,
            "federation.people_nodes_not_in_62",
            "This device can't list a person's devices yet.",
            e,
        ),
        Err(e) => crate::auth::refusal::refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "federation.people_nodes_unavailable",
            "This device couldn't read that person's devices.",
            e,
        ),
    }
}

async fn get_peer(State(st): State<PeersState>, Path(key_id): Path<String>) -> Response {
    let rec = match st
        .engine
        .federation_directory()
        .lookup_public_key(&key_id)
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => return err(StatusCode::NOT_FOUND, "peer not found"),
        Err(e) => return err(StatusCode::SERVICE_UNAVAILABLE, &format!("store: {e}")),
    };
    let sideband = match load_sideband(&st, &key_id).await {
        Ok(sb) => sb,
        Err(resp) => return resp,
    };
    let refused = crate::peer_block::refused_here(&st.engine).await.contains(&key_id);
    let peer = to_peer(
        st.engine.federation_directory().as_ref(),
        rec,
        sideband.as_ref(),
        refused,
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({ "peer": peer, "reachability": serde_json::Value::Null })),
    )
        .into_response()
}

// ─── The #261 write sideband: trust / appearance / SAS ──────────────────────

/// The agent's `PeerTrustState` wire vocabulary — locked to Edge's
/// `EdgePeerTrust` enum; don't extend without an Edge counterpart.
pub(crate) const TRUST_VOCAB: &[&str] = &["trusted", "untrusted", "blocked", "unknown"];

/// Body for `PUT /v1/federation/peers/{key_id}/appearance` — the agent's
/// `FederationPeerAppearanceUpdateRequest`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppearanceUpdateRequest {
    appearance: PeerAppearance,
}


/// Shared prologue for the three sideband PUTs: gates (serve-only floor +
/// owner session), then the peer-existence check. Returns the caller and the
/// peer's directory row.
async fn sideband_put_prologue(
    st: &PeersState,
    headers: &HeaderMap,
    key_id: &str,
) -> Result<(SessionCaller, KeyRecord), Response> {
    require_owner_bound(st).await?;
    let caller = require_owner_session(&st.engine, headers).await?;
    let rec = st
        .engine
        .federation_directory()
        .lookup_public_key(key_id)
        .await
        .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, &format!("store: {e}")))?
        .ok_or_else(|| peer_not_found(key_id))?;
    Ok((caller, rec))
}

/// The trust LABEL of a peer (#261), `blocked` included: a plain block is the
/// label until [`crate::peer_block::BLOCK_REFUSES_BY_DEFAULT`] (the route's
/// handler is [`crate::peer_block`]). An id
/// that cannot name a config leaf keeps no label and answers `Ok(false)`: a
/// person's identity reference holds `:` and the store refused it with a 500
/// (CIRISServer#1023, the 0.7.3 run), which turned an unblock into a failure.
pub(crate) async fn write_trust_label(
    engine: &Arc<Engine>,
    key_id: &str,
    trust: &str,
    updated_by: &str,
) -> Result<bool, Response> {
    if graph_config::config_key_is_a_leaf(&sideband_config_key(key_id)).is_err() {
        return Ok(false);
    }
    let st = PeersState { engine: Arc::clone(engine) };
    let mut sideband = load_sideband(&st, key_id).await?.unwrap_or_default();
    sideband.trust = Some(trust.to_owned());
    store_sideband(&st, key_id, &sideband, updated_by).await?;
    Ok(true)
}

/// A peer as the trust route answers it (`LocalPeerState`, JSON), with
/// `refused` the reading of [`crate::peer_block::refused_here`].
pub(crate) async fn peer_state(engine: &Arc<Engine>, rec: KeyRecord, refused: bool) -> serde_json::Value {
    let st = PeersState { engine: Arc::clone(engine) };
    let sideband = load_sideband(&st, &rec.key_id).await.ok().flatten();
    let peer = to_peer(engine.federation_directory().as_ref(), rec, sideband.as_ref(), refused).await;
    serde_json::to_value(&peer).unwrap_or(serde_json::Value::Null)
}

/// `PUT /v1/federation/peers/{key_id}/appearance` (OWNER) → `{ "data":
/// LocalPeerState }` with the new appearance applied.
async fn set_peer_appearance(
    State(st): State<PeersState>,
    Path(key_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let (caller, rec) = match sideband_put_prologue(&st, &headers, &key_id).await {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let req: AppearanceUpdateRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, &format!("bad request: {e}")),
    };
    let mut sideband = match load_sideband(&st, &key_id).await {
        Ok(sb) => sb.unwrap_or_default(),
        Err(resp) => return resp,
    };
    sideband.appearance = Some(req.appearance);
    if let Err(resp) = store_sideband(&st, &key_id, &sideband, &caller.wa_id).await {
        return resp;
    }
    let refused = crate::peer_block::refused_here(&st.engine).await.contains(&key_id);
    let peer = to_peer(
        st.engine.federation_directory().as_ref(),
        rec,
        Some(&sideband),
        refused,
    )
    .await;
    (StatusCode::OK, Json(serde_json::json!({ "data": peer }))).into_response()
}



/// TEST-ANCHOR-ONLY (CIRISServer#258) — serve THIS node's own **directory row**
/// as a registrable `SignedKeyRecord` (`{"record": {...}}`), i.e. the
/// test-root-BLESSED record after `test_bless` upgraded it — unlike
/// `/v1/federation/self-key-record`, which serves the boot-time SELF-SIGNED
/// record. The harness agent fetches this to admit the harness canonical
/// (whose blessed row carries `canonical,node` + the dial hint) into its own
/// directory, standing in for the baked genesis the test override skips.
/// Compile-fenced with the rest of the harness surface; never in prod.
#[cfg(feature = "test-anchor")]
async fn test_blessed_self_record(State(st): State<PeersState>) -> Response {
    let self_key_id = match self_key_id(&st).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let rec = match st
        .engine
        .federation_directory()
        .lookup_public_key(&self_key_id)
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => return err(StatusCode::NOT_FOUND, "self record not in directory"),
        Err(e) => return err(StatusCode::SERVICE_UNAVAILABLE, &format!("store: {e}")),
    };
    (StatusCode::OK, Json(serde_json::json!({ "record": rec }))).into_response()
}

/// The federation-peers read router.
///
/// **It takes no key id** (CIRISServer#372 Level 2): the node's own derived
/// federation `key_id` (the one excluded from the listing) is resolved from the
/// engine at request time — see [`self_key_id`].
pub fn router(engine: Arc<Engine>) -> Router {
    // Who a node peers with is the operator's (`auth::operator_gate`).
    let operator = Router::new()
        .route("/v1/federation/peers", axum::routing::get(list_peers))
        .route(
            "/v1/federation/peers/{key_id}",
            axum::routing::get(get_peer),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&engine),
            crate::auth::operator_gate::require_operator,
        ));
    let state = PeersState { engine };
    let router = Router::new()
        .merge(operator)
        .route("/v1/federation/allegiance", axum::routing::get(allegiance))
        .route(
            "/v1/federation/people/{fed_id}/nodes",
            axum::routing::get(person_nodes),
        )
        // The #261 write sideband (see module doc): owner-gated PUTs. The
        // trust PUT is `crate::peer_block`'s from 0.7.7, on the chat state (a
        // block leaves rooms with the person's pen, CIRISServer#1023).
        .route(
            "/v1/federation/peers/{key_id}/appearance",
            axum::routing::put(set_peer_appearance),
        );
    // 0.6 rev 17: `GET|PUT /v1/federation/peers/{key_id}/sas` RETIRED (Eric):
    // edge 47 has no peer-link SAS, so there are no words to show or confirm.
    #[cfg(feature = "test-anchor")]
    let router = router
        .route(
            "/v1/federation/test-blessed-self-record",
            axum::routing::get(test_blessed_self_record),
        );
    router.with_state(state)
}
