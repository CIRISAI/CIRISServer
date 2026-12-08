//! **The portable trust root: import, list, delete** (CIRISServer#400).
//!
//! CREATE already existed — the genesis ceremony on the Accord card mints a root
//! from 2-of-3 holders. The other three verbs did not, which left the operator of
//! a rootless node with exactly one option: run a full hardware ceremony. If they
//! already HELD a portable root — the ordinary case for a second device, a rebuilt
//! host, or a node joining a mesh someone else founded — there was no way to say
//! so.
//!
//! persist v31.0.0 makes this urgent rather than convenient. A fresh node boots
//! `PreGenesis`: no valid root, every root-requiring gate refusing, no `trace:*`
//! row served. That is the *correct* state and the node runs fine in it — but it
//! stays that way until someone can put a root in.
//!
//! # Import is not "trust this"
//!
//! Installing records makes a root KNOWN. **Accepting** it is this node's own
//! signed `trust:accepts` edge — a separate act, and the one row an operator
//! deletes to un-trust. A bundle may seed records; it may never assign a stranger
//! a trust root. Import does both, in that order, and says which succeeded:
//! partial success is a real state and reporting it as failure would send an
//! operator re-importing a bundle that is already installed.
//!
//! # Loopback-gated, like the rest of the setup surface
//!
//! Choosing a node's trust root is the most consequential local act there is.
//! These routes sit behind the same loopback guard as the first-run claim reads —
//! the operator's own machine, not the network.

use crate::attestation_reads::AllAttestations as _;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::Engine;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct TrustRootState {
    pub engine: Arc<Engine>,
    /// THIS node's federation key — the `user_key_id` side of the trust edge, and
    /// therefore the identity whose acceptance is being read or revoked.
    pub node_key_id: String,
}

fn err(code: StatusCode, reason: &str, msg: impl Into<String>) -> Response {
    (
        code,
        Json(serde_json::json!({ "error": msg.into(), "reason_id": reason })),
    )
        .into_response()
}



/// `GET /v1/trust-root` — what is installed, and what posture the node is in.
///
/// 0.6 rev 17 (#897): read over persist 62's genesis plane
/// (`Engine::genesis_in_force`, `Engine::genesis_posture`): the held and Valid
/// bundles, the head, any fork, and the first bundles of another root.
async fn list_roots(State(st): State<TrustRootState>) -> Response {
    let posture = st.engine.genesis_posture().await;
    match st.engine.genesis_in_force().await {
        Ok(g) => Json(serde_json::json!({
            "entrenched": posture.entrenched(),
            "banner": posture.banner(),
            "held": g.held,
            "valid": g.valid.len(),
            "has_head": g.head.is_some(),
            "forks": g.forks.len(),
            "other_roots": g.other_roots.iter().map(hex::encode).collect::<Vec<_>>(),
            "statements": g.statements.len(),
        }))
        .into_response(),
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This node couldn't read its genesis records.", e),
    }
}

/// `POST /v1/trust-root/import` — install and accept a portable trust root.
///
/// Verifies the bundle BEFORE installing anything. A bundle that does not verify
/// is refused whole: there is no partial-install-then-check path, because a
/// half-installed root is indistinguishable from a tampered one at the next read.
///
/// 0.6 rev 17: the body is the served form of a lineage,
/// `{"statements_base64": [...]}` (what `GET /v1/trust-root/bundle` serves),
/// put through persist 62's genesis door (`Engine::put_genesis_bundle`); the
/// door's refusal is passed through by name.
async fn import_root(State(st): State<TrustRootState>, body: axum::body::Bytes) -> Response {
    #[derive(Deserialize)]
    struct Statements {
        statements_base64: Vec<String>,
    }
    let req: Statements = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::BAD_REQUEST, "trust_root.malformed_body", "The request must list the genesis statements, each in base64.", e),
    };
    let mut stmts = Vec::with_capacity(req.statements_base64.len());
    for b in &req.statements_base64 {
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b) {
            Ok(v) => stmts.push(v),
            Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::BAD_REQUEST, "trust_root.malformed_body", "The request must list the genesis statements, each in base64.", e),
        }
    }
    if stmts.is_empty() {
        return err(StatusCode::BAD_REQUEST, "trust_root.malformed_body", "The request must list the genesis statements, each in base64.");
    }
    match st.engine.put_genesis_bundle(&stmts, None).await {
        Ok(a) => {
            let posture = st.engine.genesis_posture().await;
            Json(serde_json::json!({
                "placed": a.placed.len(),
                "entrenched": posture.entrenched(),
                "banner": posture.banner(),
            }))
            .into_response()
        }
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::CONFLICT, "trust_root.import_refused", "This node didn't accept those genesis statements.", e),
    }
}

/// `DELETE /v1/trust-root/{root_key_id}` — UN-TRUST a root.
///
/// Withdraws this node's own `trust:accepts` edge. It does **not** delete the
/// root's records: they are signed history and this node's opinion of them is not
/// a reason to forget they exist. After this the root is KNOWN and not TRUSTED,
/// which is exactly the state an import leaves half-done — one axis, both
/// directions.
///
/// This is the nuclear local act: a node with no accepted root serves no
/// `trace:*` row. It is loopback-gated and logged at WARN with the root named.
async fn delete_root(State(st): State<TrustRootState>, Path(root): Path<String>) -> Response {
    let root = root.trim().to_string();
    if root.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "trust_root.no_root",
            "which root? the path must name the root_key_id to un-trust",
        );
    }
    match crate::mesh_genesis::withdraw_trust_acceptance(&st.engine, &root).await {
        Ok(withdrawn) => {
            let posture = st.engine.genesis_posture().await;
            tracing::warn!(
                root = %root, withdrawn, entrenched = posture.entrenched(),
                "TRUST ROOT UN-TRUSTED by operator action — records retained, acceptance withdrawn"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "root_key_id": root,
                    "withdrawn": withdrawn,
                    "records_retained": true,
                    "entrenched": posture.entrenched(),
                    "banner": posture.banner(),
                })),
            )
                .into_response()
        }
        Err(e) => crate::auth::refusal::refuse_detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "trust_root.withdraw_failed",
            "This node couldn't withdraw its acceptance of that trust root.",
            format!("could not withdraw acceptance of {root}: {e}"),
        ),
    }
}

/// `GET /v1/trust-root/bundle` (and the retired `GET /v1/steward-key`, which
/// serves the same body) — the genesis bundle this node runs on, in the shape
/// CC 5.3.4 specifies and the registry serves (`FSD/FINAL_GENESIS.md` §3 item 8):
/// `{bundle, community, bundle_fingerprint, charter_root_key_id, served_by}`,
/// with `bundle_fingerprint = "sha256:<64 hex>"` over the JCS-canonical
/// `bundle` and `served_by = {node_key_id, accepts_this_root}` (CIRISServer#830).
/// Everything outside `bundle` is unsigned convenience metadata; a reader
/// recomputes the fingerprint and verifies only `bundle`.
/// The bundle is its own proof (every row is holder-signed and the
/// authorizations cover the whole), so there is no wrapper signature; a reader
/// verifies it with `POST /v1/trust-root/import`. `community` is the
/// `ciris-canonical` birth the bundle carries, `null` on a bundle without one.
///
/// The contract is "the bake this node runs on": served only while the node
/// is entrenched on its compiled bake (persist compares the stored legs to
/// that artifact, so an imported root never makes it so), trusts its root,
/// and the bake is importable (labelled). Anything else answers 409
/// `trust_root.bundle_not_in_force` — an imported root is the importer's to
/// hand on, not this route's.
///
/// 0.6 rev 17 (#897): persist 62's served lineage
/// (`edition2::genesis::genesis_statements`: the Valid lineage's named rows
/// and voices, as received), base64 each. The same list at the import door of
/// a fresh node reproduces the lineage. A node that holds no genesis answers
/// 409 `trust_root.bundle_not_in_force`.
async fn serve_bundle(State(st): State<TrustRootState>) -> Response {
    let dir = st.engine.federation_directory();
    match ciris_persist::federation::edition2::genesis::genesis_statements(dir.as_ref()).await {
        Ok(v) if v.is_empty() => err(StatusCode::CONFLICT, "trust_root.bundle_not_in_force", "This node isn't running on the bundle it carries yet, so it serves none."),
        Ok(v) => Json(serde_json::json!({
            "statements_base64": v.iter().map(|b| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b)).collect::<Vec<_>>(),
            "served_by": st.node_key_id,
        }))
        .into_response(),
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This node couldn't read its genesis records.", e),
    }
}

/// The wire `bundle_fingerprint` (CC 5.3.4): `"sha256:" + 64 lowercase hex` of
/// SHA-256 over the JCS-canonical bundle JSON — every byte a consumer receives
/// in `bundle`, detached signatures and authorizations included. Not
/// [`crate::mesh_genesis::fingerprint`], which is the ceremony's 16-hex short
/// handle over the authorization preimage (CIRISServer#830).
pub fn wire_fingerprint(bundle_json: &serde_json::Value) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let bytes = ciris_verify_core::jcs::canonicalize(bundle_json)
        .map_err(|e| format!("JCS-canonicalize the bundle: {e}"))?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

/// `GET /v1/trust-root/transit-row` — THIS node's signed `transport_destination`
/// row WITH its transit KEX pair, for the bundle v4 amend (CC 5.3.4): the
/// re-mint seeds each seated canonical's row, and a ceremony run on another
/// node takes it from here (`serve_transport_destinations`). Served only by a
/// node the bundle it carries SEATS as a serve node — a canonical's route is
/// public by construction; any other node's is not this door's to hand out
/// (an unannounced node's rows stay on its owner's nodes, CIRISEdge#682).
///
/// 0.6 rev 17 (#897): persist 62's counted re-bind for this node as a seat of
/// the bundle in force (`Engine::rebind_held_for`): the row, its transit X-Wing
/// key and the head it re-binds. A node that is no seat, or holds none,
/// answers 404 `trust_root.not_a_seat`.
async fn serve_transit_row(State(st): State<TrustRootState>) -> Response {
    match st.engine.rebind_held_for(&st.node_key_id).await {
        Ok(Some(r)) => Json(serde_json::json!({
            "seat": st.node_key_id,
            "row_id": crate::rooms::hex_of(&r.row_id),
            "transit_xwing_pubkey_hex": hex::encode(r.transit_xwing_pubkey),
            "head": crate::rooms::hex_of(&r.head),
        }))
        .into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "trust_root.not_a_seat", "This node isn't a counted seat in the current genesis."),
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This node couldn't read its genesis records.", e),
    }
}

/// The PUBLIC trust-root read: the bundle (signed public rows, served to any
/// peer or client — the registry serves the same shape, at the same two
/// paths) and, from a seated
/// canonical, its transit row for the amend.
pub fn public_router(engine: Arc<Engine>, node_key_id: String) -> Router {
    Router::new()
        .route("/v1/trust-root/bundle", axum::routing::get(serve_bundle))
        // The retired registry path (CIRISRegistry#133): a consumer still
        // pinned to it receives the portable root, never a node's own key.
        // The registry served both paths with one body; a canonical that takes
        // over a registry host's name must too.
        .route("/v1/steward-key", axum::routing::get(serve_bundle))
        .route(
            "/v1/trust-root/transit-row",
            axum::routing::get(serve_transit_row),
        )
        .with_state(TrustRootState {
            engine,
            node_key_id,
        })
}

/// The trust-root router. Loopback-gated with the setup reads.
pub fn router(engine: Arc<Engine>, node_key_id: String) -> Router {
    let state = TrustRootState {
        engine,
        node_key_id,
    };
    Router::new()
        .route("/v1/trust-root", axum::routing::get(list_roots))
        .route("/v1/trust-root/import", axum::routing::post(import_root))
        .route(
            "/v1/trust-root/{root_key_id}",
            axum::routing::delete(delete_root),
        )
        .with_state(state)
        .layer(axum::middleware::from_fn(
            crate::auth::loopback::require_loopback,
        ))
}
