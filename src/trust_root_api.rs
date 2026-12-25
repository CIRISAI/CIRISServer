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
    // Each root in force and whether this node's owner holds a live acceptance
    // of it (`null` on an unowned node or when the read fails).
    let owner = match crate::node_key::this_node_id(&st.engine).await {
        Ok(node) => crate::auth::ownership::owner_of(st.engine.federation_directory().as_ref(), &node)
            .await
            .ok()
            .flatten(),
        Err(_) => None,
    };
    let mut roots = Vec::new();
    for (root, tip) in crate::mesh_genesis::roots_in_force(&st.engine).await.unwrap_or_default() {
        let owner_accepts = match owner.as_deref() {
            Some(o) => crate::mesh_genesis::owner_accepts_root(&st.engine, o, &root).await.ok(),
            None => None,
        };
        roots.push(serde_json::json!({
            "root": root,
            "bundle": hex::encode(tip),
            "owner_accepts": owner_accepts,
        }));
    }
    match st.engine.genesis_in_force().await {
        Ok(g) => Json(serde_json::json!({
            "owner": owner,
            "roots": roots,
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
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This device couldn't read its genesis records.", e),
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
    // Either form the bundle route serves: `statements` (lowercase hex, the
    // one shape from 0.7.0) or `statements_base64` (0.6).
    #[derive(Deserialize)]
    struct Statements {
        #[serde(default)]
        statements: Vec<String>,
        #[serde(default)]
        statements_base64: Vec<String>,
        /// 0.7.2 asked a node already on a genesis to confirm a later
        /// bundle. Read and ignored since 0.7.3 (Eric 2026-12-18): a
        /// successor of the lineage in force is counted by that lineage's
        /// own holders and is valid from any node, as it is when it arrives
        /// over the mesh. A first bundle of another lineage is still refused
        /// by the door, which this route offers no anchor.
        #[serde(default)]
        #[allow(dead_code)]
        confirm_later_bundle: bool,
    }
    let req: Statements = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::BAD_REQUEST, "trust_root.malformed_body", "The request must list the genesis statements, each in base64.", e),
    };
    let mut stmts = Vec::with_capacity(req.statements.len() + req.statements_base64.len());
    for h in &req.statements {
        match hex::decode(h) {
            Ok(v) => stmts.push(v),
            Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::BAD_REQUEST, "trust_root.malformed_body", "The request must list the genesis statements, each in base64.", e),
        }
    }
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
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::CONFLICT, "trust_root.import_refused", "This device didn't accept those genesis statements.", e),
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
            "This device couldn't withdraw its acceptance of that trust root.",
            format!("could not withdraw acceptance of {root}: {e}"),
        ),
    }
}

/// `POST /v1/trust-root/{root_key_id}/accept` — the owner TRUSTS a root again
/// (CIRISServer#1079).
///
/// The inverse of [`delete_root`], with its gate (this router's loopback
/// guard: the operator's own machine) and its signer (the owner's own pen,
/// opened for this request; `mesh_genesis::accept_trust_root_by_owner`).
/// A withdrawal is never undone on the owner's behalf (a claim, a repeat
/// claim and an owner upgrade all leave it standing), so without this a
/// withdrawn root could be trusted again only by a reset. Writes one
/// `trust:accepts:v1` edge naming the root's bundle in force. Logged at WARN
/// with the root named, as the withdrawal is.
async fn accept_root(State(st): State<TrustRootState>, Path(root): Path<String>) -> Response {
    use crate::mesh_genesis::AcceptRefusal as R;
    let root = root.trim().to_string();
    if root.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "trust_root.no_root",
            "which root? the path must name the root_key_id to un-trust",
        );
    }
    match crate::mesh_genesis::accept_trust_root_by_owner(&st.engine, &root).await {
        Ok(accepted) => {
            let posture = st.engine.genesis_posture().await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "root_key_id": root,
                    "accepted": accepted,
                    "entrenched": posture.entrenched(),
                    "banner": posture.banner(),
                })),
            )
                .into_response()
        }
        Err(R::NotHeld) => crate::auth::refusal::refuse(
            StatusCode::NOT_FOUND,
            "trust_root.not_held",
            "This device doesn't hold that trust root, so it can't be accepted here.",
        ),
        Err(R::NotInForce) => crate::auth::refusal::refuse(
            StatusCode::CONFLICT,
            "trust_root.not_in_force",
            "This device holds that trust root's records, but they aren't in force here yet, so it can't be accepted.",
        ),
        Err(R::Unowned) => crate::auth::refusal::refuse(
            StatusCode::CONFLICT,
            "trust_root.no_owner",
            "This device has no owner yet, so there is no one to accept a trust root for.",
        ),
        Err(R::PenUnavailable(e)) => crate::auth::refusal::refuse_detail(
            StatusCode::CONFLICT,
            "trust_root.owner_pen_unavailable",
            "The owner's key can't be opened on this device. Accept the trust root on a device that holds it.",
            e,
        ),
        Err(R::Directory(e)) => crate::auth::refusal::refuse_detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "trust_root.accept_failed",
            "This device couldn't accept that trust root.",
            format!("could not accept {root}: {e}"),
        ),
    }
}

/// `GET /v1/trust-root/bundle` — the genesis bundle this node runs on, in the
/// shape the registry serves (`FSD/FINAL_GENESIS.md` §3 item 8):
/// `{bundle, community, bundle_fingerprint, charter_root_key_id, served_by}`.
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
        Ok(v) if v.is_empty() => err(StatusCode::CONFLICT, "trust_root.bundle_not_in_force", "This device isn't running on the bundle it carries yet, so it serves none."),
        Ok(v) => Json(serde_json::json!({
            // The one shape persist's route and Verify 24's Level 3 read
            // (agreed 2026-12-14): lowercase hex.
            "statements": v.iter().map(hex::encode).collect::<Vec<_>>(),
            "served_by": st.node_key_id,
        }))
        .into_response(),
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This device couldn't read its genesis records.", e),
    }
}

/// `?since=<digest>` on `GET /v1/trust-root/lineage-head`.
#[derive(serde::Deserialize, Default)]
struct LineageHeadQuery {
    since: Option<String>,
}

/// `GET /v1/trust-root/lineage-head` (CC 5.3.1, CC 5.3.4): the head chain
/// since genesis of the lineage this node holds, each bundle in order by
/// `prev` with the Receipts held for it. Unsigned convenience: a consumer
/// walks `prev` from the genesis it holds and counts each head on its
/// predecessor's holders. This node holds no Receipts (no charter of ours
/// names transparency services yet), so `receipts` is empty on every head.
/// `?since=<digest>` (lowercase hex object id) answers only the heads after
/// that one; an unknown digest answers 404 `trust_root.head_unknown`. A node
/// with no genesis in force answers 409 `trust_root.bundle_not_in_force`;
/// a held fork answers the chain with `head: null` and the forks' tips.
async fn serve_lineage_head(
    State(st): State<TrustRootState>,
    axum::extract::Query(q): axum::extract::Query<LineageHeadQuery>,
) -> Response {
    let dir = st.engine.federation_directory();
    let f = match ciris_persist::federation::edition2::genesis::genesis_in_force(dir.as_ref()).await {
        Ok(f) => f,
        Err(e) => return crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This device couldn't read its genesis records.", e),
    };
    if f.valid.is_empty() {
        return err(StatusCode::CONFLICT, "trust_root.bundle_not_in_force", "This device isn't running on the bundle it carries yet, so it serves none.");
    }
    lineage_head_body(&f.valid, f.head.as_ref().map(|h| h.object_id), q.since.as_deref(), &st.node_key_id)
}

/// The body of [`serve_lineage_head`], from the Valid lineage (in lineage
/// order) and its head.
fn lineage_head_body(
    valid: &[ciris_verify_core::edition2::genesis::GenesisPlacement],
    head: Option<[u8; 32]>,
    since: Option<&str>,
    served_by: &str,
) -> Response {
    let start = match since {
        None => 0,
        Some(s) => {
            let want = s.trim().to_ascii_lowercase();
            match valid.iter().position(|p| hex::encode(p.object_id) == want) {
                Some(i) => i + 1,
                None => return err(StatusCode::NOT_FOUND, "trust_root.head_unknown", "This device has no trust bundle with that fingerprint in its history."),
            }
        }
    };
    let heads: Vec<serde_json::Value> = valid[start..]
        .iter()
        .map(|p| {
            serde_json::json!({
                "object_id": hex::encode(p.object_id),
                "version": p.version,
                "prev": p.prev.map(hex::encode),
                "further_prev": p.further_prev.iter().map(hex::encode).collect::<Vec<_>>(),
                "asserted_at": p.asserted_at,
                "family_key_id": p.family_key_id,
                "holders": p.holders.iter().map(|h| h.identity_ref.clone()).collect::<Vec<_>>(),
                "serve_nodes": p.seats.iter().map(|s| s.identity_ref.clone()).collect::<Vec<_>>(),
                "transparency_services": p.transparency_services.iter().map(|t| t.identity_ref.clone()).collect::<Vec<_>>(),
                "counted": p.counted,
                "receipts": [],
            })
        })
        .collect();
    Json(serde_json::json!({
        "genesis": hex::encode(valid[0].object_id),
        "head": head.map(hex::encode),
        "heads": heads,
        "served_by": served_by,
    }))
    .into_response()
}

/// The v4 trust-root body the registry hosts served at `/v1/trust-root/bundle`
/// and `/v1/steward-key` (CIRISRegistry 4.1.0, persist's baked
/// `canonical_genesis_bundle()`), captured 2026-12-14: identical on api.,
/// us. and eu. (sha256 8d9d3e27…). Verify 20.x reads it at steward-key,
/// 22.x and 23.x at bundle; Verify 24 reads `/v1/trust-root/statements`.
pub const V4_TRUST_ROOT_BODY: &[u8] = include_bytes!("../assets/registry/trust_root_v4.json");

async fn serve_v4_body() -> Response {
    ([(axum::http::header::CONTENT_TYPE, "application/json")], V4_TRUST_ROOT_BODY).into_response()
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
        Ok(None) => err(StatusCode::NOT_FOUND, "trust_root.not_a_seat", "This device isn't a counted seat in the current genesis."),
        Err(e) => crate::auth::refusal::refuse_detail(StatusCode::SERVICE_UNAVAILABLE, "trust_root.genesis_unreadable", "This device couldn't read its genesis records.", e),
    }
}

/// The PUBLIC trust-root read: the bundle (signed public rows, served to any
/// peer or client — the registry serves the same shape) and, from a seated
/// canonical, its transit row for the amend.
pub fn public_router(engine: Arc<Engine>, node_key_id: String) -> Router {
    Router::new()
        // Edition 2 (0.7.0): the genesis in force, as persist 63 and Verify
        // 24 read it.
        .route("/v1/trust-root/statements", axum::routing::get(serve_bundle))
        // CC 5.3.1: the head chain since genesis, each with its Receipts.
        .route("/v1/trust-root/lineage-head", axum::routing::get(serve_lineage_head))
        // The registry's two old paths, for Verify 20.x to 23.x: the frozen v4
        // body, byte for byte (their clients read a second, different
        // verified bundle as equivocation).
        .route("/v1/trust-root/bundle", axum::routing::get(serve_v4_body))
        .route("/v1/steward-key", axum::routing::get(serve_v4_body))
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
    // Whom this node trusts is its owner's word, and it is signed with the
    // owner's key: their session is asked for, not only their device.
    let owners = Router::new()
        .route("/v1/trust-root/{root_key_id}", axum::routing::delete(delete_root))
        .route("/v1/trust-root/{root_key_id}/accept", axum::routing::post(accept_root))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state.engine),
            crate::auth::operator_gate::owner_once_there_is_one,
        ));
    Router::new()
        .route("/v1/trust-root", axum::routing::get(list_roots))
        // Takes only what the holders of the lineage in force have signed.
        .route("/v1/trust-root/import", axum::routing::post(import_root))
        .merge(owners)
        .with_state(state)
        .layer(axum::middleware::from_fn(
            crate::auth::loopback::require_loopback,
        ))
}

#[cfg(test)]
mod later_bundle_tests {
    use super::*;
    use crate::gone::persist::prelude::LocalSigner;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn app() -> Router {
        crate::assert_test_anchor_disarmed("trust_root_api::later_bundle_tests");
        let signer = Arc::new(LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x6C; 32]),
            "trust-root-import-test".to_string(),
            None,
            None,
        ));
        let engine = Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"));
        Router::new()
            .route("/import", axum::routing::post(import_root))
            .route("/statements", axum::routing::get(serve_bundle))
            .with_state(TrustRootState { engine, node_key_id: "node".into() })
    }

    async fn call(app: &Router, method: &str, uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(if method == "POST" { Body::from(body.to_string()) } else { Body::empty() })
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 24).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    /// A statement this node does not hold goes to the genesis door with no
    /// confirmation asked (0.7.3): the door judges it (here: not a
    /// statement, refused by the door).
    #[tokio::test]
    async fn a_later_bundle_goes_to_the_door_without_a_confirmation() {
        let app = app().await;
        let garbage = hex::encode(b"not held here");
        for body in [
            serde_json::json!({ "statements": [garbage.clone()] }),
            serde_json::json!({ "statements": [garbage.clone()], "confirm_later_bundle": true }),
        ] {
            let (status, v) = call(&app, "POST", "/import", body).await;
            assert_eq!(status, StatusCode::CONFLICT, "{v}");
            assert_eq!(v["reason_id"], "trust_root.import_refused", "the door judges: {v}");
        }
    }

    /// The bundle this node already runs on is not a second bundle.
    #[tokio::test]
    async fn the_bundle_in_force_imports_again_without_confirmation() {
        let app = app().await;
        let (status, served) = call(&app, "GET", "/statements", serde_json::Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{served}");
        let again = serde_json::json!({ "statements": served["statements"] });
        let (status, v) = call(&app, "POST", "/import", again).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
}
