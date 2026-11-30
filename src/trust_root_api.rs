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

/// What this node currently trusts, and what state its genesis is in.
#[derive(Debug, Serialize)]
struct TrustRootListing {
    /// `entrenched` / `pre_genesis` / `divergent`, from persist.
    posture: serde_json::Value,
    /// The operator-facing sentence. `null` once entrenched.
    banner: Option<String>,
    /// True iff every root-requiring gate will pass.
    entrenched: bool,
    /// The roots this node has records for and has accepted.
    roots: Vec<RootEntry>,
}

#[derive(Debug, Serialize)]
struct RootEntry {
    root_key_id: String,
    /// `family` when the root is a keyless FAMILY (the accord shape — the root is
    /// the family id, never a seat), `key` for a single-key root.
    root_kind: String,
    /// Does this node's OWN `trust:accepts` edge reach it?
    accepted: bool,
    /// The full verdict, verbatim — `valid`, the per-leg findings, drill
    /// freshness. Passed through rather than summarised: a caller deciding
    /// whether to delete a root should see persist's reasoning, not ours.
    verdict: serde_json::Value,
}

/// `GET /v1/trust-root` — what is installed, and what posture the node is in.
async fn list_roots(State(st): State<TrustRootState>) -> Response {
    todo!("0.6 rev1: list_roots used a substrate API that is gone ([E0061] this function takes 4 arguments but 3 arguments were supplied)")
}

/// The roots this node might have: the accord family, any charter-declared root
/// in the baked bundle, and **every root this node has actually accepted**.
///
/// Deliberately not a scan — a trust-root list assembled by pattern-matching the
/// graph would grow entries nobody chose. But the first two alone were too small
/// in the direction that matters: `POST /v1/trust-root/import` installs and
/// ACCEPTS a root whose charter names a custom or solo identity, and such a root
/// appeared nowhere here. The node could be entrenched under a root this endpoint
/// did not list — so an operator could not read its id, and could not pass it to
/// `DELETE /v1/trust-root/{id}` to un-trust it. A root you cannot name is a root
/// you cannot revoke.
///
/// The third source is not a scan either: acceptance is a `delegates_to(node ->
/// root)` this node AUTHORED (see [`crate::mesh_genesis::accept_trust_root`]), so
/// listing the roots of this node's own outbound edges lists exactly the roots
/// someone chose here. Nothing arrives from a peer.
async fn candidate_roots(st: &TrustRootState) -> Vec<String> {
    use crate::gone::persist::federation::types::attestation_type;

    let mut out =
        vec![crate::gone::verify::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID.to_string()];
    if let Ok(Some(bundle)) = baked_bundle() {
        if let Some(r) = crate::mesh_genesis::charter_root_key_id(bundle) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
    }

    // The accepted set. A read failure is NOT silently an empty set — that would
    // render as "you accepted nothing", which is a different and false claim than
    // "we could not look". The named defaults are still returned, and the caller
    // sees the same `unreadable` treatment the per-root evaluation already uses.
    match st
        .engine
        .federation_directory()
        .attestations_by_all(&st.node_key_id)
        .await
    {
        Ok(rows) => {
            for a in rows {
                if a.attestation_type == attestation_type::DELEGATES_TO
                    && !a.attested_key_id.is_empty()
                    && !out.contains(&a.attested_key_id)
                {
                    out.push(a.attested_key_id);
                }
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "trust-root listing: could not read this node's acceptance edges — an IMPORTED root \
             may be missing from the list. The named defaults are still shown"
        ),
    }
    out
}

/// The baked bundle, via the SAME accessor stage 1 uses — not a second path to
/// the same bytes.
fn baked_bundle() -> Result<Option<&'static crate::mesh_genesis::GenesisBundle>, ()> {
    todo!("0.6 rev1: baked_bundle used a substrate API that is gone ([E0308] mismatched types: expected &GenesisBundle, found ())")
}

#[derive(Debug, Deserialize)]
struct ImportRequest {
    /// A portable genesis bundle — the artifact a ceremony produced.
    bundle: serde_json::Value,
    /// Optional: the read-API base URL of the node this bundle came from. Its
    /// allegiance facts (owner-binding, root acceptances) are carried in the
    /// same act, so the Rooted walk toward it works from first contact
    /// (history: CIRISServer#632 / history: CIRISEdge#671). Loopback-gated like the import.
    #[serde(default)]
    allegiance_from: Option<String>,
}

#[derive(Debug, Serialize)]
struct ImportResponse {
    /// Records installed (the root became KNOWN).
    installed: bool,
    /// This node's `trust:accepts` edge written (the root became TRUSTED).
    accepted: bool,
    /// Posture AFTER the import — re-derived, so the caller sees the effect
    /// rather than being told it worked.
    posture: serde_json::Value,
    entrenched: bool,
    banner: Option<String>,
}

/// `POST /v1/trust-root/import` — install and accept a portable trust root.
///
/// Verifies the bundle BEFORE installing anything. A bundle that does not verify
/// is refused whole: there is no partial-install-then-check path, because a
/// half-installed root is indistinguishable from a tampered one at the next read.
async fn import_root(State(st): State<TrustRootState>, body: axum::body::Bytes) -> Response {
    todo!("0.6 rev1: import_root used a substrate API that is gone ([E0609] no field version on type persist::federation::genesis::GenesisBundle: unknown field)")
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
        Err(e) => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "trust_root.withdraw_failed",
            format!("could not withdraw acceptance of {root}: {e}"),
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
async fn serve_bundle(State(st): State<TrustRootState>) -> Response {
    todo!("0.6 rev1: serve_bundle used a substrate API that is gone ([E0308] mismatched types: expected &GenesisBundle, found ())")
}

/// `GET /v1/trust-root/transit-row` — THIS node's signed `transport_destination`
/// row WITH its transit KEX pair, for the bundle v4 amend (CC 5.3.4): the
/// re-mint seeds each seated canonical's row, and a ceremony run on another
/// node takes it from here (`serve_transport_destinations`). Served only by a
/// node the bundle it carries SEATS as a serve node — a canonical's route is
/// public by construction; any other node's is not this door's to hand out
/// (an unannounced node's rows stay on its owner's nodes, CIRISEdge#682).
async fn serve_transit_row(State(st): State<TrustRootState>) -> Response {
    todo!("0.6 rev1: serve_transit_row used a substrate API that is gone ([E0609] no field serve_nodes on type (): unknown field)")
}

/// The PUBLIC trust-root read: the bundle (signed public rows, served to any
/// peer or client — the registry serves the same shape) and, from a seated
/// canonical, its transit row for the amend.
pub fn public_router(engine: Arc<Engine>, node_key_id: String) -> Router {
    Router::new()
        .route("/v1/trust-root/bundle", axum::routing::get(serve_bundle))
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
