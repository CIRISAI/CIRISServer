//! `GET /v1/federation/identity` and `GET /v1/federation/metrics` on 0.6
//! (rev 22). The KMP client reads both from the LOCAL node (:4243); 0.5 served
//! them from its `federation_surface` module over the legacy `Edge`, and 0.6
//! deleted that module with the legacy edge. They come back here with 0.5's
//! response shape (the `{data: …}` envelope and the same field names) over
//! 0.6's state: the node key, the edge 47 mesh and its counters.
//!
//! Every 0.5 field is kept. A field 0.6 has no source for is served as its
//! empty value and named in `unsourced` (and in
//! FSD/SERVER_0_6_REV22_FEDERATION_SURFACE.md), so a reader can tell "not
//! measured on 0.6" from a measured zero.
//!
//! The client decodes with `ignoreUnknownKeys` and without
//! `coerceInputValues`: a `null` in a non-nullable field fails the whole read.
//! So the families stay JSON objects and `inline_text_subscriber_count` stays
//! a number; only `durable_queue_depth`, which the client reads as nullable,
//! is `null`.
//!
//! `/v1/federation` is a node prefix: no brain proxies it
//! (`crate::brain_fold::BRAIN_PREFIXES`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::prelude::Engine;
use serde_json::{json, Map, Value};

use crate::mesh_runtime::MeshRuntime;

/// 0.5's capability literals, each with the route that serves it. A
/// capability is advertised only when this build mounts its route
/// ([`crate::brain_fold::NODE_ROUTES`], generated from `src/`). `inline_text`
/// was the legacy edge's InlineText message type and has no route on 0.6.
const CAPABILITY_ROUTES: &[(&str, Option<&str>)] = &[
    ("sas", Some("/v1/federation/peers/{key_id}/sas")),
    ("fetch_content", Some("/v1/federation/content/{content_id}")),
    ("metrics", Some("/v1/federation/metrics")),
    ("subscribe_events", Some("/v1/federation/events/{channel}")),
    ("inline_text", None),
];

/// The capabilities this node serves, in 0.5's order.
#[must_use]
pub fn capabilities() -> Vec<&'static str> {
    CAPABILITY_ROUTES
        .iter()
        .filter(|(_, r)| r.is_some_and(|r| crate::brain_fold::NODE_ROUTES.contains(&r)))
        .map(|(c, _)| *c)
        .collect()
}

/// The peer counts were read from the running mesh and the baked canonical records.
pub const COUNTS_MEASURED: &str = "measured";
/// No mesh runs on this node: no peer is attributed, and that zero is not a reading.
pub const COUNTS_MESH_NOT_RUNNING: &str = "mesh_not_running";
/// The canonical records could not be read: `peer_count_canonical` is not a reading.
pub const COUNTS_STORE_UNAVAILABLE: &str = "store_unavailable";

/// 0.5 metric families, each with the edge 47 tokens folded into it (keyed by
/// token, summed over scopes by `metrics_totals`). Families with no token have
/// no edge 47 equivalent. The FSD table is this list.
pub const FAMILY_TOKENS: &[(&str, &[&str])] = &[
    ("envelopes_sent_total", &["mesh_row_served", "mesh_accord_row_sent", "mesh_accord_object_sent"]),
    (
        "envelopes_received_total",
        &["mesh_row_received", "mesh_accord_row_received", "mesh_accord_object_received"],
    ),
    (
        "send_failures_total",
        &["mesh_node_send_failed", "mesh_peer_send_seal_failed", "blob_wire_send_failed"],
    ),
    (
        "verify_failures_total",
        &["seal_open_failed", "seal_replayed", "seal_truncated", "mesh_request_bad_proof"],
    ),
    ("durable_enqueued_total", &[]),
    ("transport_bytes_in_total", &["mesh_row_received_bytes"]),
    ("transport_bytes_out_total", &["mesh_row_served_bytes"]),
    ("peer_reachability_ratio", &[]),
    ("replication_envelopes_served_total", &["mesh_row_served"]),
    ("replication_applied_total", &["mesh_row_admitted", "mesh_accord_row_applied", "mesh_accord_object_applied"]),
];

/// 0.5 fields with no edge 47 source, served empty (`durable_queue_depth`
/// null, `inline_text_subscriber_count` 0, the families `{}`).
pub const UNSOURCED_METRICS: &[&str] = &[
    "durable_queue_depth",
    "durable_enqueued_total",
    "peer_reachability_ratio",
    "inline_text_subscriber_count",
];

#[derive(Clone)]
struct St {
    engine: Arc<Engine>,
}

/// The router: identity public (counts for the operator only, as on 0.5),
/// metrics for the operator (the node's host or its owner).
pub fn router(engine: Arc<Engine>) -> Router {
    let operator = Router::new()
        .route("/v1/federation/metrics", axum::routing::get(get_metrics))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&engine),
            crate::auth::operator_gate::require_operator,
        ));
    Router::new()
        .route("/v1/federation/identity", axum::routing::get(get_identity))
        .with_state(St { engine })
        .merge(operator)
}

async fn get_identity(
    State(st): State<St>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
) -> Response {
    let operator = crate::auth::operator_gate::is_operator(&st.engine, &extensions, &headers).await;
    Json(identity(&st.engine, crate::mesh_runtime::current().as_deref(), operator).await).into_response()
}

/// The identity body. A stranger gets the key, the version and the
/// capabilities; the operator also gets the peer counts and their standing.
pub async fn identity(engine: &Engine, mesh: Option<&MeshRuntime>, operator: bool) -> Value {
    // The NODE's key: on a split home the engine's own key is the agent's.
    let signer = match crate::node_key::this_node_id(engine).await {
        Ok(k) => json!(k),
        Err(e) => match mesh {
            Some(m) => json!(m.key_id()),
            None => {
                tracing::debug!(error = %e, "federation identity: this node's key id is unreadable");
                Value::Null
            }
        },
    };
    let mut data = json!({
        "signer_key_id": signer,
        "crate_version": ciris_edge::version::VERSION,
        "server_version": env!("CARGO_PKG_VERSION"),
        "capabilities": capabilities(),
        // The public keys the mesh is running on (all public by
        // construction: they ride the node's route row). A seat's operator
        // checks them against the genesis binding before opening the node.
        "keys_in_use": crate::mesh_runtime::own_keys_in_use(),
    });
    if operator {
        let (total, canonical, standing) = peer_counts(engine, mesh).await;
        if let Some(d) = data.as_object_mut() {
            d.insert("peer_count_total".into(), json!(total));
            d.insert("peer_count_canonical".into(), json!(canonical));
            d.insert("peer_counts_standing".into(), json!(standing));
        }
    }
    json!({ "data": data })
}

/// `(total, canonical, standing)`: the peers attributed on the running mesh,
/// and those of them whose key is a baked canonical record.
async fn peer_counts(engine: &Engine, mesh: Option<&MeshRuntime>) -> (usize, usize, &'static str) {
    let Some(m) = mesh.filter(|m| m.running()) else {
        return (0, 0, COUNTS_MESH_NOT_RUNNING);
    };
    let mut peers = m.attributed_peers();
    peers.sort();
    peers.dedup();
    match engine.canonical_bootstrap_hints().await {
        Ok(hints) => {
            let canon: std::collections::BTreeSet<String> = hints.into_iter().map(|(k, _)| k).collect();
            let c = peers.iter().filter(|p| canon.contains(*p)).count();
            (peers.len(), c, COUNTS_MEASURED)
        }
        Err(e) => {
            tracing::debug!(error = %e, "federation identity: canonical records unreadable");
            (peers.len(), 0, COUNTS_STORE_UNAVAILABLE)
        }
    }
}

async fn get_metrics() -> Response {
    Json(metrics(crate::mesh_runtime::current().as_deref())).into_response()
}

/// The metrics body over `mesh`'s counters (none: every family empty and
/// `mesh_started` false).
#[must_use]
pub fn metrics(mesh: Option<&MeshRuntime>) -> Value {
    let totals: BTreeMap<String, u64> = mesh.map(MeshRuntime::metrics_totals).unwrap_or_default();
    let mut data = Map::new();
    for (family, tokens) in FAMILY_TOKENS {
        let fam: Map<String, Value> = tokens
            .iter()
            .filter_map(|t| totals.get(*t).map(|v| ((*t).to_owned(), json!(v))))
            .collect();
        data.insert((*family).to_owned(), Value::Object(fam));
    }
    data.insert("durable_queue_depth".into(), Value::Null);
    data.insert("inline_text_subscriber_count".into(), json!(0));
    data.insert("mesh_started".into(), json!(mesh.is_some_and(MeshRuntime::running)));
    data.insert("edge_version".into(), json!(ciris_edge::version::VERSION));
    data.insert("unsourced".into(), json!(UNSOURCED_METRICS));
    data.insert(
        "plane_note".into(),
        json!(
            "0.6 runs edge 47's mesh, not the legacy edge: each 0.5 family holds the edge 47 \
             tokens folded into it, keyed by token (FSD/SERVER_0_6_REV22_FEDERATION_SURFACE.md). \
             The fields in `unsourced` have no edge 47 source and are served empty, which is not \
             a measured zero. `metrics_totals` is every edge 47 counter, summed over its scopes."
        ),
    );
    data.insert("metrics_totals".into(), json!(totals));
    // The host's own facts beside edge's counters: the needed-peer pass
    // (CIRISServer#952) and the links on a punched path now (#953).
    let (want_named, want_no_route) = crate::mesh_runtime::want_totals();
    let (direct_links, media_links) = mesh.map(MeshRuntime::link_gauges).unwrap_or((0, 0));
    // Opens of a person's key since start (CIRISServer#1090): for requests,
    // and for the node's own loops, so a read window can be compared with an
    // idle one. Read from two pairs of atomics; no lock.
    let (owner_key_opens, owner_key_open_ms) = crate::owner_signer_capsule::key_open_totals();
    let (loop_key_opens, loop_key_open_ms) = crate::owner_signer_capsule::loop_key_open_totals();
    let (connections, connections_closed) = crate::read_conn::counts();
    data.insert(
        "host".into(),
        json!({
            "want_peer_named": want_named,
            "want_peer_no_route": want_no_route,
            "direct_links": direct_links,
            "media_links": media_links,
            "owner_key_opens_total": owner_key_opens,
            "owner_key_open_ms_total": owner_key_open_ms,
            "loop_key_opens_total": loop_key_opens,
            "loop_key_open_ms_total": loop_key_open_ms,
            // Connections to the read API now, and those the node closed
            // because they asked nothing any more (CIRISServer#1151).
            "api_connections": connections,
            "api_connections_closed_idle_total": connections_closed,
            // The build rows and approvals waiting for a blob here, and the
            // blobs pulled (CIRISServer#1074).
            "builds": crate::registry_blobs::totals(),
        }),
    );
    // Persist's read-side work (62.5.0): what the seat-shaped harness case and
    // the seat's operator read beside edge's counters.
    data.insert(
        "persist_ask".into(),
        Value::Object(
            crate::telemetry_otlp::persist_ask_counters()
                .iter()
                .chain(crate::telemetry_otlp::persist_kept_state().iter())
                .map(|(k, v)| ((*k).to_owned(), json!(v)))
                .collect(),
        ),
    );
    // Edge's replication sessions now (CIRISEdge#1117): running and kept per
    // lane, the bytes the kept ones hold, and how many were dropped by the
    // count bound and by the idle bound. Absent without a mesh.
    if let Some(r) = mesh.and_then(|m| m.with_handle(ciris_edge::mesh::MeshHandle::replication_sessions)) {
        data.insert(
            "replication_sessions".into(),
            json!({
                "live": r.live,
                "live_bulk": r.live_bulk,
                "kept": r.kept,
                "kept_bulk": r.kept_bulk,
                "kept_bytes": r.kept_bytes,
                "evicted": r.evicted,
                "expired": r.expired,
            }),
        );
    }
    if let Some(m) = mesh {
        // The transport's own counters, `address_blocked` among them.
        let layer: Map<String, Value> = m.layer_counts().into_iter().map(|(k, v)| (k.to_owned(), json!(v))).collect();
        data.insert("transport".into(), Value::Object(layer));
        // What strangers' rows may take on this node's disk, and what they do
        // (CIRISEdge#1280): the limit's size is the host's, so the host says it.
        if let Some(s) = m.with_handle(ciris_edge::mesh::MeshHandle::stranger_rows) {
            data.insert(
                "stranger_rows".into(),
                json!({
                    "size": s.size,
                    "used": s.used,
                    "known_used": s.known_used,
                    "reserve_size": s.reserve_size,
                    "reserve_used": s.reserve_used,
                }),
            );
        }
    }
    json!({ "data": Value::Object(data) })
}
