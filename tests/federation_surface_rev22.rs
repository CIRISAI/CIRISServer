//! 0.6 rev 22: `GET /v1/federation/identity` and `GET /v1/federation/metrics`
//! answer in 0.5's shape (the `{data: …}` envelope, the same field names) on a
//! fresh node and on a claimed node with a running mesh (edge v47.0.0).
//!
//! | test | what it proves |
//! |---|---|
//! | `fresh_node_answers_both_routes_in_the_0_5_shape` | an unclaimed node, no mesh: every 0.5 field present, the counts' standing says `mesh_not_running`, metrics `mesh_started: false` |
//! | `claimed_node_answers_both_routes_in_the_0_5_shape` | a claimed node with a mesh: counts `measured`, the families hold edge 47 tokens, `metrics_totals` is edge's own |
//! | `a_stranger_gets_the_card_without_counts_and_no_metrics` | identity without the peer counts; metrics 401 |
//!
//! `timeout 600 cargo test --test federation_surface_rev22 -- --test-threads=1`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;

use rooms_support::call;

const FAMILIES: [&str; 9] = [
    "envelopes_sent_total",
    "envelopes_received_total",
    "send_failures_total",
    "verify_failures_total",
    "durable_enqueued_total",
    "transport_bytes_in_total",
    "transport_bytes_out_total",
    "peer_reachability_ratio",
    "replication_envelopes_served_total",
];

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().unwrap()
}

async fn remote(router: &axum::Router, path: &str) -> (StatusCode, Value) {
    let mut req = Request::builder().uri(path).body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// The identity card's 0.5 fields, as the client's `FederationIdentity` decodes them.
fn assert_identity_card(v: &Value, node_key: &str, with_counts: bool) {
    let d = &v["data"];
    assert_eq!(d["signer_key_id"], node_key, "signer_key_id is the node key: {v}");
    assert_eq!(d["crate_version"], ciris_edge::version::VERSION, "crate_version is edge's: {v}");
    let caps: Vec<&str> = d["capabilities"].as_array().expect("capabilities").iter().filter_map(Value::as_str).collect();
    assert!(caps.contains(&"metrics"), "metrics is served: {caps:?}");
    for c in &caps {
        assert!(["sas", "fetch_content", "metrics", "subscribe_events", "inline_text"].contains(c), "0.5 vocabulary: {c}");
    }
    for k in ["peer_count_total", "peer_count_canonical", "peer_counts_standing"] {
        assert_eq!(d.get(k).is_some(), with_counts, "{k} present = {with_counts}: {v}");
    }
    if with_counts {
        assert!(d["peer_count_total"].is_u64() && d["peer_count_canonical"].is_u64(), "counts are numbers: {v}");
    }
}

/// The metrics body's 0.5 fields, as the client's `FederationMetricsResponse` decodes them.
fn assert_metrics_shape(v: &Value) {
    let d = &v["data"];
    for f in FAMILIES {
        let fam = d[f].as_object().unwrap_or_else(|| panic!("{f} is an object: {v}"));
        for (k, n) in fam {
            assert!(n.is_u64(), "{f}.{k} is a count");
        }
    }
    assert!(d["replication_applied_total"].is_object());
    assert!(d["durable_queue_depth"].is_null(), "no 47 source: null, never a 0 that reads as drained");
    assert_eq!(d["inline_text_subscriber_count"], 0, "a number, so the client decodes");
    assert!(d["metrics_totals"].is_object());
    assert_eq!(d["edge_version"], ciris_edge::version::VERSION);
    let unsourced: Vec<&str> = d["unsourced"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(unsourced, ciris_server::federation_surface::UNSOURCED_METRICS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_node_answers_both_routes_in_the_0_5_shape() {
    let n = rooms_support::node_unclaimed("r22f", 0x31, None).await;
    let r = ciris_server::federation_surface::router(Arc::clone(&n.engine));
    // Over the router (the process-wide mesh slot, whatever another test left there) ...
    let (st, id) = call(&r, "GET", "/v1/federation/identity", None, None).await;
    println!("fresh identity: {id}");
    assert_eq!(st, StatusCode::OK);
    assert_identity_card(&id, &n.node_key, true);
    let (st, m) = call(&r, "GET", "/v1/federation/metrics", None, None).await;
    println!("fresh metrics: {m}");
    assert_eq!(st, StatusCode::OK, "the host (loopback) reads it");
    assert_metrics_shape(&m);
    // ... and over this node's own state: no mesh.
    let id = ciris_server::federation_surface::identity(&n.engine, None, true).await;
    assert_identity_card(&id, &n.node_key, true);
    assert_eq!(id["data"]["peer_counts_standing"], "mesh_not_running");
    assert_eq!(id["data"]["peer_count_total"], 0);
    let m = ciris_server::federation_surface::metrics(None);
    assert_metrics_shape(&m);
    assert_eq!(m["data"]["mesh_started"], false);
    assert_eq!(m["data"]["metrics_totals"], serde_json::json!({}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claimed_node_answers_both_routes_in_the_0_5_shape() {
    let n = rooms_support::node("r22c", 0x32, Some((free_addr(), Vec::new()))).await;
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);
    let mesh = n.mesh.clone().expect("mesh");
    let id = ciris_server::federation_surface::identity(&n.engine, Some(&mesh), true).await;
    println!("claimed identity: {id}");
    assert_identity_card(&id, &n.node_key, true);
    assert_eq!(id["data"]["peer_counts_standing"], "measured");
    assert_eq!(id["data"]["peer_count_total"], 0, "no peer dialled");
    let m = ciris_server::federation_surface::metrics(Some(&mesh));
    println!("claimed metrics: {m}");
    assert_metrics_shape(&m);
    assert_eq!(m["data"]["mesh_started"], true);
    let totals = m["data"]["metrics_totals"].as_object().unwrap();
    let edge: std::collections::BTreeMap<String, u64> = mesh.metrics_totals();
    assert_eq!(totals.len(), edge.len(), "metrics_totals is edge 47's, as-is");
    for (family, tokens) in ciris_server::federation_surface::FAMILY_TOKENS {
        for (k, v) in m["data"][*family].as_object().unwrap() {
            assert!(tokens.contains(&k.as_str()), "{family} holds only its mapped tokens: {k}");
            assert_eq!(v.as_u64(), edge.get(k).copied(), "{family}.{k} is edge's total");
        }
    }
    // The owner's session reads both over the network.
    let r = ciris_server::federation_surface::router(Arc::clone(&n.engine));
    let mut req = Request::builder()
        .uri("/v1/federation/metrics")
        .header("authorization", format!("Bearer {}", n.token))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 40000))));
    assert_eq!(r.clone().oneshot(req).await.unwrap().status(), StatusCode::OK, "the owner reads metrics");
    mesh.shutdown(std::time::Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_gets_the_card_without_counts_and_no_metrics() {
    let n = rooms_support::node_unclaimed("r22s", 0x33, None).await;
    let r = ciris_server::federation_surface::router(Arc::clone(&n.engine));
    let (st, id) = remote(&r, "/v1/federation/identity").await;
    assert_eq!(st, StatusCode::OK);
    assert_identity_card(&id, &n.node_key, false);
    let (st, _) = remote(&r, "/v1/federation/metrics").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "metrics are the operator's");
}
