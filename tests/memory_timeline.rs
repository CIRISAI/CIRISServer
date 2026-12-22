//! **The memory timeline answers the window's rows, not what is left after
//! metrics have used up the page.**
//!
//! The timeline read 500 rows per scope and dropped metric samples
//! (`tsdb_data`) afterwards. On an agent's home metrics are most of the rows,
//! so the answer lost memories without saying so: the agent's comparison of
//! its own port with the node's (2026-12-22) found 273 rows where 434 were
//! due. Metrics are now left out in the query, the read pages through the
//! window, and an answer that was cut says `truncated: true`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::graph::types::{GraphNode, GraphScope};
use ciris_persist::graph::GraphService as _;
use ciris_persist::prelude::{Engine, LocalSigner};
use ed25519_dalek::SigningKey;
use tower::ServiceExt as _;

const NODE_KEY_ID: &str = "ciris-node-bootstrap-timeline";

async fn node() -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&[0xD1; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xD2; 32], format!("{NODE_KEY_ID}-pqc")).expect("node ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        NODE_KEY_ID.to_string(),
        Some(pqc),
        Some(format!("{NODE_KEY_ID}-pqc")),
    ));
    Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"))
}

fn graph_node(id: String, kind: &str, minutes_ago: i64) -> GraphNode {
    let at = chrono::Utc::now() - chrono::Duration::minutes(minutes_ago);
    GraphNode {
        node_id: id,
        scope: GraphScope::Local,
        node_type: kind.to_owned(),
        attributes: serde_json::json!({}),
        version: 1,
        updated_by: "test".into(),
        updated_at: at,
        created_at: at,
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    }
}

async fn timeline(engine: &Arc<Engine>, query: &str) -> serde_json::Value {
    let router = ciris_server::memory_api::router(Arc::clone(engine), None);
    // The memory reads are for the node's own host or its owner: this caller
    // is the host itself (a loopback peer).
    let mut req = Request::builder().uri(format!("/v1/memory/timeline?{query}")).body(Body::empty()).expect("request");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000))));
    let resp = router.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024).await.expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn metrics_do_not_use_up_the_timelines_page() {
    let engine = node().await;
    let sq = engine.sqlite_backend().expect("a sqlite engine");
    let graph = ciris_persist::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
    // 700 metric samples, all NEWER than the 30 memories: read newest
    // first, they filled the first page of 500 and the memories were lost.
    for i in 0..700 {
        graph.upsert_node(graph_node(format!("metric-{i}"), "tsdb_data", 1), 0, true).await.expect("metric");
    }
    for i in 0..30 {
        graph.upsert_node(graph_node(format!("concept-{i}"), "concept", 120), 0, true).await.expect("concept");
    }

    let v = timeline(&engine, "hours=24&scope=local&include_metrics=false").await;
    let rows = v["data"]["memories"].as_array().expect("memories");
    assert_eq!(rows.len(), 30, "every memory of the window, with the metrics left out: {}", v["data"]["total"]);
    assert!(rows.iter().all(|r| r["type"] != "tsdb_data"), "no metric sample when they are not asked for");
    assert_eq!(v["data"]["truncated"], false, "nothing was cut");

    // The app's memory list names no `include_metrics`: metrics are left out
    // then too, as the assistant's own route does.
    let v = timeline(&engine, "hours=24&scope=local").await;
    assert_eq!(v["data"]["memories"].as_array().map(Vec::len), Some(30), "metrics are left out unless asked for");

    // With metrics asked for, all 730 rows of the window come (two pages).
    let v = timeline(&engine, "hours=24&scope=local&include_metrics=true").await;
    assert_eq!(v["data"]["memories"].as_array().map(Vec::len), Some(730), "{}", v["data"]["total"]);
    assert_eq!(v["data"]["truncated"], false);
}

#[tokio::test]
async fn a_window_larger_than_the_bound_says_it_was_cut() {
    let engine = node().await;
    let sq = engine.sqlite_backend().expect("a sqlite engine");
    let graph = ciris_persist::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
    for i in 0..1_300 {
        graph.upsert_node(graph_node(format!("concept-{i}"), "concept", 5), 0, true).await.expect("concept");
    }
    let v = timeline(&engine, "hours=24&scope=local").await;
    let n = v["data"]["memories"].as_array().map(Vec::len).unwrap_or(0);
    assert!((1_000..1_300).contains(&n), "the newest rows up to the bound: {n}");
    assert_eq!(v["data"]["truncated"], true, "the answer says it was cut");
}

/// CIRISServer#1083: `limit` is honoured, newest first across the scopes
/// read, and an answer that `limit` cut says `truncated: true`. With no
/// `scope` every scope is read, as before.
#[tokio::test]
async fn the_timeline_returns_at_most_limit_rows_newest_first() {
    let engine = node().await;
    let sq = engine.sqlite_backend().expect("a sqlite engine");
    let graph = ciris_persist::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
    // Interleaved in time across two scopes: local rows at even minutes,
    // environment rows at odd minutes, so the newest ten come from both.
    for i in 0..30 {
        graph.upsert_node(graph_node(format!("local-{i}"), "concept", 2 * i + 2), 0, true).await.expect("local");
    }
    for i in 0..20 {
        let mut n = graph_node(format!("env-{i}"), "concept", 2 * i + 3);
        n.scope = GraphScope::Environment;
        graph.upsert_node(n, 0, true).await.expect("environment");
    }

    // No limit, no scope: every scope's rows of the window.
    let v = timeline(&engine, "hours=24").await;
    assert_eq!(v["data"]["memories"].as_array().map(Vec::len), Some(50), "every scope is read by default");
    assert_eq!(v["data"]["truncated"], false);

    // A limit above the window cuts nothing.
    let v = timeline(&engine, "hours=24&limit=1000").await;
    assert_eq!(v["data"]["memories"].as_array().map(Vec::len), Some(50));
    assert_eq!(v["data"]["truncated"], false, "nothing was left out");

    // A limit below it returns that many, the newest, from both scopes.
    let v = timeline(&engine, "hours=24&limit=10").await;
    let rows = v["data"]["memories"].as_array().expect("memories");
    assert_eq!(rows.len(), 10, "at most `limit` rows");
    assert_eq!(v["data"]["truncated"], true, "rows of the window were left out by the limit");
    assert_eq!(v["data"]["total"], 10);
    let ids: Vec<&str> = rows.iter().filter_map(|r| r["id"].as_str()).collect();
    let mut want: Vec<String> = Vec::new();
    for i in 0..5 {
        want.push(format!("local-{i}"));
        want.push(format!("env-{i}"));
    }
    for w in &want {
        assert!(ids.contains(&w.as_str()), "{w} is among the ten newest: {ids:?}");
    }
    let times: Vec<&str> = rows.iter().filter_map(|r| r["updated_at"].as_str()).collect();
    assert!(times.windows(2).all(|p| p[0] >= p[1]), "newest first: {times:?}");

    // With a scope, the limit applies within it.
    let v = timeline(&engine, "hours=24&scope=environment&limit=5").await;
    let rows = v["data"]["memories"].as_array().expect("memories");
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|r| r["scope"] == "environment"));
    assert_eq!(v["data"]["truncated"], true);
}
