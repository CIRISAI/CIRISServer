//! 0.6 rev 21: agent 3.0's fold (CIRISServer#917) and memory reads on the
//! node (CIRISServer#916).
//!
//! | test | what it proves |
//! |---|---|
//! | `a_folded_brain_answers_its_prefixes_and_the_node_answers_its_own` | the real `serve_with_adapter` on a fresh home, a stub brain on a free port behind the 14 prefixes: a proxied `GET` and `POST` round-trip method, path, query, headers and body both ways; `/v1/health`, `/v1/self/identity` and `GET /v1/memory/stats` answer from the node; `POST`/`DELETE /v1/memory/*` reach the brain; `shutdown_node` frees the port, runs the adapter's `stop()` and ends the serve |
//! | `a_prefix_over_a_node_route_is_a_named_boot_error` | `/v1/self` declared as a brain prefix: the boot refuses before opening anything, naming the prefix and the node's route |
//! | `memory_reads_serve_the_graph_and_writes_are_the_brains` | the memory router over persist 62's graph on a real Engine: stats, timeline with edges, a node, its edges, a slashed id, recall, a native `POST /v1/memory/query`; a write with no brain is `501 memory.write_not_on_node`; a stranger is refused; with a brain, the write reaches it |
//!
//! `timeout 600 cargo test --test brain_fold_rev21 -- --test-threads=1`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

fn free_port() -> u16 {
    // The mesh takes the port, the read API the next one: both must be free.
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        if p < 65000 && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return p;
        }
    }
    panic!("no free port pair");
}

/// A stub brain: every request echoed back as JSON (method, path, query,
/// `x-test` header, body), with a header of its own on the answer.
async fn stub_brain() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let h = Arc::clone(&h);
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            let method = req.method().to_string();
            let path = req.uri().path().to_owned();
            let query = req.uri().query().unwrap_or("").to_owned();
            let xt = req
                .headers()
                .get("x-test")
                .map(|v| v.to_str().unwrap_or("").to_owned())
                .unwrap_or_default();
            let auth = req.headers().get("authorization").is_some();
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8_lossy(&body).into_owned();
            (
                StatusCode::CREATED,
                [("x-brain", "stub")],
                axum::Json(json!({"brain": true, "method": method, "path": path, "query": query,
                                  "x_test": xt, "auth": auth, "body": body})),
            )
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    (format!("http://{addr}"), hits)
}

/// The fold as the agent declares it: 14 prefixes to one upstream; `start` and
/// `stop` counted. The Rust twin of `crate::py_adapter::PyAdapter`.
struct Brain {
    upstream: String,
    prefixes: Vec<String>,
    started: Arc<AtomicUsize>,
    stopped: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl ciris_server::Adapter for Brain {
    fn adapter_config(&self) -> ciris_server::AdapterConfig {
        ciris_server::AdapterConfig { adapter_type: "brain".into(), enabled: true }
    }
    fn status(&self) -> ciris_server::AdapterStatus {
        ciris_server::AdapterStatus { adapter_id: "brain".into(), running: true }
    }
    fn brain_upstream(&self) -> Option<String> {
        Some(self.upstream.clone())
    }
    fn proxy_prefixes(&self) -> Vec<String> {
        self.prefixes.clone()
    }
    fn routers(&self, _ctx: &ciris_server::AdapterContext) -> Vec<axum::Router> {
        self.prefixes
            .iter()
            .map(|p| ciris_server::proxy::reverse_proxy_router(p, &self.upstream))
            .collect()
    }
    async fn start(&self, ctx: &ciris_server::AdapterContext) -> anyhow::Result<()> {
        // Called once the node's Engine is composed: it answers here.
        assert!(!ctx.key_id.is_empty());
        self.started.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn stop(&self) -> anyhow::Result<()> {
        self.stopped.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn brain(upstream: &str, prefixes: &[&str]) -> Brain {
    Brain {
        upstream: upstream.to_owned(),
        prefixes: prefixes.iter().map(|s| (*s).to_owned()).collect(),
        started: Arc::new(AtomicUsize::new(0)),
        stopped: Arc::new(AtomicUsize::new(0)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folded_brain_answers_its_prefixes_and_the_node_answers_its_own() {
    let (up, hits) = stub_brain().await;
    let home = rooms_support::temp_home("r21-fold");
    let port = free_port();
    ciris_server::set_listen_override(SocketAddr::from(([127, 0, 0, 1], port)));
    ciris_server::set_bootstrap_override(Vec::new());
    let b = brain(&up, &ciris_server::brain_fold::BRAIN_PREFIXES);
    let (started, stopped) = (Arc::clone(&b.started), Arc::clone(&b.stopped));
    let key_id = ciris_server::home_key_id(&home);
    let cfg = ciris_server::ServerConfig::from_home(home.clone(), key_id).unwrap();
    let serve = tokio::spawn(ciris_server::serve_with_adapter(cfg, Arc::new(b)));

    let api = format!("http://127.0.0.1:{}", port + 1);
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    let t0 = std::time::Instant::now();
    let health: Value = loop {
        if let Ok(r) = http.get(format!("{api}/v1/health")).send().await {
            if r.status().is_success() {
                break r.json().await.unwrap();
            }
        }
        assert!(!serve.is_finished(), "the serve ended before it answered");
        assert!(t0.elapsed() < Duration::from_secs(240), "the node never answered /v1/health");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    println!("node up in {:?}", t0.elapsed());
    assert_eq!(started.load(Ordering::SeqCst), 1, "start() ran once, after the Engine");
    let node_key = health["data"]["node"]["key_id"].as_str().expect("health names the node").to_owned();

    // A proxied GET: method, path, query and a header reach the brain; its
    // status, header and body come back.
    let r = http
        .get(format!("{api}/v1/agent/status/deep?x=1&y=two"))
        .header("x-test", "get-through")
        .header("authorization", "Bearer brain-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers().get("x-brain").unwrap(), "stub");
    let v: Value = r.json().await.unwrap();
    println!("GET /v1/agent/status/deep → {v}");
    assert_eq!(v["method"], "GET");
    assert_eq!(v["path"], "/v1/agent/status/deep");
    assert_eq!(v["query"], "x=1&y=two");
    assert_eq!(v["x_test"], "get-through");
    assert_eq!(v["auth"], true, "the bearer reaches the brain");

    // A proxied POST with a body, on another prefix.
    let r = http
        .post(format!("{api}/v1/interact"))
        .header("x-test", "post-through")
        .json(&json!({"message": "hello brain"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let v: Value = r.json().await.unwrap();
    println!("POST /v1/interact → {v}");
    assert_eq!(v["method"], "POST");
    assert_eq!(v["path"], "/v1/interact");
    assert_eq!(serde_json::from_str::<Value>(v["body"].as_str().unwrap()).unwrap()["message"], "hello brain");
    // Every one of the 14 prefixes reaches the brain.
    for p in ciris_server::brain_fold::BRAIN_PREFIXES {
        let r = http.delete(format!("{api}{p}/x")).send().await.unwrap();
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["path"], format!("{p}/x"), "{p}");
        assert_eq!(v["method"], "DELETE");
    }

    // The node's own routes still answer from the node.
    let r = http.get(format!("{api}/v1/self/identity")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["key_id"], node_key.as_str(), "GET /v1/self/identity names the node");
    let before = hits.load(Ordering::SeqCst);
    let r = http.get(format!("{api}/v1/memory/stats")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "memory GET is the node's");
    let v: Value = r.json().await.unwrap();
    println!("GET /v1/memory/stats → {v}");
    assert!(v["data"]["total_nodes"].is_u64(), "{v}");
    assert!(v.get("brain").is_none());
    let r = http.get(format!("{api}/v1/node/telemetry/logs?limit=1")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "the node's logs moved under /v1/node");
    assert_eq!(hits.load(Ordering::SeqCst), before, "no node read reached the brain");
    // Memory writes go to the brain.
    let r = http
        .post(format!("{api}/v1/memory/store"))
        .json(&json!({"node": {"id": "m1"}}))
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!((v["brain"].clone(), v["method"].clone(), v["path"].clone()), (json!(true), json!("POST"), json!("/v1/memory/store")));
    let r = http.delete(format!("{api}/v1/memory/m1")).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!((v["method"].clone(), v["path"].clone()), (json!("DELETE"), json!("/v1/memory/m1")));

    // shutdown_node: the port frees, stop() runs, the serve returns Ok.
    let freed = tokio::task::spawn_blocking(|| {
        ciris_server::node_control::shutdown_node_blocking(Duration::from_secs(30))
    })
    .await
    .unwrap();
    assert!(freed, "shutdown_node freed the read-API port");
    let out = tokio::time::timeout(Duration::from_secs(60), serve).await.expect("the serve ended").unwrap();
    assert!(out.is_ok(), "the serve ended cleanly: {out:?}");
    assert_eq!(stopped.load(Ordering::SeqCst), 1, "stop() ran once");
    assert!(TcpListener::bind(("127.0.0.1", port + 1)).is_ok(), "the read-API port is bindable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prefix_over_a_node_route_is_a_named_boot_error() {
    let home = rooms_support::temp_home("r21-collide");
    let key_id = ciris_server::home_key_id(&home);
    let cfg = ciris_server::ServerConfig::from_home(home.clone(), key_id).unwrap();
    let b = brain("http://127.0.0.1:9", &["/v1/agent", "/v1/self"]);
    let started = Arc::clone(&b.started);
    let e = tokio::time::timeout(Duration::from_secs(10), ciris_server::serve_with_adapter(cfg, Arc::new(b)))
        .await
        .expect("refused at once")
        .expect_err("a collision does not boot");
    let e = format!("{e:#}");
    println!("{e}");
    assert!(e.contains("brain fold refused"), "{e}");
    assert!(e.contains("/v1/self: the node serves /v1/self/identity itself"), "{e}");
    assert_eq!(started.load(Ordering::SeqCst), 0);
    assert!(!home.join("data").exists() || std::fs::read_dir(home.join("data")).unwrap().next().is_none(), "nothing was opened");
}

async fn req(router: &axum::Router, method: &str, path: &str, body: Option<Value>, loopback: bool) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let ip = if loopback { [127, 0, 0, 1] } else { [203, 0, 113, 9] };
    r.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 40000))));
    let resp = router.clone().oneshot(r).await.expect("route");
    let st = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_reads_serve_the_graph_and_writes_are_the_brains() {
    use ciris_persist::graph::types::{GraphEdge, GraphNode, GraphScope};
    use ciris_persist::graph::GraphService as _;
    use ciris_server::ciris_persist;

    let n = rooms_support::node("r21-mem", 0x31, None).await;
    let g = ciris_persist::graph::sqlite::SqliteGraphBackend::new(
        n.engine.sqlite_backend().expect("a sqlite node").conn_handle(),
    );
    let now = chrono::Utc::now();
    let mk = |id: &str, scope: GraphScope, ty: &str, content: &str, age_h: i64| GraphNode {
        node_id: id.into(),
        scope,
        node_type: ty.into(),
        attributes: json!({"content": content}),
        version: 1,
        updated_by: "agent".into(),
        updated_at: now - chrono::Duration::hours(age_h),
        created_at: now - chrono::Duration::hours(age_h),
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    };
    for node in [
        mk("agent/identity", GraphScope::Identity, "agent", "who I am", 1),
        mk("concept-a", GraphScope::Local, "concept", "apples", 2),
        mk("concept-b", GraphScope::Local, "concept", "bananas", 3),
        mk("metric-1", GraphScope::Local, "tsdb_data", "cpu", 1),
        mk("old-env", GraphScope::Environment, "observation", "long ago", 48),
    ] {
        g.upsert_node(node, 0, true).await.expect("seed node");
    }
    g.upsert_edge(
        GraphEdge {
            edge_id: "e1".into(),
            source_node_id: "concept-a".into(),
            target_node_id: "concept-b".into(),
            scope: GraphScope::Local,
            relationship: "RELATED_TO".into(),
            weight: Some(0.5),
            attributes: json!({}),
            created_at: now,
        },
        true,
    )
    .await
    .expect("seed edge");

    let r = ciris_server::memory_api::router(Arc::clone(&n.engine), None);

    let (st, v) = req(&r, "GET", "/v1/memory/stats", None, true).await;
    println!("stats {st} {v}");
    assert_eq!(st, StatusCode::OK);
    let d = &v["data"];
    assert_eq!(d["total_nodes"], 5);
    assert_eq!(d["nodes_by_scope"]["local"], 3);
    assert_eq!(d["nodes_by_scope"]["identity"], 1);
    assert_eq!(d["nodes_by_type"]["concept"], 2);
    assert_eq!(d["recent_nodes_24h"], 4);
    assert!(d["oldest_node_date"].is_string() && d["newest_node_date"].is_string());

    let (st, v) = req(&r, "GET", "/v1/memory/timeline?hours=24&include_edges=true&include_metrics=false", None, true).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let ids: Vec<&str> = v["data"]["memories"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect();
    println!("timeline {ids:?} edges {}", v["data"]["edges"]);
    assert_eq!(ids, vec!["agent/identity", "concept-a", "concept-b"], "newest first, no metrics, no 48 h node");
    assert_eq!(v["data"]["total"], 3);
    assert_eq!(v["data"]["edges"][0]["relationship"], "RELATED_TO");
    assert_eq!(v["data"]["edges"][0]["source"], "concept-a");
    let (st, v) = req(&r, "GET", "/v1/memory/timeline?scope=bogus", None, true).await;
    assert_eq!((st, v["reason_id"].as_str()), (StatusCode::BAD_REQUEST, Some("memory.unknown_scope")));

    let (st, v) = req(&r, "GET", "/v1/memory/concept-a", None, true).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["data"]["type"], "concept");
    assert_eq!(v["data"]["scope"], "local");
    assert_eq!(v["data"]["attributes"]["content"], "apples");
    let (st, v) = req(&r, "GET", "/v1/memory/concept-b/edges", None, true).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["data"].as_array().unwrap().len(), 1, "incoming edges count: {v}");
    let (st, v) = req(&r, "GET", "/v1/memory/agent/identity", None, true).await;
    assert_eq!((st, v["data"]["id"].as_str()), (StatusCode::OK, Some("agent/identity")), "a slashed id");
    let (st, v) = req(&r, "GET", "/v1/memory/recall/concept-b", None, true).await;
    assert_eq!((st, v["data"]["id"].as_str()), (StatusCode::OK, Some("concept-b")), "recall");
    let (st, v) = req(&r, "GET", "/v1/memory/nope", None, true).await;
    assert_eq!((st, v["reason_id"].as_str()), (StatusCode::NOT_FOUND, Some("memory.node_not_found")));
    let (st, v) = req(&r, "GET", "/v1/memory/visualize/graph", None, true).await;
    assert_eq!((st, v["reason_id"].as_str()), (StatusCode::NOT_IMPLEMENTED, Some("memory.visualize_not_on_node")));

    // POST /v1/memory/query is a read: native with no brain.
    let (st, v) = req(&r, "POST", "/v1/memory/query", Some(json!({"type": "concept", "scope": "local"})), true).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["data"].as_array().unwrap().len(), 2);
    let (st, v) = req(&r, "POST", "/v1/memory/query", Some(json!({"query": "bananas"})), true).await;
    assert_eq!((st, v["data"][0]["id"].as_str()), (StatusCode::OK, Some("concept-b")), "{v}");

    // No writes on the node.
    let (st, v) = req(&r, "POST", "/v1/memory/store", Some(json!({"node": {}})), true).await;
    assert_eq!((st, v["reason_id"].as_str()), (StatusCode::NOT_IMPLEMENTED, Some("memory.write_not_on_node")));
    let (st, v) = req(&r, "DELETE", "/v1/memory/concept-a", None, true).await;
    assert_eq!((st, v["reason_id"].as_str()), (StatusCode::NOT_IMPLEMENTED, Some("memory.write_not_on_node")));
    let (st, _) = req(&r, "GET", "/v1/memory/concept-a", None, true).await;
    assert_eq!(st, StatusCode::OK, "still there");

    // A stranger reads nothing.
    let (st, _) = req(&r, "GET", "/v1/memory/stats", None, false).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // The owner's session reads from anywhere.
    let r2 = ciris_server::memory_api::router(Arc::clone(&n.engine), None);
    let mut rq = Request::builder()
        .uri("/v1/memory/stats")
        .header("authorization", format!("Bearer {}", n.token))
        .body(Body::empty())
        .unwrap();
    rq.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 1))));
    assert_eq!(r2.oneshot(rq).await.unwrap().status(), StatusCode::OK, "the owner reads remotely");

    // With a brain folded, writes reach it and reads stay on the node.
    let (up, hits) = stub_brain().await;
    let r = ciris_server::memory_api::router(Arc::clone(&n.engine), Some(up));
    let (st, v) = req(&r, "POST", "/v1/memory/query", Some(json!({"query": "x"})), false).await;
    assert_eq!((st, v["brain"].as_bool()), (StatusCode::CREATED, Some(true)), "POST goes to the brain: {v}");
    let (_, v) = req(&r, "DELETE", "/v1/memory/concept-a", None, false).await;
    assert_eq!(v["path"], "/v1/memory/concept-a");
    let (st, v) = req(&r, "GET", "/v1/memory/visualize/graph", None, true).await;
    assert_eq!((st, v["path"].as_str()), (StatusCode::CREATED, Some("/v1/memory/visualize/graph")), "the renderer is the brain's");
    let (st, v) = req(&r, "GET", "/v1/memory/concept-a", None, true).await;
    assert_eq!((st, v["data"]["id"].as_str()), (StatusCode::OK, Some("concept-a")));
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}
