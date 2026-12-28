//! 0.6 rev 20 (CIRISServer#912): the server-only regressions from 0.5's
//! deleted modules, on one claimed node with a running mesh (edge v47.0.0,
//! persist 62.0.2).
//!
//! | test | what it proves |
//! |---|---|
//! | `a_dgrant_response_carries_its_delegation_and_an_owner_one_does_not` | `X-CIRIS-Delegation` on every response under a `dgrant:` bearer, success or error; none for an owner session |
//! | `health_and_self_identity_name_the_node` | `GET /v1/health` and `GET /v1/self/identity` both carry the node's key id (the agent fold's probe) |
//! | `node_state_reads_the_real_planes` | `GET /v1/node/state`: owner, mesh, rooms, disk, lifecycle; refused to a stranger |
//! | `otlp_serves_the_mesh_counters_to_the_operator_only` | `GET /v1/node/telemetry/otlp/metrics`: edge 47's mesh counters under `ciris-edge`, operator-gated |
//!
//! `timeout 600 cargo test --test server_only_rev20 -- --test-threads=1`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;

use rooms_support::{call, Node};

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().unwrap()
}

async fn node(seed: u8) -> Node {
    let n = rooms_support::node("r20", seed, Some((free_addr(), Vec::new()))).await;
    assert!(n.claimed.is_ok(), "the node is claimed: {:?}", n.claimed);
    n
}

/// A request from a non-loopback peer, optionally with a bearer.
async fn remote(router: &axum::Router, path: &str, token: Option<&str>) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder().uri(path);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut req = b.body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dgrant_response_carries_its_delegation_and_an_owner_one_does_not() {
    use ciris_server::auth::session::{register_delegated_grant, DelegatedGrant, DelegationConstraints};
    let app = axum::Router::new()
        .route("/ok", axum::routing::get(|| async { "fine" }))
        .route("/no", axum::routing::get(|| async { (StatusCode::FORBIDDEN, "no") }))
        .layer(axum::middleware::from_fn(
            ciris_server::delegation_transparency::attach_delegation_header,
        ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = register_delegated_grant(DelegatedGrant {
        owner_wa_id: "wa-owner".into(),
        owner_role: ciris_server::auth::roles::UserRole::SystemAdmin,
        owner_key_id: "urn:owner".into(),
        client_id: "urn:actor".into(),
        scope: "owner:act-on-behalf".into(),
        expires_at: now + 600,
        issued_at: now,
        purpose: Some("watch the node".into()),
        attestation_id: Some("ab".repeat(32)),
        constraints: DelegationConstraints::default(),
    });
    for path in ["/ok", "/no"] {
        let (st, h, _) = remote(&app, path, Some(&token)).await;
        let v = h
            .get(ciris_server::delegation_transparency::DELEGATION_HEADER)
            .unwrap_or_else(|| panic!("{path} ({st}): no X-CIRIS-Delegation"));
        let d: Value = serde_json::from_slice(v.as_bytes()).expect("the header is JSON");
        assert_eq!(d["actor"], "urn:actor");
        assert_eq!(d["owner_key_id"], "urn:owner");
        assert_eq!(d["purpose"], "watch the node");
        println!("{path} {st}: X-CIRIS-Delegation {d}");
    }
    let owner = ciris_server::auth::session::test_support_issue_session_token("wa-owner");
    let (_, h, _) = remote(&app, "/ok", Some(&owner)).await;
    assert!(h.get("x-ciris-delegation").is_none(), "an owner session carries no delegation");
    let (_, h, _) = remote(&app, "/ok", None).await;
    assert!(h.get("x-ciris-delegation").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_and_self_identity_name_the_node() {
    let n = node(0x21).await;
    ciris_server::node_identity::stamp(&n.node_key, &n.home);
    let health = ciris_server::health::router();
    let (st, _, h) = remote(&health, "/v1/health", None).await;
    assert_eq!(st, StatusCode::OK);
    let ident = ciris_server::identity::router(Arc::clone(&n.engine), "qa-r20-node".into(), n.home.join("user_seeds"));
    let (st, _, i) = remote(&ident, "/v1/self/identity", None).await;
    assert_eq!(st, StatusCode::OK, "GET /v1/self/identity answers: {i}");
    println!("/v1/health data.node: {}\n/v1/self/identity: {i}", h["data"]["node"]);
    assert_eq!(h["data"]["node"]["key_id"], n.node_key.as_str(), "/v1/health carries the node key id");
    assert!(i.to_string().contains(&n.node_key), "/v1/self/identity carries the node key id");
    assert_eq!(i["key_id"], n.node_key.as_str());
    n.mesh.as_ref().unwrap().shutdown(std::time::Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_state_reads_the_real_planes() {
    let n = node(0x22).await;
    let mesh = n.mesh.clone().expect("mesh");
    let v = ciris_server::operator_surface::state(&n.engine, &n.home, Some(&n.rooms), Some(&mesh)).await;
    println!("node/state: {v}");
    assert_eq!(v["node"]["key_id"], n.node_key.as_str());
    assert_eq!(v["owner"]["owned"], true);
    assert_eq!(v["owner"]["owner"], n.person.as_str());
    assert_eq!(v["mesh"]["started"], true);
    assert_eq!(v["mesh"]["destination"], hex::encode(mesh.destination()));
    assert!(v["rooms"]["count"].is_u64(), "rooms read: {}", v["rooms"]);
    assert!(v["disk"]["free_bytes"].as_u64().unwrap_or(0) > 0, "disk read: {}", v["disk"]);
    assert_eq!(v["lifecycle"]["phase"], "foreground");
    assert_eq!(v["lifecycle"]["transport_sleep_bound"], false, "edge 47.0.0: no sleep verb bound");

    let r = ciris_server::operator_surface::router(Arc::clone(&n.engine), n.home.clone(), Some(n.rooms.clone()));
    let (st, body) = call(&r, "GET", "/v1/node/state", None, None).await;
    assert_eq!(st, StatusCode::OK, "the host (loopback) reads it: {body}");
    assert!(body["mesh"].is_object());
    let (st, _, _) = remote(&r, "/v1/node/state", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "a stranger does not");
    let (st, _, _) = remote(&r, "/v1/node/state", Some(&n.token)).await;
    assert_eq!(st, StatusCode::OK, "the owner's session does");
    mesh.shutdown(std::time::Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn otlp_serves_the_mesh_counters_to_the_operator_only() {
    let n = node(0x23).await;
    let mesh = n.mesh.clone().expect("mesh");
    let v = ciris_server::telemetry_otlp::export(Some(&mesh), &n.node_key, &[]);
    let scopes = &v["resourceMetrics"][0]["scopeMetrics"];
    assert_eq!(scopes[0]["scope"]["name"], "ciris-edge");
    assert_eq!(scopes[1]["scope"]["name"], "ciris-server");
    let names: Vec<String> = scopes[0]["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap_or("").to_owned())
        .collect();
    println!("ciris-edge metrics: {names:?}");
    assert!(names.contains(&"ciris.edge.layer".to_owned()), "the layer's counters render: {names:?}");
    assert_eq!(
        v["resourceMetrics"][0]["resource"]["attributes"][2]["value"]["stringValue"],
        n.node_key.as_str()
    );
    let r = ciris_server::telemetry_otlp::router(Arc::clone(&n.engine));
    let (st, _, _) = remote(&r, "/v1/node/telemetry/otlp/metrics", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "never public");
    let (st, body) = call(&r, "GET", "/v1/node/telemetry/otlp/metrics?attr=ciris.edge.token:no_such", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"], serde_json::json!([]), "a filter that matches nothing drops every edge metric");
    mesh.shutdown(std::time::Duration::from_secs(5)).await;
}
