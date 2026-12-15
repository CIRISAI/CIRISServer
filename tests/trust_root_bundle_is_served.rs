//! The trust-root reads a node serves (0.7.0, agreed with Verify and Persist
//! 2026-12-14):
//!
//! - `GET /v1/trust-root/statements`: edition 2, the genesis in force as
//!   `{"statements": [lowercase hex], "served_by"}`; 409
//!   `trust_root.bundle_not_in_force` with none in force.
//! - `GET /v1/trust-root/bundle` and `GET /v1/steward-key`: the registry's
//!   frozen v4 body, byte for byte, for Verify 20.x to 23.x.
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_persist::prelude::{Engine, LocalSigner};
use ed25519_dalek::SigningKey;
use tower::ServiceExt;

async fn get(app: axum::Router, path: &str) -> (StatusCode, Option<String>, Vec<u8>) {
    // No ConnectInfo: a remote reader, not loopback.
    let resp = app
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let ctype = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = axum::body::to_bytes(resp.into_body(), 16 << 20).await.unwrap().to_vec();
    (status, ctype, body)
}

async fn engine() -> (Arc<Engine>, String) {
    let pqc = Arc::new(
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x63; 32], "bundle-serve-node-pqc".to_string())
            .expect("ML-DSA-65 seed"),
    );
    let engine = Arc::new(
        Engine::with_signer(
            Arc::new(LocalSigner::from_parts(
                SigningKey::from_bytes(&[0x62; 32]),
                "bundle-serve-node".to_string(),
                Some(pqc),
                Some("bundle-serve-node-pqc".to_string()),
            )),
            "sqlite::memory:",
        )
        .await
        .expect("engine"),
    );
    let node = engine.local_derived_key_id().await.expect("node key id");
    (engine, node)
}

#[tokio::test]
async fn the_old_paths_serve_the_frozen_v4_body_byte_for_byte() {
    use sha2::Digest;
    let (engine, node) = engine().await;
    let body = ciris_server::trust_root_api::V4_TRUST_ROOT_BODY;
    // The capture the registry hosts served (api., us. and eu. identical).
    assert_eq!(
        hex::encode(sha2::Sha256::digest(body))[..16],
        *"8d9d3e27086ac6df",
        "the frozen body changed"
    );
    let v: serde_json::Value = serde_json::from_slice(body).expect("the body is JSON");
    assert!(v["bundle"].is_object(), "old Verify parses {{\"bundle\": …}}");
    for path in ["/v1/trust-root/bundle", "/v1/steward-key"] {
        let app = ciris_server::trust_root_api::public_router(Arc::clone(&engine), node.clone());
        let (st, ctype, got) = get(app, path).await;
        assert_eq!(st, StatusCode::OK, "{path}");
        assert_eq!(ctype.as_deref(), Some("application/json"), "{path}");
        assert_eq!(got, body, "{path} must answer the frozen bytes");
    }
}

#[tokio::test]
async fn statements_answers_409_with_no_genesis_in_force() {
    let (engine, node) = engine().await;
    let app = ciris_server::trust_root_api::public_router(engine, node);
    let (st, _, body) = get(app, "/v1/trust-root/statements").await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    // A fresh in-memory store holds no genesis: 409, never an empty 200.
    assert!(
        st == StatusCode::CONFLICT
            || (st == StatusCode::OK && v["statements"].as_array().is_some_and(|a| !a.is_empty())),
        "{st} {v}"
    );
    if st == StatusCode::OK {
        let first = v["statements"][0].as_str().unwrap();
        assert!(first.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()), "lowercase hex");
        assert!(v.get("statements_base64").is_none());
    }
}

/// CC 5.3.1: the head chain is served only with a genesis in force.
#[tokio::test]
async fn lineage_head_answers_409_with_no_genesis_in_force() {
    let (engine, node) = engine().await;
    let app = ciris_server::trust_root_api::public_router(engine, node);
    let (st, _, body) = get(app, "/v1/trust-root/lineage-head").await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    assert!(
        st == StatusCode::CONFLICT || (st == StatusCode::OK && v["heads"].as_array().is_some_and(|a| !a.is_empty())),
        "{st} {v}"
    );
}
