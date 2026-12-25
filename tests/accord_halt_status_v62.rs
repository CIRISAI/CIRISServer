//! 0.6 (CIRISServer#924) — **`GET /v1/accord/halt-status`**, the node's
//! constitutional-halt reading in 0.5's shape, read by the agent's fail-closed
//! halt latch through the node.
//!
//! - no halt held, no latch → `halted: false`;
//! - a disk latch in effect → `halted: true`, `halt.source: disk_latch`, the record;
//! - a lapsed disk latch → `halted: false`, `lapsed: true`;
//! - an unreadable latch → `halted: null` and `error` named (never false);
//! - a halt row held by persist (`accord_active_halt`, as its edition-2 halt
//!   door writes it) → `halted: true`, `halt.source: held_row`, with no latch.
//!
//! `cargo test --test accord_halt_status_v62`

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::prelude::{Engine, LocalSigner};
use ed25519_dalek::SigningKey;
use tower::ServiceExt as _;

const NODE_KEY_ID: &str = "ciris-node-bootstrap-haltstatus";

async fn engine() -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&[0xD1; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xD2; 32], format!("{NODE_KEY_ID}-pqc")).expect("pqc seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        NODE_KEY_ID.to_string(),
        Some(pqc),
        Some(format!("{NODE_KEY_ID}-pqc")),
    ));
    Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"))
}

fn home(tag: &str) -> PathBuf {
    let h = std::env::temp_dir().join(format!("halt-status-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&h);
    std::fs::create_dir_all(&h).unwrap();
    h
}

async fn read(engine: Arc<Engine>, home: Option<&Path>) -> serde_json::Value {
    read_from(engine, home, [127, 0, 0, 1]).await
}

/// As somebody at `ip` reads it.
async fn read_from(engine: Arc<Engine>, home: Option<&Path>, ip: [u8; 4]) -> serde_json::Value {
    let halt = ciris_server::accord::AccordHalt {
        home: home.map(Path::to_path_buf),
        peers: Vec::new(),
        node_id: None,
    };
    let from = axum::extract::ConnectInfo(std::net::SocketAddr::from((ip, 40000)));
    let resp = ciris_server::accord::router_with_halt(engine, halt)
        .oneshot(Request::builder().uri("/v1/accord/halt-status").extension(from).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "the route answers, with no session");
    let b = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice(&b).unwrap()
}

fn latch(home: &Path, received_at: chrono::DateTime<chrono::Utc>, fuse_secs: u64) {
    let rec = serde_json::json!({
        "invocation_kind": "constitutional",
        "invocation_id": "inv-924",
        "valid_signers": ["A1", "B1"],
        "quorum_threshold": 2,
        "latched_at": received_at.to_rfc3339(),
        "received_at": received_at.to_rfc3339(),
        "fuse_secs": fuse_secs,
    });
    std::fs::write(ciris_server::accord_halt::halt_latch_path(home), rec.to_string()).unwrap();
}

#[tokio::test]
async fn halt_status_reads_the_held_row_and_the_disk_latch_fail_closed() {
    // No halt anywhere.
    let h = home("none");
    let v = read(engine().await, Some(&h)).await;
    println!("no halt -> {v}");
    assert_eq!(v["halted"], serde_json::json!(false), "{v}");
    assert_eq!(v["lapsed"], serde_json::json!(false));
    assert!(v["halt"].is_null() && v["error"].is_null(), "{v}");
    assert!(v["latch_path"].as_str().is_some_and(|p| p.starts_with(h.to_str().unwrap())), "{v}");
    for k in ["record", "releases", "release_token_path"] {
        assert!(v.get(k).is_some(), "0.5's key {k} is present: {v}");
    }
    // The path names the account the node runs under: only for this machine.
    let far = read_from(engine().await, Some(&h), [203, 0, 113, 7]).await;
    assert_eq!((far["halted"].as_bool(), far["latch_path"].is_null()), (Some(false), true), "{far}");

    // A disk latch in effect.
    let h = home("latched");
    latch(&h, chrono::Utc::now(), 86_400);
    let v = read(engine().await, Some(&h)).await;
    println!("disk latch -> {v}");
    assert_eq!(v["halted"], serde_json::json!(true), "{v}");
    assert_eq!(v["halt"]["source"], "disk_latch");
    assert_eq!(v["halt"]["invocation_id"], "inv-924");
    assert_eq!(v["halt"]["fuse_secs"], 86_400);
    assert!(v["halt"]["lapses_at"].is_string(), "{v}");
    assert_eq!(v["record"]["invocation_id"], "inv-924");

    // A lapsed disk latch.
    let h = home("lapsed");
    latch(&h, chrono::Utc::now() - chrono::Duration::hours(30), 3_600);
    let v = read(engine().await, Some(&h)).await;
    println!("lapsed latch -> {v}");
    assert_eq!((v["halted"].clone(), v["lapsed"].clone()), (serde_json::json!(false), serde_json::json!(true)), "{v}");
    assert!(v["halt"]["lapsed_at"].is_string(), "{v}");

    // An unreadable latch: halted is null, never false.
    let h = home("garbage");
    std::fs::write(ciris_server::accord_halt::halt_latch_path(&h), "{not json").unwrap();
    let v = read(engine().await, Some(&h)).await;
    println!("unreadable latch -> {v}");
    assert!(v["halted"].is_null(), "an unreadable latch must not read as not halted: {v}");
    assert!(v["error"].as_str().is_some_and(|e| e.contains("halt latch")), "{v}");

    // A halt row held by persist (its edition-2 halt door's write), no latch.
    let e = engine().await;
    e.federation_directory()
        .set_active_halt(ciris_server::accord_halt_status::ACCORD_FAMILY_KEY_ID, "ab12", None)
        .await
        .expect("hold an active halt");
    let h = home("held");
    let v = read(e, Some(&h)).await;
    println!("held halt row -> {v}");
    assert_eq!(v["halted"], serde_json::json!(true), "{v}");
    assert_eq!(v["halt"]["source"], "held_row");
    assert_eq!(v["halt"]["invocation_id"], "ab12");
    assert!(v["halt"]["received_at"].is_string(), "{v}");

    // No home at all (a node with no disk latch): the held row alone decides.
    let v = read(engine().await, None).await;
    assert_eq!(v["halted"], serde_json::json!(false), "{v}");
    assert!(v["latch_path"].is_null(), "{v}");
}

/// 0.7.9 (CSD-003): whether the emergency stop is armed is its own fact. It is
/// `null` until it was read, then says whether holders are in force here; a
/// node that is not halted is not called disarmed for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_says_whether_the_stop_is_armed() {
    let engine = engine().await;
    let want = engine.accord_holders().await.expect("the holders in force read").len();
    let app = ciris_server::accord::router_with_halt(
        Arc::clone(&engine),
        ciris_server::accord::AccordHalt { home: None, peers: Vec::new(), node_id: None },
    );
    let mut last = serde_json::Value::Null;
    for _ in 0..100 {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/v1/accord/halt-status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        last = serde_json::from_slice(&b).unwrap();
        if !last["armed"].is_null() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(last["halted"], serde_json::json!(false), "{last}");
    assert_eq!(last["holders"], serde_json::json!(want), "{last}");
    assert_eq!(last["armed"], serde_json::json!(want > 0), "{last}");
}
