//! 0.6 first run (FSD/SERVER_0_6_SETUP_API.md): `GET/POST /v1/setup/options`
//! and `prior_mesh` on `GET /v1/setup/status`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use chrono::{TimeZone, Utc};
use ciris_edge::mesh::onion_status::ANONYMOUS_UNAVAILABLE_TEXT;
use ciris_edge::mesh::shape::book::ShapingPolicy;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::prior_mesh;
use ciris_server::setup_options::{self, NodeClass, SetupOptionsState, TierReading};
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

fn temp_home(tag: &str) -> PathBuf {
    let dir = PathBuf::from("/tmp/claude-1000").join(format!(
        "setup-first-run-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp home");
    dir
}

async fn engine() -> Arc<Engine> {
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0x5D; 32], "setup-node-pqc".to_string())
            .expect("pqc seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x5C; 32]),
        "setup-node".into(),
        Some(pqc),
        Some("setup-node-pqc".into()),
    ));
    Arc::new(
        Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine"),
    )
}

async fn call(
    router: &axum::Router,
    method: &str,
    path: &str,
    body: Option<Value>,
    from: [u8; 4],
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((from, 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, json)
}

const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
const REMOTE: [u8; 4] = [192, 0, 2, 7];

async fn options_router(home: &Path, class: NodeClass, tier: TierReading) -> axum::Router {
    let engine = engine().await;
    let node = engine.local_derived_key_id().await.expect("node id");
    setup_options::router(SetupOptionsState {
        engine,
        node_key_id: node,
        home: home.to_path_buf(),
        class: Some(class),
        tier: Some(tier),
    })
}

// ── GET /v1/setup/options ────────────────────────────────────────────────────

#[tokio::test]
async fn the_options_are_edges_numbers() {
    let home = temp_home("get");
    let r = options_router(&home, NodeClass::Server, None).await;
    // Open before the claim, from anywhere.
    let (st, body) = call(&r, "GET", "/v1/setup/options", None, REMOTE).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    assert_eq!(body["announce"], json!({"default": true}));
    let sh = &body["shaping"];
    assert_eq!(sh["node_class"], "server");
    assert_eq!(sh["positions"], json!(["off", "offering", "shaped_only"]));
    assert_eq!(sh["default_position"], "offering", "on by default on a server only");
    assert_eq!(sh["link_count"], 8);
    // 0.6 rev 16: the file limit per position, as data.
    assert_eq!(
        sh["files_max_bytes"],
        json!({"off": null, "offering": null, "shaped_only": 0}),
        "shaped_only delivers no file bytes in 0.6.0"
    );
    let table = ShapingPolicy::wizard_class_table(8);
    let classes = sh["classes"].as_array().expect("classes");
    assert_eq!(classes.len(), 4);
    let words = ["server", "home", "phone_wifi", "phone_cellular"];
    for ((c, t), w) in classes.iter().zip(table.iter()).zip(words) {
        assert_eq!(c["class"], w);
        assert_eq!(c["on_by_default"], t.on_by_default);
        assert_eq!(c["mean_latency_ms"], json!(t.mean_latency_ms));
        assert_eq!(c["bytes_per_s"], t.bytes_per_s);
        assert_eq!(c["monthly_cell_bytes_each_way"], t.monthly_cell_bytes_each_way);
        assert_eq!(c["monthly_cover_bytes_each_way"], t.monthly_cover_bytes_each_way);
        let bps = u64::from(t.bytes_per_s);
        let want = (1_048_576u64 * 1000).div_ceil(bps);
        assert_eq!(c["file_1mb_ms"], want, "{w}");
        // ceil(1_048_576 / bytes_per_s * 1000), checked the long way too.
        let f = (1_048_576f64 / bps as f64 * 1000.0).ceil() as u64;
        assert!(want == f || want + 1 == f || want == f + 1, "{w}: {want} vs {f}");
    }
    assert_eq!(classes[0]["on_by_default"], true);
    assert!(classes[1..].iter().all(|c| c["on_by_default"] == false));

    let relay = &body["relay"];
    assert_eq!(relay["default"], json!({"off": true, "offering": true, "shaped_only": true}));
    assert_eq!(relay["carries"], json!({"shaped_only": "rows_and_tier_packets"}));
    assert_eq!(relay["reach"], json!({"announced": "all", "unannounced": "contacts_only"}));
    assert_eq!(relay["can_opt_out"], true);
    assert_eq!(relay["phone_wifi_charging_only"], false);
    assert_eq!(relay["is_fact"], false);

    // No mesh: unavailable, the floor token, edge's text, empty counts.
    let anon = &body["anonymous"];
    assert_eq!(anon["available"], false);
    assert_eq!(anon["refusal_token"], "onion_tier_unavailable_floor");
    assert_eq!(anon["text"], ANONYMOUS_UNAVAILABLE_TEXT);
    assert_eq!(anon["text"], "The mesh is not large enough for anonymous mode yet");
    assert_eq!(anon["relays_per_layer"], json!([]));
    assert_eq!(anon["min_relays_per_layer"], 3);
}

#[test]
fn file_1mb_ms_is_the_ceiling() {
    assert_eq!(setup_options::file_1mb_ms(1_000), Some(1_048_576));
    assert_eq!(setup_options::file_1mb_ms(3), Some(349_525_334)); // 349525333.33 → up
    assert_eq!(setup_options::file_1mb_ms(1_048_576), Some(1_000));
    assert_eq!(setup_options::file_1mb_ms(0), None);
}

#[tokio::test]
async fn a_phone_gets_two_default_positions_and_the_charging_rule() {
    let home = temp_home("phone");
    let r = options_router(&home, NodeClass::PhoneWifi, Some(([3, 4, 5], false))).await;
    let (st, body) = call(&r, "GET", "/v1/setup/options", None, LOOPBACK).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["shaping"]["node_class"], "phone_wifi");
    assert_eq!(
        body["shaping"]["default_position"],
        json!({"wifi": "off", "cellular": "off"})
    );
    assert_eq!(body["relay"]["phone_wifi_charging_only"], true);
    // The floor holds but liveness does not.
    assert_eq!(body["anonymous"]["refusal_token"], "onion_tier_unavailable_liveness");
    assert_eq!(body["anonymous"]["relays_per_layer"], json!([3, 4, 5]));
}

#[tokio::test]
async fn an_available_tier_has_no_refusal() {
    let home = temp_home("avail");
    let r = options_router(&home, NodeClass::Home, Some(([3, 3, 3], true))).await;
    let (_, body) = call(&r, "GET", "/v1/setup/options", None, LOOPBACK).await;
    assert_eq!(body["shaping"]["default_position"], "off");
    assert_eq!(body["anonymous"]["available"], true);
    assert_eq!(body["anonymous"]["refusal_token"], Value::Null);
    assert_eq!(body["anonymous"]["text"], Value::Null);
}

// ── POST /v1/setup/options ───────────────────────────────────────────────────

#[test]
fn refusals_fire_in_the_contracts_order() {
    use setup_options::{check, SetupChoices, ShapingChoice};
    use ciris_edge::mesh::shape::book::ShapingPosition;
    let all_wrong = SetupChoices {
        announce: true,
        shaping: ShapingChoice::One(ShapingPosition::Offering),
        relay: false,
        anonymous: true,
    };
    // (a) first, even with the tier down and on a seat.
    let r = check(&all_wrong, NodeClass::Server, true, None).unwrap_err();
    assert_eq!((r.status, r.reason_id, r.field), (StatusCode::CONFLICT, "setup_anonymous_requires_unannounced", "anonymous"));
    // (b) next: unannounced, tier down.
    let b = SetupChoices { announce: false, ..all_wrong };
    let r = check(&b, NodeClass::Server, true, Some(([1, 3, 3], true))).unwrap_err();
    assert_eq!((r.reason_id, r.field), ("onion_tier_unavailable_floor", "anonymous"));
    assert_eq!(r.text, ANONYMOUS_UNAVAILABLE_TEXT);
    assert_eq!(r.body()["relays_per_layer"], json!([1, 3, 3]));
    // (c) last: tier up, relay off on a seat.
    let r = check(&b, NodeClass::Server, true, Some(([3, 3, 3], true))).unwrap_err();
    assert_eq!((r.reason_id, r.field), ("setup_seat_must_relay", "relay"));
    // Not a seat: accepted.
    assert!(check(&b, NodeClass::Server, false, Some(([3, 3, 3], true))).is_ok());
}

#[tokio::test]
async fn post_refuses_in_order_and_applies_nothing() {
    let home = temp_home("post-refuse");
    let r = options_router(&home, NodeClass::Server, None).await;
    let kept = home.join(setup_options::OPTIONS_FILE);

    // (a)
    let (st, body) = call(
        &r,
        "POST",
        "/v1/setup/options",
        Some(json!({"announce": true, "shaping": "offering", "relay": true, "anonymous": true})),
        LOOPBACK,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({
            "reason_id": "setup_anonymous_requires_unannounced",
            "field": "anonymous",
            "text": "Anonymous mode needs an unannounced node",
        })
    );
    assert!(!kept.exists(), "nothing applied on a refusal");

    // (b) — no mesh: the floor, empty counts.
    let (st, body) = call(
        &r,
        "POST",
        "/v1/setup/options",
        Some(json!({"announce": false, "shaping": "off", "relay": true, "anonymous": true})),
        LOOPBACK,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({
            "reason_id": "onion_tier_unavailable_floor",
            "field": "anonymous",
            "text": "The mesh is not large enough for anonymous mode yet",
            "relays_per_layer": [],
        })
    );
    assert!(!kept.exists(), "nothing applied on a refusal");

    // A phone's per-network shape on a server is a bad request.
    let (st, body) = call(
        &r,
        "POST",
        "/v1/setup/options",
        Some(json!({"announce": true, "shaping": {"wifi": "off", "cellular": "off"}, "relay": true, "anonymous": false})),
        LOOPBACK,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["field"], "shaping");
    assert!(!kept.exists());

    // Before the claim POST is loopback-only.
    let (st, _) = call(
        &r,
        "POST",
        "/v1/setup/options",
        Some(json!({"announce": true, "shaping": "offering", "relay": true, "anonymous": false})),
        REMOTE,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(!kept.exists());
}

/// A "no" alone is enough, and the device itself can read that it was kept. A
/// stranger, who may read the presets before the claim, can't.
#[tokio::test]
async fn a_no_alone_is_kept_and_only_the_device_itself_is_told() {
    let home = temp_home("no-alone");
    let r = options_router(&home, NodeClass::Home, None).await;
    let (_, body) = call(&r, "GET", "/v1/setup/options", None, LOOPBACK).await;
    assert_eq!(body["announce"], json!({"default": true}), "nothing chosen yet");
    let (st, body) = call(&r, "POST", "/v1/setup/options", Some(json!({"announce": false})), LOOPBACK).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let c = setup_options::load(&home).expect("kept");
    assert!(!c.announce && c.relay && !c.anonymous);
    let (_, body) = call(&r, "GET", "/v1/setup/options", None, LOOPBACK).await;
    assert_eq!(body["announce"], json!({"default": true, "kept": false}));
    let (st, body) = call(&r, "GET", "/v1/setup/options", None, REMOTE).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["announce"], json!({"default": true}), "nobody else's business");
}

#[tokio::test]
async fn post_applies_and_the_mesh_reads_it() {
    let home = temp_home("post-apply");
    let r = options_router(&home, NodeClass::Server, None).await;
    let (st, body) = call(
        &r,
        "POST",
        "/v1/setup/options",
        Some(json!({"announce": false, "shaping": "shaped_only", "relay": false, "anonymous": false})),
        LOOPBACK,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "applied": {"announce": false, "shaping": "shaped_only", "relay": false, "anonymous": false},
            "effective": "next_start",
        })
    );
    let kept = setup_options::load(&home).expect("kept");
    assert!(!kept.announce && !kept.relay && !kept.anonymous);
    let policy = setup_options::shaping_policy(&kept, NodeClass::Server, true);
    assert!(policy.shaped_only, "shaped_only reaches edge's policy");
    assert!(!policy.relay_offering, "relay off reaches edge's policy");

    // A phone keeps two positions.
    let phone = temp_home("post-phone");
    let r = options_router(&phone, NodeClass::PhoneCellular, None).await;
    let (st, body) = call(
        &r,
        "POST",
        "/v1/setup/options",
        Some(json!({"announce": true, "shaping": {"wifi": "offering", "cellular": "off"}, "relay": true, "anonymous": false})),
        LOOPBACK,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["applied"]["shaping"], json!({"wifi": "offering", "cellular": "off"}));
    let kept = setup_options::load(&phone).expect("kept");
    assert_eq!(
        setup_options::position_token(kept.shaping.position_for(NodeClass::PhoneCellular)),
        "off"
    );
    assert_eq!(
        setup_options::position_token(kept.shaping.position_for(NodeClass::PhoneWifi)),
        "offering"
    );
}

/// CIRISServer#1059: `POST /v1/federation/announce` keeps `announce: true` in
/// the first-run choices (the mesh reads only that choice when it starts),
/// leaving the other choices as they were; a node with anonymous mode kept
/// is left alone and the announce refuses by the setup id.
#[test]
fn the_announce_keeps_the_choice_to_announce() {
    use setup_options::{keep_announce_in, AnnounceKept, SetupChoices};
    let home = temp_home("keep-announce");
    // No choice kept: the default announces already.
    assert_eq!(keep_announce_in(Some(home.as_path())), AnnounceKept::Already);
    assert!(setup_options::load(&home).is_none(), "nothing is written where nothing was kept");
    let unannounced: SetupChoices = serde_json::from_value(
        json!({"announce": false, "shaping": "shaped_only", "relay": false, "anonymous": false}),
    )
    .expect("choices");
    setup_options::save(&home, &unannounced).expect("kept");
    assert_eq!(keep_announce_in(Some(home.as_path())), AnnounceKept::Kept);
    let kept = setup_options::load(&home).expect("kept");
    assert!(kept.announce, "the next start is announced");
    assert!(!kept.relay && !kept.anonymous, "the other choices are as they were");
    assert_eq!(kept.shaping, unannounced.shaping, "the shaping choice is as it was");
    assert_eq!(keep_announce_in(Some(home.as_path())), AnnounceKept::Already, "a second announce changes nothing");
    // Anonymous mode kept: nothing changes.
    let anon = temp_home("keep-announce-anon");
    let anonymous: SetupChoices = serde_json::from_value(
        json!({"announce": false, "shaping": "shaped_only", "relay": true, "anonymous": true}),
    )
    .expect("choices");
    setup_options::save(&anon, &anonymous).expect("kept");
    assert_eq!(keep_announce_in(Some(anon.as_path())), AnnounceKept::Anonymous);
    assert!(!setup_options::load(&anon).expect("kept").announce);
    // No home known: said, not guessed.
    assert!(matches!(keep_announce_in(None), AnnounceKept::NotKept(_)));
}

// ── prior_mesh ───────────────────────────────────────────────────────────────

/// A 0.5 home: an edition-1 store (persist's V001 history row with its
/// shipped SQLite checksum), edge 45's state under data/edge, the MLS store,
/// and the node's keys under identity/.
fn fake_05_home(home: &Path) {
    let data = home.join("data");
    std::fs::create_dir_all(data.join("edge")).unwrap();
    std::fs::write(data.join("edge/edge_identity.rid"), [7u8; 64]).unwrap();
    std::fs::write(data.join("mls-state.kv"), b"mls").unwrap();
    let conn = rusqlite::Connection::open(data.join(prior_mesh::STORE_FILE)).unwrap();
    conn.execute_batch(
        "CREATE TABLE refinery_schema_history (version INTEGER PRIMARY KEY, name TEXT, applied_on TEXT, checksum TEXT);
         INSERT INTO refinery_schema_history VALUES (1, 'trace_events', '2026-01-01T00:00:00Z', '2252041362105431945');
         INSERT INTO refinery_schema_history VALUES (2, 'second', '2026-01-01T00:00:00Z', '1');
         CREATE TABLE trace_events (id INTEGER PRIMARY KEY, body TEXT);
         INSERT INTO trace_events (body) VALUES ('a 0.5 row');",
    )
    .unwrap();
    drop(conn);
    std::fs::create_dir_all(home.join("identity")).unwrap();
    std::fs::write(home.join("identity/ed25519.seed"), [9u8; 32]).unwrap();
    std::fs::write(home.join("operator.toml"), b"kept").unwrap();
}

async fn status(home: &Path) -> Value {
    let engine = engine().await;
    let node = engine.local_derived_key_id().await.expect("node id");
    let r = ciris_server::auth::bootstrap::router(
        engine,
        Default::default(),
        node,
        String::new(),
        Some("424242".into()),
        Some(home.join("claim_pin")),
    );
    let (st, body) = call(&r, "GET", "/v1/setup/status", None, LOOPBACK).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    body["data"].clone()
}

#[tokio::test]
async fn a_05_home_is_archived_and_reported_until_setup_completes() {
    let home = temp_home("prior");
    fake_05_home(&home);
    let data = home.join("data");
    assert_eq!(
        prior_mesh::store_is_edition_one(&data.join(prior_mesh::STORE_FILE)).await.unwrap(),
        Some(true),
        "persist's own finder calls the fake store edition 1"
    );
    let reset = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let out = prior_mesh::archive_earlier_mesh(&home, &data, reset).await.unwrap();
    let arch = home.join("archive/mesh-v1-20261130");
    assert_eq!(out, prior_mesh::ArchiveOutcome::Archived(arch.clone()));

    // Moved, not deleted; identity/ and the home's files untouched.
    assert!(arch.join("data").join(prior_mesh::STORE_FILE).exists());
    assert!(arch.join("data/edge/edge_identity.rid").exists());
    assert!(arch.join("data/mls-state.kv").exists());
    assert!(data.is_dir(), "data/ recreated");
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0, "data/ is empty");
    assert!(home.join("identity/ed25519.seed").exists(), "keys stay");
    assert!(home.join("operator.toml").exists());

    // A second start: nothing more to do.
    let again = prior_mesh::archive_earlier_mesh(&home, &data, reset).await.unwrap();
    assert_eq!(again, prior_mesh::ArchiveOutcome::Nothing);

    // GET /v1/setup/status carries it.
    let d = status(&home).await;
    assert_eq!(
        d["prior_mesh"],
        json!({"edition": 1, "reset_at": "2026-11-30T12:00:00Z", "archive_until": null})
    );

    // Setup completes (the claim is blocked by G0 on this pin, so the hook
    // the claim calls is called directly).
    let done = Utc.with_ymd_and_hms(2026, 12, 1, 9, 0, 0).unwrap();
    let st = prior_mesh::mark_setup_complete(&home, done).unwrap().unwrap();
    assert_eq!(st.archive_until, Some(Utc.with_ymd_and_hms(2026, 12, 31, 9, 0, 0).unwrap()));
    let d = status(&home).await;
    assert!(d.get("prior_mesh").is_none(), "omitted once setup completes: {d}");

    // The sweep keeps it before archive_until and deletes it after.
    let before = Utc.with_ymd_and_hms(2026, 12, 31, 8, 59, 59).unwrap();
    assert!(prior_mesh::sweep(&home, before).unwrap().is_empty());
    assert!(arch.exists());
    let after = Utc.with_ymd_and_hms(2026, 12, 31, 9, 0, 0).unwrap();
    assert_eq!(prior_mesh::sweep(&home, after).unwrap(), vec![arch.clone()]);
    assert!(!arch.exists());
    assert!(home.join("identity/ed25519.seed").exists(), "the sweep never touches keys");
}

#[tokio::test]
async fn a_crashed_move_resumes() {
    let home = temp_home("resume");
    fake_05_home(&home);
    let data = home.join("data");
    let reset = Utc.with_ymd_and_hms(2026, 11, 30, 0, 0, 0).unwrap();
    // The state was written, then the process died before the rename.
    let st = prior_mesh::PriorMeshState {
        edition: 1,
        reset_at: reset,
        archive_until: None,
        archive: "mesh-v1-20261130".into(),
        moved: false,
        swept_at: None,
    };
    std::fs::write(home.join(prior_mesh::STATE_FILE), serde_json::to_vec(&st).unwrap()).unwrap();
    // ...and part of data/ had already gone entry by entry.
    let dest = home.join("archive/mesh-v1-20261130/data");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::rename(data.join(prior_mesh::STORE_FILE), dest.join(prior_mesh::STORE_FILE)).unwrap();

    let out = prior_mesh::archive_earlier_mesh(&home, &data, reset).await.unwrap();
    assert!(matches!(out, prior_mesh::ArchiveOutcome::Archived(_)));
    assert!(dest.join(prior_mesh::STORE_FILE).exists());
    assert!(dest.join("edge/edge_identity.rid").exists());
    assert!(dest.join("mls-state.kv").exists());
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
    assert!(prior_mesh::read_state(&home).unwrap().unwrap().moved);
}

#[tokio::test]
async fn a_fresh_home_and_a_06_store_have_no_prior_mesh() {
    // Fresh: nothing on disk.
    let home = temp_home("fresh");
    let data = home.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let out = prior_mesh::archive_earlier_mesh(&home, &data, Utc::now()).await.unwrap();
    assert_eq!(out, prior_mesh::ArchiveOutcome::Nothing);
    assert!(!home.join("archive").exists());
    let d = status(&home).await;
    assert!(d.get("prior_mesh").is_none(), "{d}");

    // A 0.6 store (persist v62 made it) is never moved.
    let home6 = temp_home("v62");
    let data6 = home6.join("data");
    std::fs::create_dir_all(&data6).unwrap();
    let db = data6.join(prior_mesh::STORE_FILE);
    {
        use ciris_keyring::MlDsa65SoftwareSigner;
        use ed25519_dalek::SigningKey;
        let pqc = Arc::new(
            MlDsa65SoftwareSigner::from_seed_bytes(&[0x6D; 32], "v62-node-pqc".to_string()).unwrap(),
        );
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x6C; 32]),
            "v62-node".into(),
            Some(pqc),
            Some("v62-node-pqc".into()),
        ));
        let e = Engine::with_signer(signer, &format!("sqlite:///{}", db.display()))
            .await
            .expect("v62 store");
        drop(e);
    }
    assert_eq!(prior_mesh::store_is_edition_one(&db).await.unwrap(), Some(false));
    let out = prior_mesh::archive_earlier_mesh(&home6, &data6, Utc::now()).await.unwrap();
    assert_eq!(out, prior_mesh::ArchiveOutcome::Nothing);
    assert!(db.exists(), "a 0.6 store stays");
    assert!(!home6.join("archive").exists());
}
