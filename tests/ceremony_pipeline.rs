//! The pipeline-grant ceremony, rehearsed end to end (0.7.0; Eric's ceremony
//! of 2026-12-14): every row drafted by `/v1/ceremony/pipeline/*`, signed by
//! the same code `ciris-server ceremony sign-draft` runs, and kept through the
//! same routes, on the test genesis, with software keys standing in for two
//! accord holders and the owner. At the end the build registry drafts a
//! build for the pipeline (it is granted), and not for another project.
#![cfg(feature = "test-anchor")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_persist::federation::edition2::fixture_genesis::identity_ref_of;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_server::ceremony_sign::{draft_of, seed_signer, sign};
use ed25519_dalek::SigningKey;
use tower::ServiceExt;

const PROJECT: &str = "ciris-verify";

async fn call(app: &axum::Router, method: &str, path: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        // The ceremony routes are loopback only.
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 9))))
        .body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) })
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    let b = axum::body::to_bytes(resp.into_body(), 32 << 20).await.unwrap();
    (st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null))
}

/// POST a draft route, sign its draft as `who`, return the statement (hex).
async fn draft_and_sign(app: &axum::Router, path: &str, body: serde_json::Value, who: &Arc<LocalSigner>) -> String {
    let (st, v) = call(app, "POST", path, body).await;
    assert_eq!(st, StatusCode::OK, "{path}: {v}");
    let d = draft_of(&v).expect("a draft");
    hex::encode(sign(Arc::clone(who), &d).await.expect("signed"))
}

async fn keep(app: &axum::Router, statement: &str, door: &str) -> serde_json::Value {
    let (st, v) = call(app, "POST", "/v1/ceremony/pipeline/statements", serde_json::json!({ "statements": [statement], "door": door })).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let r = &v["results"][0];
    assert!(r.get("refused").is_none(), "door {door} refused: {r}");
    r.clone()
}

async fn iss(s: &Arc<LocalSigner>) -> String {
    ciris_server::rooms::Writer::of(Arc::clone(s)).await.expect("writer").iss().to_owned()
}

/// The agreed plan of a sitting that grants one pipeline for [`PROJECT`]
/// (CIRISServer#1051: every grant is drafted from it).
fn plan_for(pipeline: &str, scope: &str) -> serde_json::Value {
    serde_json::json!({ "name": "rehearsal", "scope": scope, "pipelines": [{ "pipeline": pipeline, "project": PROJECT }] })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ceremony_grants_a_pipeline_and_the_registry_drafts_its_build() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC1; 32]),
        "ceremony-node".into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0xC1; 32], "ceremony-node".to_string()).unwrap())),
        Some("ceremony-node".into()),
    ));
    let node = Arc::new(Engine::with_signer_test_genesis(node_signer, "sqlite::memory:").await.expect("node"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let app = ciris_server::ceremony_pipeline::router(Arc::clone(&node))
        .merge(ciris_server::registry_builds::router(Arc::clone(&node)));

    // The test genesis's holders: test_key(n) = ML-DSA seed [n;32], Ed25519 [n+100;32].
    let h1 = seed_signer(&[101; 32], &[1; 32]).await.unwrap();
    let h2 = seed_signer(&[102; 32], &[2; 32]).await.unwrap();
    assert_eq!(iss(&h1).await, identity_ref_of(1), "the CLI's seed signer is the fixture's holder 1");
    let (st, hv) = call(&app, "GET", "/v1/ceremony/pipeline/holders", serde_json::Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{hv}");
    assert!(hv["holders"].as_array().unwrap().iter().any(|h| h.as_str() == Some(identity_ref_of(2).as_str())), "{hv}");

    let owner = seed_signer(&[0xB2; 32], &[0xB3; 32]).await.unwrap();
    let pipeline = seed_signer(&[0x52; 32], &[0x51; 32]).await.unwrap();
    let (owner_iss, pipe_iss) = (iss(&owner).await, iss(&pipeline).await);
    let pubs = |s: &Arc<LocalSigner>| {
        let s = Arc::clone(s);
        async move {
            let k = ciris_persist::federation::edition2::produce::composite_public_key(&s).await.unwrap();
            let b = k.as_bytes().to_vec();
            let (ml, ed) = b.split_at(1952);
            (hex::encode(ed), hex::encode(ml))
        }
    };

    // 0. The owner's own key record (in production it is already held).
    let (ed, ml) = pubs(&owner).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml, "identity_type": "user" }), &owner).await;
    keep(&app, &rec, "put").await;

    // 1. The pipeline key's own record.
    let (ed, ml) = pubs(&pipeline).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml }), &pipeline).await;
    keep(&app, &rec, "put").await;

    // 2. The owner's binding at federation, then the pipeline key's voice.
    let binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft",
        serde_json::json!({ "pipeline": pipe_iss, "owner": owner_iss }), &owner).await;
    keep(&app, &binding, "owner_binding").await;
    let voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": binding, "voicer": pipe_iss }), &pipeline).await;
    let r = keep(&app, &voice, "voice").await;
    assert!(r["outcome"].as_str().unwrap_or("").contains("Seated"), "the binding seats with the key's voice: {r}");

    // Not granted yet: the registry refuses the pipeline's draft.
    let build = serde_json::json!({
        "kind": "build_manifest", "project": PROJECT, "version": "24.0.0", "target": "x86_64-unknown-linux-gnu",
        "manifest_hash": "ab".repeat(32), "manifest_size": 100, "pipeline_key_id": pipe_iss, "cites": [],
    });
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_ne!(st, StatusCode::OK, "no grant yet: {v}");

    // 3. The grant, holder 1 then holder 2's voice.
    let g1 = draft_and_sign(&app, "/v1/ceremony/pipeline/grant-draft",
        serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:attest"), "pipeline": pipe_iss, "holder": identity_ref_of(1) }), &h1).await;
    keep(&app, &g1, "put").await;
    let g2 = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": g1, "voicer": identity_ref_of(2) }), &h2).await;
    keep(&app, &g2, "put").await;
    let grant_row = RowId::of_statement(&hex::decode(&g1).unwrap()).unwrap().hex();

    // 4. The owner's acceptance.
    let acc = draft_and_sign(&app, "/v1/ceremony/pipeline/acceptance-draft",
        serde_json::json!({ "owner": owner_iss, "grant_row": grant_row }), &owner).await;
    keep(&app, &acc, "voice").await;

    // Granted: the registry drafts the pipeline's build for its project …
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_eq!(st, StatusCode::OK, "the granted pipeline's build is drafted: {v}");
    // Every signed row put again through its door (an operator carrying the
    // rows to a second node, or a retry): none is refused, and the pipeline
    // stays granted.
    for (st_hex, door) in [(&binding, "owner_binding"), (&voice, "voice"), (&g1, "put"), (&g2, "put"), (&acc, "voice")] {
        let r = keep(&app, st_hex, door).await;
        eprintln!("again through {door}: {r}");
    }
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_eq!(st, StatusCode::OK, "still granted after every row was put again: {v}");
    // IN-PROCESS PROBE (2026-12-20): the owner's acceptances did not travel
    // from the keeper node to the serve nodes while the grants and bindings
    // did. Edge offers a peer only the rows the store says it may receive, so
    // ask the store the same question for each row, for a serve node of the
    // genesis in force and for a key nobody knows.
    {
        use ciris_persist::ask::audience::may_receive;
        let dir = node.federation_directory();
        let f = ciris_persist::federation::edition2::genesis::genesis_in_force(dir.as_ref()).await.unwrap();
        let seat = f.head.as_ref().and_then(|h| h.seats.first()).map(|s| s.identity_ref.clone()).expect("a seat");
        let stranger = "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();
        let row = |h: &str| RowId::of_statement(&hex::decode(h).unwrap()).unwrap();
        use ciris_persist::ask::audience::MayReceive;
        for (name, r) in [("binding", row(&binding)), ("grant", row(&g1)), ("acceptance", row(&acc))] {
            for (who, peer) in [("seat", &seat), ("stranger", &stranger)] {
                let ans = may_receive(dir.as_ref(), &r, peer).await.expect("the audience read");
                eprintln!("may_receive {name} -> {who}: {ans:?}");
                // The acceptance read `Undecided` on persist 63.2.1, so it never
                // left the node it was signed on (CIRISPersist#1357, fixed in
                // 63.3.0): every row of the ceremony is offered to everyone.
                assert_eq!(ans, MayReceive::Yes, "{name} is not offered to {who}");
            }
        }
    }
    // … and not for another project.
    let mut other = build;
    other["project"] = serde_json::json!("ciris-agent");
    let (st, v) = call(&app, "POST", "/v1/builds/draft", other).await;
    assert_ne!(st, StatusCode::OK, "a grant for one project drafts no other: {v}");

    // A caller off the box is refused every ceremony route.
    let req = Request::builder().method("GET").uri("/v1/ceremony/pipeline/holders")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([203, 0, 113, 9], 9))))
        .body(Body::empty()).unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
}

/// **A grant issued before the trust root moved still confers after it**
/// (2026-12-20, asked by the Constitution session): the four pipeline grants
/// name v1 in `refs.head`, and v2, signed by the same holders, was imported
/// afterwards. On persist 63.2.1 a node that holds both still reads the
/// predecessor as the bundle in force for itself; the release that counts
/// the successor must not change the answer silently.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_naming_the_predecessor_still_confers_once_a_successor_is_held() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC1; 32]),
        "ceremony-node".into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0xC1; 32], "ceremony-node".to_string()).unwrap())),
        Some("ceremony-node".into()),
    ));
    let node = Arc::new(Engine::with_signer_test_genesis(node_signer, "sqlite::memory:").await.expect("node"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let app = ciris_server::ceremony_pipeline::router(Arc::clone(&node))
        .merge(ciris_server::registry_builds::router(Arc::clone(&node)));

    // The test genesis's holders: test_key(n) = ML-DSA seed [n;32], Ed25519 [n+100;32].
    let h1 = seed_signer(&[101; 32], &[1; 32]).await.unwrap();
    let h2 = seed_signer(&[102; 32], &[2; 32]).await.unwrap();
    assert_eq!(iss(&h1).await, identity_ref_of(1), "the CLI's seed signer is the fixture's holder 1");
    let (st, hv) = call(&app, "GET", "/v1/ceremony/pipeline/holders", serde_json::Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{hv}");
    assert!(hv["holders"].as_array().unwrap().iter().any(|h| h.as_str() == Some(identity_ref_of(2).as_str())), "{hv}");

    let owner = seed_signer(&[0xB2; 32], &[0xB3; 32]).await.unwrap();
    let pipeline = seed_signer(&[0x52; 32], &[0x51; 32]).await.unwrap();
    let (owner_iss, pipe_iss) = (iss(&owner).await, iss(&pipeline).await);
    let pubs = |s: &Arc<LocalSigner>| {
        let s = Arc::clone(s);
        async move {
            let k = ciris_persist::federation::edition2::produce::composite_public_key(&s).await.unwrap();
            let b = k.as_bytes().to_vec();
            let (ml, ed) = b.split_at(1952);
            (hex::encode(ed), hex::encode(ml))
        }
    };

    // 0. The owner's own key record (in production it is already held).
    let (ed, ml) = pubs(&owner).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml, "identity_type": "user" }), &owner).await;
    keep(&app, &rec, "put").await;

    // 1. The pipeline key's own record.
    let (ed, ml) = pubs(&pipeline).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml }), &pipeline).await;
    keep(&app, &rec, "put").await;

    // 2. The owner's binding at federation, then the pipeline key's voice.
    let binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft",
        serde_json::json!({ "pipeline": pipe_iss, "owner": owner_iss }), &owner).await;
    keep(&app, &binding, "owner_binding").await;
    let voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": binding, "voicer": pipe_iss }), &pipeline).await;
    let r = keep(&app, &voice, "voice").await;
    assert!(r["outcome"].as_str().unwrap_or("").contains("Seated"), "the binding seats with the key's voice: {r}");

    // Not granted yet: the registry refuses the pipeline's draft.
    let build = serde_json::json!({
        "kind": "build_manifest", "project": PROJECT, "version": "24.0.0", "target": "x86_64-unknown-linux-gnu",
        "manifest_hash": "ab".repeat(32), "manifest_size": 100, "pipeline_key_id": pipe_iss, "cites": [],
    });
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_ne!(st, StatusCode::OK, "no grant yet: {v}");

    // 3. The grant, holder 1 then holder 2's voice.
    let g1 = draft_and_sign(&app, "/v1/ceremony/pipeline/grant-draft",
        serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:attest"), "pipeline": pipe_iss, "holder": identity_ref_of(1) }), &h1).await;
    keep(&app, &g1, "put").await;
    let g2 = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": g1, "voicer": identity_ref_of(2) }), &h2).await;
    keep(&app, &g2, "put").await;
    let grant_row = RowId::of_statement(&hex::decode(&g1).unwrap()).unwrap().hex();

    // 4. The owner's acceptance.
    let acc = draft_and_sign(&app, "/v1/ceremony/pipeline/acceptance-draft",
        serde_json::json!({ "owner": owner_iss, "grant_row": grant_row }), &owner).await;
    keep(&app, &acc, "voice").await;

    // Granted: the registry drafts the pipeline's build for its project …
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_eq!(st, StatusCode::OK, "the granted pipeline's build is drafted: {v}");
    // The trust root moves: a successor that seats one more server, voiced by
    // the same two holders (2026-12-20: v2 added registry-us and registry-eu
    // after the four pipeline grants were issued naming v1).
    use ciris_persist::ceremony::{bundle_voice_draft, BindTransport, Hint};
    use ciris_persist::federation::edition2::genesis;
    use ciris_server::ceremony_seat::{seat_bundle_terms, NewSeat};
    let seat_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC2; 32]),
        "new-seat".into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0xC2; 32], "new-seat".to_string()).unwrap())),
        Some("new-seat".into()),
    ));
    let seat = Arc::new(Engine::with_signer_test_genesis(seat_signer, "sqlite::memory:").await.expect("seat"));
    let seat_key = ciris_persist::federation::edition2::produce::composite_public_key(seat.composite_signer("t").unwrap()).await.unwrap();
    let bytes = |n: usize, k: u8| (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(k)).collect::<Vec<u8>>();
    let transport = BindTransport {
        reticulum_x25519_pubkey: bytes(32, 9),
        reticulum_ed25519_pubkey: bytes(32, 10),
        app_name: "ciris".into(),
        aspects: vec!["node".into()],
        transit_xwing_pubkey: Some(bytes(1216, 11)),
        onion_hop_xwing_pubkey: Some(bytes(1216, 12)),
    };
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let rows = ciris_server::ceremony_pipeline::seat_rows(
        &seat, &seat_key, transport, vec![Hint::Tcp { host: "us.example.org".into(), port: 4242 }], now, now + 300 * 24 * 3600 * 1000,
    )
    .await
    .unwrap_or_else(|_| panic!("seat rows"));
    let h = |k: &str| hex::decode(rows[k]["statement"].as_str().unwrap()).unwrap();
    let id = |k: &str| <[u8; 32]>::try_from(hex::decode(rows[k]["row_id"].as_str().unwrap()).unwrap()).unwrap();
    let dir = node.federation_directory();
    let head = genesis::genesis_in_force(dir.as_ref()).await.unwrap().head.expect("a head");
    let terms = seat_bundle_terms(
        &head,
        &[NewSeat { identity_ref: rows["seat"].as_str().unwrap().to_owned(), record: id("record"), binding: id("binding") }],
        now + 1,
    )
    .unwrap();
    let mut statements = vec![h("record"), h("binding")];
    for holder in [&h1, &h2] {
        let k = ciris_persist::federation::edition2::produce::composite_public_key(holder).await.unwrap();
        statements.push(sign(Arc::clone(holder), &bundle_voice_draft(&k, &terms)).await.unwrap());
    }
    genesis::put_genesis_bundle(dir.as_ref(), &statements, None).await.expect("the successor is admitted");
    let new_head = genesis::genesis_in_force(dir.as_ref()).await.unwrap().head.expect("one head");
    assert_ne!(new_head.object_id, head.object_id, "the head moved to the successor");
    let named = hex::decode(hv["bundle"].as_str().unwrap()).unwrap();
    assert_eq!(named, head.object_id.to_vec(), "the grant names the predecessor");

    // The grant names the predecessor, the holders are unchanged, and the
    // pipeline's build is still drafted. A persist release that counts the
    // successor must keep this, or say so by name.
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_eq!(st, StatusCode::OK, "a grant naming the predecessor still confers once the successor is held: {v}");
}

/// **The narrower grant** (2026-12-20, asked before the holders signed): a
/// pipeline grant whose scope is `infra:attest:provenance:build_manifest`
/// (the one CC 3.1.2.1 says a ceremony SHOULD issue), under an owner binding
/// that states bare `infra:attest`. It SHOULD be read by the registry: the
/// pipeline's build manifest drafted for its project and for no other. On
/// persist 63.2.1 it is not: the grant is admitted, voiced and accepted, and
/// `key_confers` answers `grant_count_short` (CIRISPersist#1356). The holders
/// therefore issued the bare scope on 2026-12-20. Persist 63.3.0 counts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_of_the_build_manifest_sub_scope_under_a_bare_binding_drafts_a_build() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC1; 32]),
        "ceremony-node".into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0xC1; 32], "ceremony-node".to_string()).unwrap())),
        Some("ceremony-node".into()),
    ));
    let node = Arc::new(Engine::with_signer_test_genesis(node_signer, "sqlite::memory:").await.expect("node"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let app = ciris_server::ceremony_pipeline::router(Arc::clone(&node))
        .merge(ciris_server::registry_builds::router(Arc::clone(&node)));

    // The test genesis's holders: test_key(n) = ML-DSA seed [n;32], Ed25519 [n+100;32].
    let h1 = seed_signer(&[101; 32], &[1; 32]).await.unwrap();
    let h2 = seed_signer(&[102; 32], &[2; 32]).await.unwrap();
    assert_eq!(iss(&h1).await, identity_ref_of(1), "the CLI's seed signer is the fixture's holder 1");
    let (st, hv) = call(&app, "GET", "/v1/ceremony/pipeline/holders", serde_json::Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{hv}");
    assert!(hv["holders"].as_array().unwrap().iter().any(|h| h.as_str() == Some(identity_ref_of(2).as_str())), "{hv}");

    let owner = seed_signer(&[0xB2; 32], &[0xB3; 32]).await.unwrap();
    let pipeline = seed_signer(&[0x52; 32], &[0x51; 32]).await.unwrap();
    let (owner_iss, pipe_iss) = (iss(&owner).await, iss(&pipeline).await);
    let pubs = |s: &Arc<LocalSigner>| {
        let s = Arc::clone(s);
        async move {
            let k = ciris_persist::federation::edition2::produce::composite_public_key(&s).await.unwrap();
            let b = k.as_bytes().to_vec();
            let (ml, ed) = b.split_at(1952);
            (hex::encode(ed), hex::encode(ml))
        }
    };

    // 0. The owner's own key record (in production it is already held).
    let (ed, ml) = pubs(&owner).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml, "identity_type": "user" }), &owner).await;
    keep(&app, &rec, "put").await;

    // 1. The pipeline key's own record.
    let (ed, ml) = pubs(&pipeline).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml }), &pipeline).await;
    keep(&app, &rec, "put").await;

    // 2. The owner's binding at federation, then the pipeline key's voice.
    let binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft",
        serde_json::json!({ "pipeline": pipe_iss, "owner": owner_iss }), &owner).await;
    keep(&app, &binding, "owner_binding").await;
    let voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": binding, "voicer": pipe_iss }), &pipeline).await;
    let r = keep(&app, &voice, "voice").await;
    assert!(r["outcome"].as_str().unwrap_or("").contains("Seated"), "the binding seats with the key's voice: {r}");

    // Not granted yet: the registry refuses the pipeline's draft.
    let build = serde_json::json!({
        "kind": "build_manifest", "project": PROJECT, "version": "24.0.0", "target": "x86_64-unknown-linux-gnu",
        "manifest_hash": "ab".repeat(32), "manifest_size": 100, "pipeline_key_id": pipe_iss, "cites": [],
    });
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_ne!(st, StatusCode::OK, "no grant yet: {v}");

    // 3. The grant, holder 1 then holder 2's voice.
    // The narrower grant CC 3.1.2.1 says a ceremony SHOULD issue, drafted
    // with persist's producer (the 0.7.4 route drafts only bare infra:attest).
    // The owner's binding above stays bare, as the real bindings are.
    let head: [u8; 32] = hex::decode(hv["bundle"].as_str().expect("bundle")).unwrap().try_into().unwrap();
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&identity_ref_of(1)).expect("holder pen");
    let d = ciris_persist::ask::produce::pipeline_grant(
        &pen, &pipe_iss, &["infra:attest:provenance:build_manifest"], &[PROJECT], &head,
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    ).expect("the narrower grant draft");
    let g1 = hex::encode(sign(Arc::clone(&h1), &d).await.expect("signed"));
    keep(&app, &g1, "put").await;
    let g2 = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": g1, "voicer": identity_ref_of(2) }), &h2).await;
    keep(&app, &g2, "put").await;
    let grant_row = RowId::of_statement(&hex::decode(&g1).unwrap()).unwrap().hex();

    // 4. The owner's acceptance.
    let acc = draft_and_sign(&app, "/v1/ceremony/pipeline/acceptance-draft",
        serde_json::json!({ "owner": owner_iss, "grant_row": grant_row }), &owner).await;
    keep(&app, &acc, "voice").await;

    // Granted: the registry drafts the pipeline's build for its project …
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_eq!(st, StatusCode::OK, "the granted pipeline's build is drafted: {v}");
    // … and not for another project.
    let mut other = build;
    other["project"] = serde_json::json!("ciris-agent");
    let (st, v) = call(&app, "POST", "/v1/builds/draft", other).await;
    assert_ne!(st, StatusCode::OK, "a grant for one project drafts no other: {v}");

    // A caller off the box is refused every ceremony route.
    let req = Request::builder().method("GET").uri("/v1/ceremony/pipeline/holders")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([203, 0, 113, 9], 9))))
        .body(Body::empty()).unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
}

/// The control for the test above: the same path with the bare scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_a_bare_grant_drafted_with_the_producer_drafts_a_build() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC1; 32]),
        "ceremony-node".into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0xC1; 32], "ceremony-node".to_string()).unwrap())),
        Some("ceremony-node".into()),
    ));
    let node = Arc::new(Engine::with_signer_test_genesis(node_signer, "sqlite::memory:").await.expect("node"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let app = ciris_server::ceremony_pipeline::router(Arc::clone(&node))
        .merge(ciris_server::registry_builds::router(Arc::clone(&node)));

    // The test genesis's holders: test_key(n) = ML-DSA seed [n;32], Ed25519 [n+100;32].
    let h1 = seed_signer(&[101; 32], &[1; 32]).await.unwrap();
    let h2 = seed_signer(&[102; 32], &[2; 32]).await.unwrap();
    assert_eq!(iss(&h1).await, identity_ref_of(1), "the CLI's seed signer is the fixture's holder 1");
    let (st, hv) = call(&app, "GET", "/v1/ceremony/pipeline/holders", serde_json::Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{hv}");
    assert!(hv["holders"].as_array().unwrap().iter().any(|h| h.as_str() == Some(identity_ref_of(2).as_str())), "{hv}");

    let owner = seed_signer(&[0xB2; 32], &[0xB3; 32]).await.unwrap();
    let pipeline = seed_signer(&[0x52; 32], &[0x51; 32]).await.unwrap();
    let (owner_iss, pipe_iss) = (iss(&owner).await, iss(&pipeline).await);
    let pubs = |s: &Arc<LocalSigner>| {
        let s = Arc::clone(s);
        async move {
            let k = ciris_persist::federation::edition2::produce::composite_public_key(&s).await.unwrap();
            let b = k.as_bytes().to_vec();
            let (ml, ed) = b.split_at(1952);
            (hex::encode(ed), hex::encode(ml))
        }
    };

    // 0. The owner's own key record (in production it is already held).
    let (ed, ml) = pubs(&owner).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml, "identity_type": "user" }), &owner).await;
    keep(&app, &rec, "put").await;

    // 1. The pipeline key's own record.
    let (ed, ml) = pubs(&pipeline).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml }), &pipeline).await;
    keep(&app, &rec, "put").await;

    // 2. The owner's binding at federation, then the pipeline key's voice.
    let binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft",
        serde_json::json!({ "pipeline": pipe_iss, "owner": owner_iss }), &owner).await;
    keep(&app, &binding, "owner_binding").await;
    let voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": binding, "voicer": pipe_iss }), &pipeline).await;
    let r = keep(&app, &voice, "voice").await;
    assert!(r["outcome"].as_str().unwrap_or("").contains("Seated"), "the binding seats with the key's voice: {r}");

    // Not granted yet: the registry refuses the pipeline's draft.
    let build = serde_json::json!({
        "kind": "build_manifest", "project": PROJECT, "version": "24.0.0", "target": "x86_64-unknown-linux-gnu",
        "manifest_hash": "ab".repeat(32), "manifest_size": 100, "pipeline_key_id": pipe_iss, "cites": [],
    });
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_ne!(st, StatusCode::OK, "no grant yet: {v}");

    // 3. The grant, holder 1 then holder 2's voice.
    // The narrower grant CC 3.1.2.1 says a ceremony SHOULD issue, drafted
    // with persist's producer (the 0.7.4 route drafts only bare infra:attest).
    // The owner's binding above stays bare, as the real bindings are.
    let head: [u8; 32] = hex::decode(hv["bundle"].as_str().expect("bundle")).unwrap().try_into().unwrap();
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&identity_ref_of(1)).expect("holder pen");
    let d = ciris_persist::ask::produce::pipeline_grant(
        &pen, &pipe_iss, &["infra:attest"], &[PROJECT], &head,
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    ).expect("the narrower grant draft");
    let g1 = hex::encode(sign(Arc::clone(&h1), &d).await.expect("signed"));
    keep(&app, &g1, "put").await;
    let g2 = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": g1, "voicer": identity_ref_of(2) }), &h2).await;
    keep(&app, &g2, "put").await;
    let grant_row = RowId::of_statement(&hex::decode(&g1).unwrap()).unwrap().hex();

    // 4. The owner's acceptance.
    let acc = draft_and_sign(&app, "/v1/ceremony/pipeline/acceptance-draft",
        serde_json::json!({ "owner": owner_iss, "grant_row": grant_row }), &owner).await;
    keep(&app, &acc, "voice").await;

    // Granted: the registry drafts the pipeline's build for its project …
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_eq!(st, StatusCode::OK, "the granted pipeline's build is drafted: {v}");
    // … and not for another project.
    let mut other = build;
    other["project"] = serde_json::json!("ciris-agent");
    let (st, v) = call(&app, "POST", "/v1/builds/draft", other).await;
    assert_ne!(st, StatusCode::OK, "a grant for one project drafts no other: {v}");

    // A caller off the box is refused every ceremony route.
    let req = Request::builder().method("GET").uri("/v1/ceremony/pipeline/holders")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([203, 0, 113, 9], 9))))
        .body(Body::empty()).unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
}

/// A ceremony node on the test genesis with its own key record, its routes,
/// and the build registry beside them; its signer is kept so it can voice
/// its own owner binding.
async fn ceremony_node() -> (Arc<Engine>, Arc<LocalSigner>, axum::Router) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node_signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xC1; 32]),
        "ceremony-node".into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0xC1; 32], "ceremony-node".to_string()).unwrap())),
        Some("ceremony-node".into()),
    ));
    let node = Arc::new(Engine::with_signer_test_genesis(Arc::clone(&node_signer), "sqlite::memory:").await.expect("node"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let app = ciris_server::ceremony_pipeline::router(Arc::clone(&node))
        .merge(ciris_server::registry_builds::router(Arc::clone(&node)));
    (node, node_signer, app)
}

/// **A grant is drafted from the agreed plan, and from nothing else**
/// (0.7.7, CIRISServer#1051, #1045 "the grant-draft route taking the scope
/// from the plan"): no plan, a pipeline or project the plan does not name, a
/// scope outside the pipeline scopes, a plan naming another bundle or keeper,
/// and a signer who is no holder are each refused by name; the draft that
/// is answered shows the plan's value beside the draft's for every member,
/// and the narrower scope comes from the plan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_is_drafted_from_the_plan_and_nothing_else() {
    let (_node, _signer, app) = ceremony_node().await;
    let pipeline = seed_signer(&[0x52; 32], &[0x51; 32]).await.unwrap();
    let pipe_iss = iss(&pipeline).await;
    let (st, hv) = call(&app, "GET", "/v1/ceremony/pipeline/holders", serde_json::Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{hv}");
    let bundle = hv["bundle"].as_str().expect("the bundle in force").to_owned();
    let grant = |body: serde_json::Value| {
        let app = app.clone();
        async move { call(&app, "POST", "/v1/ceremony/pipeline/grant-draft", body).await }
    };
    let refused = |v: &serde_json::Value| v["reason_id"].as_str().unwrap_or_default().to_owned();

    // No plan: refused.
    let (st, v) = grant(serde_json::json!({ "pipeline": pipe_iss, "project": PROJECT, "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::BAD_REQUEST, "ceremony.no_plan".to_owned()), "{v}");
    // A pipeline the plan does not name.
    let stranger = seed_signer(&[0x62; 32], &[0x61; 32]).await.unwrap();
    let (st, v) = grant(serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:attest"), "pipeline": iss(&stranger).await, "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::CONFLICT, "ceremony.not_in_plan".to_owned()), "{v}");
    // Another project than the plan's.
    let (st, v) = grant(serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:attest"), "pipeline": pipe_iss, "project": "ciris-agent", "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::CONFLICT, "ceremony.not_in_plan".to_owned()), "{v}");
    // Another scope than the plan's, and a scope that is no pipeline scope.
    let (st, v) = grant(serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:attest"), "pipeline": pipe_iss, "scope": "infra:attest:provenance:build_manifest", "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::CONFLICT, "ceremony.not_in_plan".to_owned()), "{v}");
    let (st, v) = grant(serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:*"), "pipeline": pipe_iss, "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::BAD_REQUEST, "ceremony.scope_not_pipeline".to_owned()), "{v}");
    // A plan that names another bundle than the one in force.
    let mut other_bundle = plan_for(&pipe_iss, "infra:attest");
    other_bundle["bundle"] = serde_json::json!("00".repeat(32));
    let (st, v) = grant(serde_json::json!({ "plan": other_bundle, "pipeline": pipe_iss, "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::CONFLICT, "ceremony.plan_not_this_node".to_owned()), "{v}");
    // A plan whose rows are kept on another node.
    let mut other_keeper = plan_for(&pipe_iss, "infra:attest");
    other_keeper["keeper"] = serde_json::json!(identity_ref_of(3));
    let (st, v) = grant(serde_json::json!({ "plan": other_keeper, "pipeline": pipe_iss, "holder": identity_ref_of(1) })).await;
    assert_eq!((st, refused(&v)), (StatusCode::CONFLICT, "ceremony.plan_not_this_node".to_owned()), "{v}");
    // A signer who is no holder.
    let (st, v) = grant(serde_json::json!({ "plan": plan_for(&pipe_iss, "infra:attest"), "pipeline": pipe_iss, "holder": pipe_iss })).await;
    assert_eq!((st, refused(&v)), (StatusCode::CONFLICT, "ceremony.not_a_holder".to_owned()), "{v}");

    // The plan's own terms: drafted, every member the plan's, the plan's
    // bundle named when it states one.
    let mut plan = plan_for(&pipe_iss, "infra:attest:provenance:build_manifest");
    plan["bundle"] = serde_json::json!(bundle);
    let (st, v) = grant(serde_json::json!({ "plan": plan, "pipeline": pipe_iss, "holder": identity_ref_of(1) })).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["plan_digest"].as_str().map(str::len), Some(64), "{v}");
    let rows = v["plan_check"].as_array().expect("plan_check");
    assert_eq!(rows.len(), 4, "{v}");
    for r in rows {
        assert_eq!(r["same"], true, "{r}");
    }
    let scope = rows.iter().find(|r| r["member"] == "scope").unwrap();
    assert_eq!(scope["draft"], serde_json::json!(["infra:attest:provenance:build_manifest"]), "the scope is the plan's: {scope}");
    // The draft is the holder's to sign.
    let h1 = seed_signer(&[101; 32], &[1; 32]).await.unwrap();
    let statement = sign(h1, &draft_of(&v).unwrap()).await.expect("holder 1 signs");
    assert!(RowId::of_statement(&statement).is_some());
}

/// **The rehearsal of a pipeline grant, start to "granted"** (0.7.7,
/// CIRISServer#1045, #1051): the same steps as the sitting with software
/// seeds as the only difference. The ceremony node is owned by the owner;
/// the pipeline key is bound to the owner and voices the binding; two of the
/// three holders voice the grant drafted from the plan, and `grant-status`
/// counts them; the grant then waits for the owner's acceptance, which the
/// node lists as an OWNER REQUEST (CSD-131) rather than leaving to a
/// runbook; the owner's device signs it (`owner_requests::sign`, the owner's
/// pen) and the node applies it (`owner_requests::apply`); the pipeline is
/// granted and the build registry drafts its build.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rehearsal_grants_a_pipeline_and_the_acceptance_arrives_as_an_owner_request() {
    use ciris_server::owner_requests::{self, KIND_GRANT_ACCEPTANCE};
    let (node, node_signer, app) = ceremony_node().await;
    let h1 = seed_signer(&[101; 32], &[1; 32]).await.unwrap();
    let h2 = seed_signer(&[102; 32], &[2; 32]).await.unwrap();
    let owner = seed_signer(&[0xB2; 32], &[0xB3; 32]).await.unwrap();
    let pipeline = seed_signer(&[0x52; 32], &[0x51; 32]).await.unwrap();
    let (owner_iss, pipe_iss, node_iss) = (iss(&owner).await, iss(&pipeline).await, iss(&node_signer).await);
    let pubs = |s: &Arc<LocalSigner>| {
        let s = Arc::clone(s);
        async move {
            let k = ciris_persist::federation::edition2::produce::composite_public_key(&s).await.unwrap();
            let b = k.as_bytes().to_vec();
            let (ml, ed) = b.split_at(1952);
            (hex::encode(ed), hex::encode(ml))
        }
    };
    let plan = plan_for(&pipe_iss, "infra:attest:provenance:build_manifest");

    // The owner's own key record, then the owner's binding of this node with
    // the node's voice: the node is the owner's.
    let (ed, ml) = pubs(&owner).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml, "identity_type": "user" }), &owner).await;
    keep(&app, &rec, "put").await;
    let node_binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft",
        serde_json::json!({ "pipeline": node_iss, "owner": owner_iss }), &owner).await;
    keep(&app, &node_binding, "owner_binding").await;
    let node_voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": node_binding, "voicer": node_iss }), &node_signer).await;
    keep(&app, &node_voice, "voice").await;

    // The pipeline key: its record, the owner's binding, its own voice.
    let (ed, ml) = pubs(&pipeline).await;
    let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft",
        serde_json::json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml }), &pipeline).await;
    keep(&app, &rec, "put").await;
    let binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft",
        serde_json::json!({ "pipeline": pipe_iss, "owner": owner_iss }), &owner).await;
    keep(&app, &binding, "owner_binding").await;
    let voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": binding, "voicer": pipe_iss }), &pipeline).await;
    let r = keep(&app, &voice, "voice").await;
    assert!(r["outcome"].as_str().unwrap_or("").contains("Seated"), "the binding seats with the key's voice: {r}");

    // The grant from the plan: holder 1, then the count.
    let g1 = draft_and_sign(&app, "/v1/ceremony/pipeline/grant-draft",
        serde_json::json!({ "plan": plan, "pipeline": pipe_iss, "holder": identity_ref_of(1) }), &h1).await;
    keep(&app, &g1, "put").await;
    let grant_row = RowId::of_statement(&hex::decode(&g1).unwrap()).unwrap().hex();
    let (st, s1) = call(&app, "POST", "/v1/ceremony/pipeline/grant-status", serde_json::json!({ "grant_row": grant_row })).await;
    assert_eq!(st, StatusCode::OK, "{s1}");
    assert_eq!(s1["state"], "short", "one voice of two: {s1}");
    assert_eq!(s1["voices_needed"], 2, "{s1}");
    assert_eq!(s1["voices_held"], serde_json::json!([identity_ref_of(1)]), "{s1}");
    let g2 = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft",
        serde_json::json!({ "statement": g1, "voicer": identity_ref_of(2) }), &h2).await;
    keep(&app, &g2, "put").await;
    let (_, s2) = call(&app, "POST", "/v1/ceremony/pipeline/grant-status", serde_json::json!({ "grant_row": grant_row })).await;
    assert_eq!(s2["state"], "awaiting_acceptance", "the count is met; the owner has not accepted: {s2}");
    assert!(s2["scope"].as_str().is_some_and(|d| d.starts_with("infra:attest")), "{s2}");

    // Not granted yet.
    let build = serde_json::json!({
        "kind": "build_manifest", "project": PROJECT, "version": "24.0.0", "target": "x86_64-unknown-linux-gnu",
        "manifest_hash": "ab".repeat(32), "manifest_size": 100, "pipeline_key_id": pipe_iss, "cites": [],
    });
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build.clone()).await;
    assert_ne!(st, StatusCode::OK, "not accepted yet: {v}");

    // The node asks its owner.
    let waiting = owner_requests::grants_awaiting_acceptance(&node, &owner_iss).await.expect("the grants waiting");
    assert_eq!(waiting.iter().map(|w| w.grant_row.as_str()).collect::<Vec<_>>(), vec![grant_row.as_str()], "{waiting:?}");
    let asked: Vec<_> = owner_requests::pending(&node)
        .await
        .expect("what the node needs its owner to sign")
        .into_iter()
        .filter(|r| r.kind == KIND_GRANT_ACCEPTANCE)
        .collect();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].grant_row.as_deref(), Some(grant_row.as_str()));
    assert_eq!(asked[0].subject_key_id.as_deref(), Some(pipe_iss.as_str()));
    assert_eq!(asked[0].owner_key_id, owner_iss);
    assert_eq!(asked[0].projects, vec![PROJECT.to_owned()]);
    // Nobody else is asked: the grant is not listed for another person.
    assert!(owner_requests::grants_awaiting_acceptance(&node, &identity_ref_of(3)).await.unwrap().is_empty());

    // The owner's device signs it with the owner's pen, and the node applies it.
    let signed = owner_requests::sign(&node, &owner, &node_iss, &asked).await.expect("signed on the owner's device");
    assert!(signed.refused.is_empty(), "{:?}", signed.refused);
    assert_eq!(signed.statements.len(), 1);
    let applied = owner_requests::apply(&node, ciris_server::gone::persist::prelude::HybridPolicy, &signed)
        .await
        .unwrap_or_else(|e| panic!("applied: {e:?}"));
    assert!(applied.outcomes.iter().all(|o| o.outcome == "applied"), "{:?}", applied.outcomes);

    // Granted.
    let (_, s3) = call(&app, "POST", "/v1/ceremony/pipeline/grant-status", serde_json::json!({ "grant_row": grant_row })).await;
    assert_eq!(s3["state"], "granted", "{s3}");
    assert!(owner_requests::grants_awaiting_acceptance(&node, &owner_iss).await.unwrap().is_empty(), "the request is gone once the acceptance is held");
    let (st, v) = call(&app, "POST", "/v1/builds/draft", build).await;
    assert_eq!(st, StatusCode::OK, "the granted pipeline's build is drafted: {v}");

    // A bundle whose acceptance is signed by anyone but the owner is refused.
    let mut forged = signed.clone();
    forged.statements[0].statement = g2.clone();
    let applied = owner_requests::apply(&node, ciris_server::gone::persist::prelude::HybridPolicy, &forged).await.expect("judged per row");
    assert!(applied.outcomes.iter().all(|o| o.outcome == "refused"), "{:?}", applied.outcomes);
}
