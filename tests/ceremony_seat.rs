//! A later genesis bundle that seats a new serve node, end to end on the test
//! genesis (0.7.0; the one ceremony after the deploy adds canonical-2 and
//! canonical-3 this way): the seat signs its own record and binding
//! (`ceremony_pipeline::seat_rows`, the seat-drafts route's builder), the
//! successor's terms are built over the head (`ceremony_seat`), two of the
//! three holders voice it, and the import seats the node.

#![cfg(feature = "test-anchor")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_persist::ceremony::{bundle_object_id, bundle_voice_draft, BindTransport, Hint};
use ciris_persist::federation::edition2::genesis;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_server::ceremony_seat::{seat_bundle_terms, NewSeat};
use ciris_server::ceremony_sign::{seed_signer, sign};
use ed25519_dalek::SigningKey;
use tower::ServiceExt;

fn signer(seed: u8, name: &str) -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        name.into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], name.to_string()).unwrap())),
        Some(name.into()),
    ))
}

fn transport(seed: u8) -> BindTransport {
    let bytes = |n: usize, k: u8| (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(k)).collect::<Vec<u8>>();
    BindTransport {
        reticulum_x25519_pubkey: bytes(32, seed),
        reticulum_ed25519_pubkey: bytes(32, seed.wrapping_add(1)),
        app_name: "ciris".into(),
        aspects: vec!["node".into()],
        transit_xwing_pubkey: Some(bytes(1216, seed.wrapping_add(2))),
        onion_hop_xwing_pubkey: Some(bytes(1216, seed.wrapping_add(3))),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_bundle_seats_a_new_serve_node() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der());
    let node = Arc::new(Engine::with_signer_test_genesis(signer(0xC1, "canonical"), "sqlite::memory:").await.expect("node"));
    let seat = Arc::new(Engine::with_signer_test_genesis(signer(0xC2, "new-seat"), "sqlite::memory:").await.expect("seat"));

    // A node on another trust root than the humanity accord's (this test
    // genesis, the harness's) is left as it is by the release's shipped
    // version 2: nothing is offered and nothing is written (0.7.5).
    {
        use ciris_server::trust_root_shipped::{offer, Offered};
        let before = node.genesis_in_force().await.unwrap();
        assert_eq!(offer(&node).await, Offered::NotThisLineage);
        let after = node.genesis_in_force().await.unwrap();
        assert_eq!((after.held, after.statements.len()), (before.held, before.statements.len()));
    }

    // The new seat signs its own two rows.
    let seat_key = ciris_persist::federation::edition2::produce::composite_public_key(seat.composite_signer("t").unwrap()).await.unwrap();
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let hints = vec![Hint::Tcp { host: "us.example.org".into(), port: 4242 }];
    let rows = ciris_server::ceremony_pipeline::seat_rows(&seat, &seat_key, transport(9), hints, now, now + 300 * 24 * 3600 * 1000)
        .await
        .unwrap_or_else(|_| panic!("seat rows"));
    assert_eq!(rows["binding_check"], "ok", "{rows}");
    assert_eq!(rows["later_bundle"], true, "a node on a genesis drafts a later seat: {rows}");
    let h = |k: &str| hex::decode(rows[k]["statement"].as_str().unwrap()).unwrap();
    let id = |k: &str| <[u8; 32]>::try_from(hex::decode(rows[k]["row_id"].as_str().unwrap()).unwrap()).unwrap();
    let iref = rows["seat"].as_str().unwrap().to_owned();

    // The successor over the head in force.
    let dir = node.federation_directory();
    let head = genesis::genesis_in_force(dir.as_ref()).await.unwrap().head.expect("a head");
    let terms = seat_bundle_terms(&head, &[NewSeat { identity_ref: iref.clone(), record: id("record"), binding: id("binding") }], now + 1).unwrap();
    assert_eq!(terms.version, u64::from(head.version) + 1);

    // Two of the test genesis's three holders voice it.
    let mut statements = vec![h("record"), h("binding")];
    for n in [1u8, 2] {
        let holder = seed_signer(&[100 + n; 32], &[n; 32]).await.unwrap();
        let k = ciris_persist::federation::edition2::produce::composite_public_key(&holder).await.unwrap();
        statements.push(sign(holder, &bundle_voice_draft(&k, &terms)).await.unwrap());
    }
    genesis::put_genesis_bundle(dir.as_ref(), &statements, None).await.expect("the successor is admitted");

    let f = genesis::genesis_in_force(dir.as_ref()).await.unwrap();
    let new_head = f.head.expect("one head");
    assert_eq!(new_head.object_id, bundle_object_id(&terms));
    assert!(new_head.seats.iter().any(|s| s.identity_ref == iref), "the new seat is in the head's serve_nodes");
    // NOT asserted on persist 62.10: `is_canonical_by_bundle` (the kernel's
    // `ask::root::in_force` with no reader) answers "undecided: several
    // bundles held and no reader supplied" once v1 and v2 are both held.
    // Reported to Persist 2026-12-15; it blocks the seat ceremony, not 0.7.0.

    // The head chain shows both bundles.
    let app = ciris_server::trust_root_api::public_router(Arc::clone(&node), "canonical".into());
    let resp = app.oneshot(Request::get("/v1/trust-root/lineage-head").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let b = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    let heads = v["heads"].as_array().unwrap();
    assert_eq!(heads.len(), f.valid.len());
    assert_eq!(v["head"], hex::encode(new_head.object_id));
    assert!(heads.last().unwrap()["serve_nodes"].as_array().unwrap().iter().any(|s| s == &serde_json::json!(iref)));

    // What a node asks of its trust root once it holds BOTH bundles
    // (canonical-1 after the import of 2026-12-20). Each reading answers; on
    // persist 62.10 one of them was "undecided".
    let seats = node.seats_in_force_for_node().await.map(|_| "ok").map_err(|e| format!("{e:?}"));
    eprintln!("seats_in_force_for_node: {seats:?}");
    let bundle = ciris_server::registry_builds::bundle_in_force_for_node(&node).await.map(|b| b.map(hex::encode)).map_err(|e| format!("{e:?}"));
    eprintln!("bundle_in_force_for_node: {bundle:?} (v1 {} v2 {})", hex::encode(head.object_id), hex::encode(new_head.object_id));
    let posture = node.genesis_posture().await;
    eprintln!("posture: entrenched={:?} banner={:?}", posture.entrenched(), posture.banner());
    // The same import sent again (a dropped connection, a second node).
    let again = genesis::put_genesis_bundle(dir.as_ref(), &statements, None).await.map(|a| a.placed.len()).map_err(|e| e.to_string());
    eprintln!("the same import again: {again:?}");
    let f2 = genesis::genesis_in_force(dir.as_ref()).await.unwrap();
    eprintln!("after the repeat: head {} valid bundles {}", f2.head.as_ref().map(|h| hex::encode(h.object_id)).unwrap_or_default(), f2.valid.len());
    assert!(seats.is_ok(), "{seats:?}");
    assert!(bundle.is_ok(), "{bundle:?}");
    assert!(again.is_ok(), "a repeat of the import is not refused: {again:?}");
    assert_eq!(f2.head.map(|h| h.object_id), Some(new_head.object_id));
}

async fn call(app: &axum::Router, method: &str, path: &str, body: serde_json::Value, loopback: bool) -> (StatusCode, serde_json::Value) {
    let peer = if loopback { [127, 0, 0, 1] } else { [203, 0, 113, 9] };
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((peer, 9))))
        .body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) })
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    let b = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null))
}

/// **Adding a canonical through the node, from the seat's rows to the
/// import** (0.7.7, CIRISServer#1052; the rehearsal of #1045 for the
/// owner's and holders' sittings, software seeds the only difference): the
/// new seat signs its two rows on its own node; the node's owner (here, its
/// own machine) proposes the successor from them; every holder reads the
/// unsigned payload as a pending proposal; holder 1 voices it from the
/// draft the node answers and it is HELD short of its count, still pending
/// and not in force; holder 2's voice meets the count and the node imports
/// it: the head is the successor and seats the new node. A voice for a
/// holder the trust root does not seat, a voice for another payload, and a
/// proposal from off the machine without the owner's session are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_trust_root_is_proposed_voiced_and_imported_through_the_node() {
    use ciris_persist::federation::edition2::fixture_genesis::identity_ref_of;
    use ciris_server::ceremony_sign::draft_of;
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    genesis::add_test_attestation_root(ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der());
    let node = Arc::new(Engine::with_signer_test_genesis(signer(0xC1, "canonical"), "sqlite::memory:").await.expect("node"));
    let seat = Arc::new(Engine::with_signer_test_genesis(signer(0xC2, "new-seat"), "sqlite::memory:").await.expect("seat"));
    let app = ciris_server::accord_canonical::router(Arc::clone(&node), ciris_server::own_facts::kept::Kept::default());
    let dir = node.federation_directory();
    let head = genesis::genesis_in_force(dir.as_ref()).await.unwrap().head.expect("a head");

    // 1. The seat's two rows, signed on the seat.
    let seat_key = ciris_persist::federation::edition2::produce::composite_public_key(seat.composite_signer("t").unwrap()).await.unwrap();
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let rows = ciris_server::ceremony_pipeline::seat_rows(&seat, &seat_key, transport(9), vec![Hint::Tcp { host: "us.example.org".into(), port: 4242 }], now, now + 300 * 24 * 3600 * 1000)
        .await
        .unwrap_or_else(|_| panic!("seat rows"));
    let iref = rows["seat"].as_str().unwrap().to_owned();
    let seats = serde_json::json!([{ "record": rows["record"]["statement"], "binding": rows["binding"]["statement"] }]);

    // Off the machine, with no owner session: refused.
    let (st, v) = call(&app, "POST", "/v1/accord/canonical/propose", serde_json::json!({ "seats": seats.clone() }), false).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["reason_id"], "ceremony.owner_only", "{v}");

    // 2. Proposed on the node.
    let (st, p) = call(&app, "POST", "/v1/accord/canonical/propose", serde_json::json!({ "seats": seats }), true).await;
    assert_eq!(st, StatusCode::OK, "{p}");
    assert_eq!(p["state"], "proposed", "{p}");
    assert_eq!(p["voices_needed"], 2, "{p}");
    assert_eq!(p["proposal"]["version"], u64::from(head.version) + 1, "{p}");
    assert!(p["serve_nodes"].as_array().unwrap().iter().any(|s| s == &serde_json::json!(iref)), "{p}");
    let oid = p["proposal"]["object_id"].as_str().unwrap().to_owned();

    // 3. Pending, with its payload, for every holder.
    let (st, pend) = call(&app, "GET", "/v1/accord/canonical/pending", serde_json::Value::Null, false).await;
    assert_eq!(st, StatusCode::OK, "{pend}");
    let list = pend["pending"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{pend}");
    assert_eq!(list[0]["state"], "proposed", "{pend}");
    assert_eq!(list[0]["object_id"], serde_json::json!(oid));
    assert!(list[0]["payload"].as_str().is_some_and(|x| !x.is_empty()), "{pend}");
    assert_eq!(list[0]["seats_added"], serde_json::json!([iref]), "{pend}");

    // A voice for someone the trust root does not seat is not drafted.
    let (st, v) = call(&app, "POST", "/v1/accord/canonical/voice-draft", serde_json::json!({ "object_id": oid, "holder": iref }), false).await;
    assert_eq!((st, v["reason_id"].clone()), (StatusCode::CONFLICT, serde_json::json!("accord.canonical_not_a_holder")), "{v}");

    // The draft names the predecessor, so the holder's tool shows the seats
    // added and dropped.
    let (st, d) = call(&app, "POST", "/v1/accord/canonical/voice-draft", serde_json::json!({ "object_id": oid, "holder": identity_ref_of(1) }), false).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!(d["predecessor"]["object_id"], serde_json::json!(hex::encode(head.object_id)), "{d}");

    // 4. Holder 1 voices it: held short, pending, not in force.
    let voice_of = |n: u8| {
        let app = app.clone();
        let oid = oid.clone();
        async move {
            let (st, d) = call(&app, "POST", "/v1/accord/canonical/voice-draft", serde_json::json!({ "object_id": oid, "holder": identity_ref_of(n) }), false).await;
            assert_eq!(st, StatusCode::OK, "{d}");
            let holder = seed_signer(&[100 + n; 32], &[n; 32]).await.unwrap();
            hex::encode(sign(holder, &draft_of(&d).unwrap()).await.unwrap())
        }
    };
    let v1 = voice_of(1).await;
    let (st, c1) = call(&app, "POST", "/v1/accord/canonical/cosign", serde_json::json!({ "object_id": oid, "statement": v1 }), false).await;
    assert_eq!(st, StatusCode::OK, "{c1}");
    assert_eq!(c1["state"], "held_short", "{c1}");
    assert_eq!(c1["voices_held"], serde_json::json!([identity_ref_of(1)]), "{c1}");
    assert_eq!(c1["voices_needed"], 2, "{c1}");
    let (_, pend) = call(&app, "GET", "/v1/accord/canonical/pending", serde_json::Value::Null, false).await;
    assert_eq!(pend["pending"][0]["state"], "held_short", "{pend}");
    assert_eq!(pend["pending"].as_array().map(Vec::len), Some(1), "listed once: {pend}");
    let f = genesis::genesis_in_force(dir.as_ref()).await.unwrap();
    assert_eq!(f.head.map(|h| h.object_id), Some(head.object_id), "short of its count, the successor is not in force");

    // A voice over another payload is refused for this proposal.
    let other = seat_bundle_terms(&head, &[NewSeat { identity_ref: identity_ref_of(9), record: [9; 32], binding: [8; 32] }], now + 5).unwrap();
    let k1 = ciris_persist::federation::edition2::produce::composite_public_key(&seed_signer(&[101; 32], &[1; 32]).await.unwrap()).await.unwrap();
    let stray = sign(seed_signer(&[101; 32], &[1; 32]).await.unwrap(), &bundle_voice_draft(&k1, &other)).await.unwrap();
    let (st, v) = call(&app, "POST", "/v1/accord/canonical/cosign", serde_json::json!({ "object_id": oid, "statement": hex::encode(stray) }), false).await;
    assert_eq!((st, v["reason_id"].clone()), (StatusCode::CONFLICT, serde_json::json!("accord.canonical_not_this_proposal")), "{v}");

    // 5. Holder 2's voice meets the count: imported.
    let v2 = voice_of(2).await;
    let (st, c2) = call(&app, "POST", "/v1/accord/canonical/cosign", serde_json::json!({ "object_id": oid, "statement": v2 }), false).await;
    assert_eq!(st, StatusCode::OK, "{c2}");
    assert_eq!(c2["state"], "imported", "{c2}");
    let f = genesis::genesis_in_force(dir.as_ref()).await.unwrap();
    let new_head = f.head.expect("one head");
    assert_eq!(hex::encode(new_head.object_id), oid);
    assert!(new_head.seats.iter().any(|s| s.identity_ref == iref), "the new seat is in the head's serve_nodes");
    let (_, pend) = call(&app, "GET", "/v1/accord/canonical/pending", serde_json::Value::Null, false).await;
    assert_eq!(pend["pending"].as_array().map(Vec::len), Some(0), "nothing pending once in force: {pend}");

    // Withdrawing the seat again is a proposal of its own over the new head.
    let (st, w) = call(&app, "POST", "/v1/accord/canonical/withdraw", serde_json::json!({ "seat": iref }), true).await;
    assert_eq!(st, StatusCode::OK, "{w}");
    assert_eq!(w["proposal"]["seats_withdrawn"], serde_json::json!([iref]), "{w}");
    assert!(!w["serve_nodes"].as_array().unwrap().iter().any(|s| s == &serde_json::json!(iref)), "{w}");
    assert_eq!(w["proposal"]["prev"], serde_json::json!(oid), "{w}");
}
