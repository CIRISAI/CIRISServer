//! 0.7.7 — **what waits on someone, the accord's history, and a drill or a
//! halt signed on a holder's own device** (CIRISServer#1050, #1049).
//!
//! On the test genesis (holders `test_key(1..=3)`: ML-DSA-65 seed `[n; 32]`,
//! Ed25519 seed `[n + 100; 32]`), with software keys standing in for every
//! party. The token is a plain Ed25519 key (`[101; 32]` for holder 1), as the
//! app's NFC signer would be; the holder's second half is the genesis
//! layout's seed file (64 hex characters), as the stick holds it.
//!
//! - `device::*`: draft, sign on the "token", submit; the row is admitted
//!   and the history shows it. Each wrong submit is refused by its own id,
//!   and the draft is still there afterwards. A replayed submit is refused.
//!   A halt from the device latches and waits on the other holders.
//! - `waiting::*`: each kind of waiting row is listed for whoever must act
//!   and for no one else, and leaves the list once its count is met.
//! - `routes_*`: the routes answer over the owner's session from off the
//!   box (not loopback), and refuse without one.
//!
//! `cargo test --features test-anchor --test accord_reads -- --nocapture`

mod rooms_support;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

/// One request from `from`, with the session `token`.
async fn call_from(
    router: &axum::Router,
    from: [u8; 4],
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call_with(router, from, &[], method, path, token, body).await
}

/// [`call_from`] with extra headers (a proxy's forwarding header).
async fn call_with(
    router: &axum::Router,
    from: [u8; 4],
    headers: &[(&str, &str)],
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(path).header("content-type", "application/json");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut req = b.body(Body::from(body.map(|v| v.to_string()).unwrap_or_default())).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from((from, 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, v)
}

/// A caller off the box (a phone on the LAN).
const OFF_BOX: [u8; 4] = [192, 168, 7, 23];

/// The routes are served over the owner's session, not loopback only, and
/// refuse a caller with no session by name. The history is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routes_answer_the_owners_session_from_off_the_box_and_refuse_without_one() {
    let a = rooms_support::node("accord-reads", 0x3a, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let router = ciris_server::accord::router(Arc::clone(&a.engine));

    for path in [
        "/v1/accord/drill/draft",
        "/v1/accord/halt/draft",
        "/v1/accord/halt/confirm/draft",
        "/v1/accord/halt/resume/draft",
        "/v1/accord/drill/submit",
        "/v1/accord/halt/submit",
        "/v1/accord/halt/confirm/submit",
        "/v1/accord/halt/resume/submit",
    ] {
        let (st, v) = call_from(&router, OFF_BOX, "POST", path, None, Some(json!({}))).await;
        assert_eq!((st.as_u16(), v["reason_id"].as_str()), (401, Some("accord.device.owner_session_required")), "{path}: {v}");
    }
    let (st, v) = call_from(&router, OFF_BOX, "GET", "/v1/accord/waiting", None, None).await;
    assert_eq!((st.as_u16(), v["reason_id"].as_str()), (401, Some("accord.owner_session_required")), "{v}");

    // With the owner's session, from off the box: the session is taken (no
    // `auth.loopback_only`, no 401), and a key the trust root does not seat
    // is refused by name.
    // An identity reference no trust root seats (a thumbprint of all 0x7E).
    let stranger = ciris_verify_core::edition2::identity_ref(&[0x7E; 32]);
    let (st, v) = call_from(&router, OFF_BOX, "POST", "/v1/accord/drill/draft", Some(a.token.as_str()), Some(json!({ "holder": stranger }))).await;
    println!("drill draft for a stranger -> {st} {v}");
    assert!(
        matches!(v["reason_id"].as_str(), Some("accord.device.not_a_holder" | "accord.device.holders_not_judged")),
        "the session is taken and the holder is judged: {st} {v}"
    );
    let (st, v) = call_from(&router, OFF_BOX, "POST", "/v1/accord/drill/draft", Some(a.token.as_str()), Some(json!({}))).await;
    assert_eq!((st.as_u16(), v["reason_id"].as_str()), (400, Some("accord.device.bad_request")), "{v}");
    // A secret second half is taken on this device only (#1049, the Verify
    // session's concern): from off the box, and from loopback behind a
    // proxy, it is refused before it is read, and never echoed.
    let seed_body = json!({
        "draft_id": "ad-none", "ed25519_public_hex": "00".repeat(32), "ed25519_signature_hex": "00".repeat(64),
        "mldsa_seed_file_base64": "%%secret-seed-bytes%%",
    });
    for (from, headers) in [(OFF_BOX, &[][..]), ([127, 0, 0, 1], &[("x-forwarded-for", "198.51.100.7")][..])] {
        let (st, v) =
            call_with(&router, from, headers, "POST", "/v1/accord/drill/submit", Some(a.token.as_str()), Some(seed_body.clone())).await;
        assert_eq!((st.as_u16(), v["reason_id"].as_str()), (403, Some("accord.device.second_half_loopback_only")), "{from:?} {headers:?}: {v}");
        assert!(!v.to_string().contains("secret-seed"), "a refusal never quotes the second half: {v}");
    }
    // On a person's own install, from this device, it passes the guard and
    // is read (and this one is not a seed file). The reading of the install
    // is given here, so the case does not depend on the machine the test
    // runs on.
    let own = ciris_server::accord_device::router_on(Arc::clone(&a.engine), true);
    let (st, v) = call_from(&own, [127, 0, 0, 1], "POST", "/v1/accord/drill/submit", Some(a.token.as_str()), Some(seed_body.clone())).await;
    assert_eq!((st.as_u16(), v["reason_id"].as_str()), (400, Some("accord.device.second_half_unreadable")), "{v}");
    assert!(!v.to_string().contains("secret-seed"), "a refusal never quotes the second half: {v}");
    // On a hosted node the same request from loopback is refused: a proxy on
    // the same host that adds no forwarding header reads as loopback, and a
    // hosted node is nobody's own device.
    let hosted = ciris_server::accord_device::router_on(Arc::clone(&a.engine), false);
    let (st, v) = call_from(&hosted, [127, 0, 0, 1], "POST", "/v1/accord/drill/submit", Some(a.token.as_str()), Some(seed_body)).await;
    assert_eq!((st.as_u16(), v["reason_id"].as_str()), (403, Some("accord.device.second_half_loopback_only")), "{v}");
    assert!(!v.to_string().contains("secret-seed"), "a refusal never quotes the second half: {v}");
    // The two-signature form carries no secret and is taken from off the box
    // (no such draft here, so it is judged and refused by that name).
    let (st, v) = call_from(
        &router,
        OFF_BOX,
        "POST",
        "/v1/accord/drill/submit",
        Some(a.token.as_str()),
        Some(json!({
            "draft_id": "ad-none", "ed25519_public_hex": "00".repeat(32), "ed25519_signature_hex": "00".repeat(64),
            "mldsa_signature_hex": "00".repeat(3309),
        })),
    )
    .await;
    assert_eq!((st.as_u16(), v["reason_id"].as_str()), (404, Some("accord.device.draft_unknown")), "{v}");

    let (st, v) = call_from(&router, OFF_BOX, "GET", "/v1/accord/waiting", Some(a.token.as_str()), None).await;
    println!("waiting over the owner's session -> {st} {v}");
    assert_ne!(st.as_u16(), 401, "{v}");
    assert_ne!(v["reason_id"].as_str(), Some("auth.loopback_only"), "{v}");
    if st == StatusCode::OK {
        assert!(v["owner"].is_string(), "{v}");
        // Answered: a list. Waiting on a row (persist 63.3.1 `UndecidedAt`):
        // the row named and no list, never an empty one.
        if v["answered"] == json!(true) {
            assert!(v["waiting"].is_array(), "{v}");
        } else {
            assert!(v["waiting"].is_null() && v["waits_on"].is_object(), "{v}");
        }
    }
    let (st, v) = call_from(&router, OFF_BOX, "GET", "/v1/accord/waiting?keys=not-a-ref", Some(a.token.as_str()), None).await;
    assert_eq!((st.as_u16(), v["reason_id"].as_str()), (400, Some("accord.bad_request")), "{v}");

    // The history is open, as halt-status is: answered, never a bare 404.
    for path in ["/v1/accord/events", "/v1/accord/invocations"] {
        let (st, v) = call_from(&router, OFF_BOX, "GET", path, None, None).await;
        println!("{path} -> {st} {v}");
        assert_ne!(st, StatusCode::NOT_FOUND, "{path} is served: {v}");
    }
    let _ = std::fs::remove_dir_all(&a.home);
}

#[cfg(feature = "test-anchor")]
mod genesis {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use axum::http::StatusCode;
    use ciris_persist::ask::produce::{further_voice, Pen};
    use ciris_persist::federation::edition2::emit::Draft;
    use ciris_persist::federation::edition2::fixture_genesis::{
        bundle_v2, identity_ref_of, kid_of, later_v2, test_key, TestCeremonyV2, FAMILY_KEY_ID,
    };
    use ciris_persist::federation::edition2::halt::{self, InvokeKind, LifecycleKind, FAMILY_LIFECYCLE};
    use ciris_persist::federation::edition2::names::RowId;
    use ciris_persist::signing::LocalSigner;
    use ciris_persist::Engine;
    use ciris_server::accord_device::{self, SecondHalf, Submission};
    use ciris_server::accord_lifecycle::Act;
    use ciris_server::accord_waiting::waiting_for;
    use ciris_verify_core::cde::{self, Value as Cde};
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde_json::{json, Value};

    const OWNER: &str = "alice-owner-under-test";

    async fn node(seed: u8) -> Arc<Engine> {
        std::env::set_var("CIRIS_TESTING_MODE", "true");
        ciris_persist::federation::edition2::genesis::add_test_attestation_root(
            ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
        );
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[seed; 32]),
            format!("accord-reads-{seed}"),
            Some(Arc::new(
                ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], format!("accord-reads-{seed}")).unwrap(),
            )),
            Some(format!("accord-reads-{seed}")),
        ));
        let node = Arc::new(Engine::with_signer_test_genesis(signer, "sqlite::memory:").await.expect("node"));
        node.register_self_federation_key("node", None, None).await.expect("the node's key record");
        node
    }

    /// Holder `n`'s token: the Ed25519 half of `test_key(n)`.
    fn token(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n.wrapping_add(100); 32])
    }

    /// Holder `n`'s stick: the genesis layout's seed file (hex, a newline).
    fn stick(n: u8) -> SecondHalf {
        let file = format!("{}\n", hex::encode([n; 32]));
        SecondHalf::Seed(accord_device::seed_from_file(file.as_bytes()).expect("a seed file"))
    }

    fn keys(seeds: &[u8]) -> BTreeSet<String> {
        seeds.iter().map(|s| identity_ref_of(*s)).collect()
    }

    /// What the token signs, from a draft answer.
    fn to_sign(v: &Value) -> Vec<u8> {
        hex::decode(v["sign"]["message_representative_hex"].as_str().expect("the bytes to sign")).unwrap()
    }

    /// A submit from this device itself (the node on the holder's device).
    fn submission(v: &Value, tok: &SigningKey, signed: &[u8], second_half: SecondHalf) -> Submission {
        Submission {
            draft_id: v["draft_id"].as_str().unwrap().to_owned(),
            ed25519_public: tok.verifying_key().to_bytes(),
            ed25519_signature: tok.sign(signed).to_bytes(),
            second_half,
            from_own_device: true,
        }
    }

    /// The ML-DSA-65 half of `test_key(n)` signed on the "device" over
    /// `representative` under FIPS 204 context `ctx` (the keyring's software
    /// signer, as the stick's half would sign it on a phone).
    async fn mldsa_half(n: u8, ctx: &[u8], representative: &[u8]) -> Vec<u8> {
        use ciris_keyring::PqcSigner as _;
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[n; 32], format!("device-{n}"))
            .unwrap()
            .sign_with_context(ctx, representative)
            .await
            .expect("the ML-DSA-65 half signs")
    }

    fn kinds(w: &[Value]) -> Vec<String> {
        w.iter().map(|e| e["kind"].as_str().unwrap_or("").to_owned()).collect()
    }

    /// #1049: a drill drafted for holder 1, signed on the "token", submitted
    /// with the stick's seed: admitted, and the history shows it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_drill_signed_on_the_device_is_admitted_and_shows_in_the_history() {
        let node = node(0xA1).await;
        let tok = token(1);
        let v = accord_device::draft(&node, InvokeKind::Drill, OWNER, None, Some(&tok.verifying_key().to_bytes()))
            .await
            .expect("a draft for a seated holder, named by the token's key");
        println!("draft -> {v}");
        assert_eq!(v["holder"], json!(identity_ref_of(1)));
        assert_eq!(v["kind"], "drill");
        assert_eq!(v["show"]["target"], FAMILY_KEY_ID);
        assert!(v["show"]["expires_at"].is_string() && v["show"]["effect"].is_string(), "{v}");
        // The bytes the token signs are the draft's message representative,
        // computed by Verify's own function over the draft's sig_structure.
        let d = ciris_server::ceremony_sign::draft_of(&v).expect("the draft rides the answer");
        let rep = to_sign(&v);
        assert_eq!(rep.len(), 127);
        assert_eq!(rep, ciris_crypto::composite::message_representative(&d.sig_structure).to_vec());

        let sub = submission(&v, &tok, &rep, stick(1));
        let (st, out) = accord_device::submit(&node, InvokeKind::Drill, OWNER, sub).await.expect("admitted");
        println!("submit -> {st} {out}");
        assert_eq!(st, StatusCode::OK, "{out}");
        assert_eq!(out["family"], "invocation");
        assert_eq!(out["latched"], json!(false), "a drill pauses nothing");
        let row = out["row_id"].as_str().expect("the row").to_owned();

        // The same statement as the holder's whole key would have made.
        let whole = test_key(1).sign(&d.sig_structure).unwrap();
        assert_eq!(hex::decode(out["statement_hex"].as_str().unwrap()).unwrap(), d.assemble(whole));

        let h = ciris_server::accord_waiting::history(&node, 0).await.expect("the history");
        println!("history -> {h}");
        let ev = h["events"].as_array().unwrap().iter().find(|e| e["row_id"] == json!(row)).expect("the drill is in the history");
        assert_eq!(ev["kind"], "drill");
        assert_eq!(ev["invocation_kind"], "drill");
        assert_eq!(ev["signer"], json!(identity_ref_of(1)));
        assert_eq!(ev["signer_holder"], json!(true));
        assert!(h["drills"].as_array().unwrap().iter().any(|e| e["invocation_id"] == json!(row)), "{h}");
        let inv = ciris_server::accord_waiting::invocations(&node, 0).await.expect("the invocations");
        assert!(
            inv["invocations"].as_array().unwrap().iter().any(|e| e["invocation_id"] == json!(row) && e["quorum_met"] == json!(true)),
            "{inv}"
        );

        // Replayed: the draft was sent once and is not sent again.
        let again = submission(&v, &tok, &rep, stick(1));
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, again).await.expect_err("a replay");
        assert_eq!((r.status, r.reason_id), (StatusCode::CONFLICT, "accord.device.already_submitted"));
    }

    /// #1049: each wrong submit is refused by its own reason, nothing is
    /// sent, and the draft survives for the right one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn each_wrong_submit_is_refused_by_its_own_reason_and_the_draft_survives() {
        let node = node(0xA2).await;
        let tok = token(1);

        // A key the trust root does not seat: no draft.
        let r = accord_device::draft(&node, InvokeKind::Drill, OWNER, Some(identity_ref_of(0x7E).as_str()), None).await.unwrap_err();
        assert_eq!((r.status, r.reason_id), (StatusCode::FORBIDDEN, "accord.device.not_a_holder"));
        let r = accord_device::draft(&node, InvokeKind::Drill, OWNER, None, Some(&token(0x7E).verifying_key().to_bytes()))
            .await
            .unwrap_err();
        assert_eq!(r.reason_id, "accord.device.not_a_holder");

        let v = accord_device::draft(&node, InvokeKind::Drill, OWNER, Some(identity_ref_of(1).as_str()), None).await.expect("a draft");
        let rep = to_sign(&v);
        let refused = |r: accord_device::Refusal| (r.status, r.reason_id);

        // The token signed other bytes.
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, submission(&v, &tok, b"other bytes", stick(1))).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::UNPROCESSABLE_ENTITY, "accord.device.bad_signature"));
        // Another holder's token (a valid signature by the wrong slot key).
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, submission(&v, &token(2), &rep, stick(1))).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::CONFLICT, "accord.device.wrong_slot_key"));
        // The right token with another holder's stick.
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, submission(&v, &tok, &rep, stick(2))).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::CONFLICT, "accord.device.wrong_second_half"));
        // The wrapped layout is not served.
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, submission(&v, &tok, &rep, SecondHalf::Wrapped)).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::NOT_IMPLEMENTED, "accord.device.wrapped_not_served"));
        // Submitted to the halt's route.
        let r = accord_device::submit(&node, InvokeKind::Constitutional, OWNER, submission(&v, &tok, &rep, stick(1))).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::BAD_REQUEST, "accord.device.kind_mismatch"));
        // Another owner's session.
        let r = accord_device::submit(&node, InvokeKind::Drill, "bob-owner", submission(&v, &tok, &rep, stick(1))).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::NOT_FOUND, "accord.device.draft_unknown"));
        // A draft this node never made.
        let mut none = submission(&v, &tok, &rep, stick(1));
        none.draft_id = "ad-never".into();
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, none).await.unwrap_err();
        assert_eq!(refused(r), (StatusCode::NOT_FOUND, "accord.device.draft_unknown"));

        // Nothing was sent by any of them.
        assert!(ciris_server::accord_waiting::history(&node, 0).await.unwrap()["events"].as_array().unwrap().is_empty());
        // The draft is still there: the right submit is admitted.
        let (st, out) = accord_device::submit(&node, InvokeKind::Drill, OWNER, submission(&v, &tok, &rep, stick(1))).await.expect("admitted");
        assert_eq!(st, StatusCode::OK, "{out}");
    }

    /// #1049 (the Verify session's concern): a seed sent from anywhere but
    /// this device is refused and nothing is signed; the same seed from this
    /// device is taken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_seed_is_taken_only_on_this_device() {
        let node = node(0xA6).await;
        let tok = token(1);
        let v = accord_device::draft(&node, InvokeKind::Drill, OWNER, Some(identity_ref_of(1).as_str()), None).await.expect("a draft");
        let rep = to_sign(&v);
        let mut off_box = submission(&v, &tok, &rep, stick(1));
        off_box.from_own_device = false;
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, off_box).await.unwrap_err();
        assert_eq!((r.status, r.reason_id), (StatusCode::FORBIDDEN, "accord.device.second_half_loopback_only"));
        assert!(ciris_server::accord_waiting::history(&node, 0).await.unwrap()["events"].as_array().unwrap().is_empty(), "nothing was signed");
        let mut wrapped = submission(&v, &tok, &rep, SecondHalf::Wrapped);
        wrapped.from_own_device = false;
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, wrapped).await.unwrap_err();
        assert_eq!(r.reason_id, "accord.device.second_half_loopback_only");
        let (st, out) = accord_device::submit(&node, InvokeKind::Drill, OWNER, submission(&v, &tok, &rep, stick(1))).await.expect("on this device");
        assert_eq!(st, StatusCode::OK, "{out}");
    }

    /// #1049: both halves signed on the device, from any connection: the
    /// node assembles with Verify's `assemble_composite` under the holder's
    /// seated key, and the row is admitted. An ML-DSA-65 half under another
    /// context, by another key, over another draft, or of the wrong length
    /// is refused by name, and the draft survives each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_signatures_made_on_the_device_are_assembled_and_admitted() {
        let node = node(0xA7).await;
        let tok = token(1);
        let label = ciris_crypto::composite::LABEL;
        let v = accord_device::draft(&node, InvokeKind::Drill, OWNER, Some(identity_ref_of(1).as_str()), None).await.expect("a draft");
        assert!(v["submit_forms"].as_array().unwrap().iter().any(|f| f["form"] == "two_signatures"), "{v}");
        assert_eq!(v["sign_mldsa65"]["fips204_context_hex"], json!(hex::encode(label)));
        assert_eq!(label.len(), 30);
        assert_eq!(v["sign_mldsa65"]["message_representative_hex"], v["sign"]["message_representative_hex"], "both halves sign the same bytes");
        assert!(v["what_each_half_signs"].as_str().unwrap().contains("Never sign draft.sig_structure"), "{v}");
        let rep = to_sign(&v);
        let other = accord_device::draft(&node, InvokeKind::Drill, OWNER, Some(identity_ref_of(1).as_str()), None).await.expect("another draft");
        let other_rep = to_sign(&other);
        let off_box = |ml: Vec<u8>| {
            let mut s = submission(&v, &tok, &rep, SecondHalf::Signature(ml));
            s.from_own_device = false;
            s
        };
        for (what, ml) in [
            // Verify's contract: the ML-DSA half's FIPS 204 context is the
            // 30-byte label; the empty context (the most likely mistake) and
            // any other are refused.
            ("the empty context", mldsa_half(1, b"", &rep).await),
            ("another context", mldsa_half(1, b"not-the-composite-label", &rep).await),
            // The half made over the sig_structure instead of the representative.
            ("the sig_structure, not the representative", mldsa_half(1, label, &ciris_server::ceremony_sign::draft_of(&v).unwrap().sig_structure).await),
            ("another key", mldsa_half(2, label, &rep).await),
            ("another draft", mldsa_half(1, label, &other_rep).await),
        ] {
            let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, off_box(ml)).await.unwrap_err();
            assert_eq!((r.status, r.reason_id), (StatusCode::UNPROCESSABLE_ENTITY, "accord.device.bad_mldsa_signature"), "{what}");
        }
        let r = accord_device::submit(&node, InvokeKind::Drill, OWNER, off_box(vec![0; 12])).await.unwrap_err();
        assert_eq!(r.reason_id, "accord.device.mldsa_signature_malformed");
        assert!(ciris_server::accord_waiting::history(&node, 0).await.unwrap()["events"].as_array().unwrap().is_empty(), "nothing was sent");

        let ml = mldsa_half(1, label, &rep).await;
        let (st, out) = accord_device::submit(&node, InvokeKind::Drill, OWNER, off_box(ml)).await.expect("assembled and admitted");
        assert_eq!((st, out["family"].clone()), (StatusCode::OK, json!("invocation")), "{out}");
        // The same statement as the holder's whole key makes.
        let d = ciris_server::ceremony_sign::draft_of(&v).unwrap();
        assert_eq!(hex::decode(out["statement_hex"].as_str().unwrap()).unwrap(), d.assemble(test_key(1).sign(&d.sig_structure).unwrap()));
    }

    /// Holder `i`'s voice of the `confirmed` lifecycle row of `target`, as
    /// persist's own history test builds it (persist has no producer for a
    /// lifecycle row; `tests/accord_history.rs` at v63.3.0).
    fn confirmation(i: usize, target: &[u8; 32], at: u64) -> Vec<u8> {
        let s = bundle_v2();
        let t = |x: &str| Cde::Text(x.into());
        let map = |mut m: Vec<(&str, Cde)>| {
            m.sort_by_key(|(k, _)| cde::encode(&t(k)));
            Cde::Map(m.into_iter().map(|(k, v)| (t(k), v)).collect())
        };
        let m = map(vec![
            (
                "refs",
                map(vec![
                    ("head", ciris_verify_core::edition2::row_ref(&s.object_id)),
                    ("target", ciris_verify_core::edition2::row_ref(target)),
                ]),
            ),
            ("dimension", t("accord:lifecycle:confirmed:v1")),
            ("accord_root", t(FAMILY_KEY_ID)),
            ("invocation_id", t("reads-confirm")),
            ("nonce", Cde::Bytes(vec![0x63; 32])),
            ("asserted_at", Cde::Uint(at)),
            ("valid_until", Cde::Uint(at + 3_600_000)),
        ]);
        ciris_verify_core::edition2::sign_row_statement(
            &s.holder_key(i),
            s.holder_identity_ref(i),
            FAMILY_KEY_ID,
            "scores",
            FAMILY_LIFECYCLE,
            &m,
            vec![],
        )
        .unwrap()
    }

    fn pen(seed: u8) -> Pen {
        Pen { kid: kid_of(seed), iss: identity_ref_of(seed) }
    }

    fn holder_sign(seed: u8, d: &Draft) -> Vec<u8> {
        d.assemble(test_key(seed).sign(&d.sig_structure).expect("holder signs"))
    }

    /// #1049 + #1050: a halt signed on holder 1's device latches; the other
    /// holders are asked to answer it, the history labels its standing as
    /// this node's reading, and a confirmation short of its count waits on
    /// the holders who have not voiced it until the count is met.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_halt_from_the_device_waits_on_the_other_holders() {
        let node = node(0xA3).await;
        let tok = token(1);
        let v = accord_device::draft(&node, InvokeKind::Constitutional, OWNER, Some(identity_ref_of(1).as_str()), None).await.expect("a draft");
        assert_eq!(v["kind"], "halt");
        let rep = to_sign(&v);
        let (st, out) = accord_device::submit(&node, InvokeKind::Constitutional, OWNER, submission(&v, &tok, &rep, stick(1)))
            .await
            .expect("admitted");
        println!("halt -> {st} {out}");
        assert_eq!((st, out["latched"].clone()), (StatusCode::OK, json!(true)), "one holder's halt latches: {out}");
        let halt_row = out["row_id"].as_str().unwrap().to_owned();

        let w = waiting_for(&node, None, &keys(&[2])).await.expect("waiting");
        println!("waiting for holder 2 -> {w:?}");
        let inv = w.iter().find(|e| e["kind"] == "accord_invocation").expect("the halt waits on holder 2");
        assert_eq!(inv["row"], json!(halt_row));
        assert_eq!(inv["act"], "confirm_or_resume");
        assert_eq!(inv["for"], json!([identity_ref_of(2)]));
        assert_eq!(inv["in_force_here"], json!(true));
        assert_eq!(inv["standing_reading"], "this_node");
        assert!(waiting_for(&node, Some("someone-else"), &keys(&[0x7E])).await.unwrap().is_empty(), "not for a stranger");

        let h = ciris_server::accord_waiting::history(&node, 0).await.unwrap();
        let ev = h["events"].as_array().unwrap().iter().find(|e| e["row_id"] == json!(halt_row)).expect("the halt");
        assert_eq!((ev["kind"].clone(), ev["standing_reading"].clone()), (json!("halt"), json!("this_node")), "{ev}");
        assert!(ev.get("lapsed").is_none(), "a halt's standing is never a plain lapsed: {ev}");

        // Holder 2 confirms: one voice of two.
        let halt_id = RowId::of_statement(&hex::decode(out["statement_hex"].as_str().unwrap()).unwrap()).unwrap();
        let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        let confirm = confirmation(1, &halt_id.0, at);
        let dir = node.federation_directory();
        halt::put_accord_row(dir.as_ref(), &confirm).await.expect("the first voice is kept");
        let w = waiting_for(&node, None, &keys(&[3])).await.expect("waiting");
        println!("waiting for holder 3 -> {w:?}");
        let lc = w.iter().find(|e| e["kind"] == "accord_lifecycle").expect("the confirmation waits on holder 3");
        assert_eq!(lc["lifecycle"], "confirmed");
        assert_eq!(lc["names_halt"], json!(halt_row));
        assert_eq!(lc["voices_held"], json!([identity_ref_of(2)]));
        assert!(
            !waiting_for(&node, None, &keys(&[2])).await.unwrap().iter().any(|e| e["kind"] == "accord_lifecycle"),
            "not for the holder who voiced it"
        );
        let inv = ciris_server::accord_waiting::invocations(&node, 0).await.unwrap();
        assert!(
            inv["invocations"].as_array().unwrap().iter().any(|e| e["invocation_kind"] == "lifecycle:confirmed" && e["quorum_met"] == json!(false)),
            "{inv}"
        );

        // Holder 3's voice meets the count: it leaves the list.
        let voice = holder_sign(3, &further_voice(&confirm, &pen(3)).expect("a further voice"));
        halt::put_accord_row(dir.as_ref(), &voice).await.expect("the second voice");
        assert!(
            !waiting_for(&node, None, &keys(&[1, 2, 3])).await.unwrap().iter().any(|e| e["kind"] == "accord_lifecycle"),
            "a met count leaves the list"
        );
    }

    /// One holder's act through the two device routes' own functions.
    async fn act(node: &Engine, what: impl Into<Act> + Copy, n: u8) -> Result<(Value, Value), &'static str> {
        let v = accord_device::draft(node, what, OWNER, Some(identity_ref_of(n).as_str()), None).await.map_err(|r| r.reason_id)?;
        let rep = to_sign(&v);
        let (st, out) = accord_device::submit(node, what, OWNER, submission(&v, &token(n), &rep, stick(n))).await.map_err(|r| r.reason_id)?;
        assert_eq!(st, StatusCode::OK, "{out}");
        Ok((v, out))
    }

    /// CC 4.2.1.3: a majority of the holders confirms a halt, and a majority ends it, each
    /// holder from their own device. The second holder signs the row the first one opened.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_holders_confirm_a_halt_and_then_end_it_from_their_devices() {
        let node = node(0xA7).await;
        let dir = node.federation_directory();
        let in_force = || async { halt::halt_in_force(dir.as_ref(), FAMILY_KEY_ID, chrono::Utc::now()).await.expect("the halt reads") };
        for k in [LifecycleKind::Confirmed, LifecycleKind::Active] {
            assert_eq!(act(&node, k, 2).await.err(), Some("accord.lifecycle.no_halt"), "nothing is halted");
        }
        let (_, halted) = act(&node, InvokeKind::Constitutional, 1).await.expect("one holder halts");
        assert_eq!(halted["latched"], json!(true), "{halted}");
        // Whoever signed here as a holder is told what waits on that key, and nobody else.
        assert!(ciris_server::accord_waiting::holder_keys_of(OWNER).contains(&identity_ref_of(1)));
        assert!(ciris_server::accord_waiting::holder_keys_of("somebody-else").is_empty());

        for (k, word) in [(LifecycleKind::Confirmed, "confirm"), (LifecycleKind::Active, "resume")] {
            // The first voice opens the row and changes nothing.
            let (drafted, first) = act(&node, k, 2).await.expect("the first voice");
            assert_eq!((drafted["kind"].clone(), drafted["show"]["counted"]["opens_the_row"].clone()), (json!(word), json!(true)), "{drafted}");
            assert_eq!(drafted["show"]["counted"]["names_halt"], halted["row_id"], "{drafted}");
            assert_eq!(drafted["show"]["counted"]["voices_needed"], json!(2), "{drafted}");
            assert_eq!(first["outcome"], "pending", "{first}");
            let now = in_force().await.expect("one holder ends no halt");
            assert_eq!(now.confirmed, k == LifecycleKind::Active, "and confirms none alone");
            assert_eq!(act(&node, k, 2).await.err(), Some("accord.lifecycle.already_yours"));
            // The second voice is on the same row, and it counts.
            let (drafted, second) = act(&node, k, 3).await.expect("the second voice");
            assert_eq!(drafted["show"]["counted"]["voices_held"], json!([identity_ref_of(2)]), "{drafted}");
            assert_eq!(second["row_id"], first["row_id"], "two holders, one row");
            assert_eq!(second["outcome"], "applied", "{second}");
            if k == LifecycleKind::Confirmed {
                let now = in_force().await.expect("a confirmed halt stands");
                assert!(now.confirmed && now.remaining_ms.is_none(), "past its fuse");
                assert_eq!(act(&node, k, 1).await.err(), Some("accord.lifecycle.already_confirmed"));
            }
        }
        assert!(in_force().await.is_none(), "a majority ended it");
        assert_eq!(act(&node, LifecycleKind::Active, 1).await.err(), Some("accord.lifecycle.no_halt"));

        // It ended that halt and no other.
        act(&node, InvokeKind::Constitutional, 3).await.expect("another holder halts");
        assert!(in_force().await.is_some(), "the earlier end does not reach a later halt");
    }

    /// The ceremony routes, loopback, to build the grant and binding rows
    /// the way the ceremony does (`tests/ceremony_pipeline.rs`).
    async fn ceremony(app: &axum::Router, method: &str, path: &str, body: Value) -> Value {
        let (st, v) = super::call_from(app, [127, 0, 0, 1], method, path, None, Some(body)).await;
        assert_eq!(st, StatusCode::OK, "{path}: {v}");
        v
    }

    async fn draft_and_sign(app: &axum::Router, path: &str, body: Value, who: &Arc<LocalSigner>) -> String {
        let v = ceremony(app, "POST", path, body).await;
        let d = ciris_server::ceremony_sign::draft_of(&v).expect("a draft");
        hex::encode(ciris_server::ceremony_sign::sign(Arc::clone(who), &d).await.expect("signed"))
    }

    async fn keep(app: &axum::Router, statement: &str, door: &str) {
        let v = ceremony(app, "POST", "/v1/ceremony/pipeline/statements", json!({ "statements": [statement], "door": door })).await;
        assert!(v["results"][0].get("refused").is_none(), "door {door} refused: {v}");
    }

    async fn iss(s: &Arc<LocalSigner>) -> String {
        ciris_server::rooms::Writer::of(Arc::clone(s)).await.expect("writer").iss().to_owned()
    }

    /// #1050: a binding waiting on the bound key's voice, a root grant short
    /// of the holders' count, and a counted grant waiting on its owner's
    /// acceptance: each listed for whoever must act and no one else, and
    /// gone once it is done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bindings_grants_and_acceptances_wait_on_their_own_parties() {
        let node = node(0xA4).await;
        let app = ciris_server::ceremony_pipeline::router(Arc::clone(&node));
        let sign = ciris_server::ceremony_sign::seed_signer;
        let h1 = sign(&[101; 32], &[1; 32]).await.unwrap();
        let h2 = sign(&[102; 32], &[2; 32]).await.unwrap();
        let owner = sign(&[0xB2; 32], &[0xB3; 32]).await.unwrap();
        let pipeline = sign(&[0x52; 32], &[0x51; 32]).await.unwrap();
        let (owner_iss, pipe_iss) = (iss(&owner).await, iss(&pipeline).await);
        let stranger = identity_ref_of(0x7E);
        let pubs = |s: &Arc<LocalSigner>| {
            let s = Arc::clone(s);
            async move {
                let k = ciris_persist::federation::edition2::produce::composite_public_key(&s).await.unwrap();
                let b = k.as_bytes().to_vec();
                let (ml, ed) = b.split_at(1952);
                (hex::encode(ed), hex::encode(ml))
            }
        };
        for (who, ty) in [(&owner, Some("user")), (&pipeline, None)] {
            let (ed, ml) = pubs(who).await;
            let mut body = json!({ "ed25519_pub_hex": ed, "mldsa65_pub_hex": ml });
            if let Some(t) = ty {
                body["identity_type"] = json!(t);
            }
            let rec = draft_and_sign(&app, "/v1/ceremony/pipeline/key-record-draft", body, who).await;
            keep(&app, &rec, "put").await;
        }

        // The owner's binding of the pipeline key waits on that key's voice.
        let binding = draft_and_sign(&app, "/v1/ceremony/pipeline/binding-draft", json!({ "pipeline": pipe_iss, "owner": owner_iss }), &owner).await;
        keep(&app, &binding, "owner_binding").await;
        let only = |k: &str| -> BTreeSet<String> { [k.to_owned()].into_iter().collect() };
        let w = waiting_for(&node, None, &only(pipe_iss.as_str())).await.expect("waiting");
        println!("waiting for the pipeline key -> {w:?}");
        let b = w.iter().find(|e| e["kind"] == "owner_binding").expect("the binding waits on the bound key");
        assert_eq!(b["for"], json!([pipe_iss]));
        assert!(!kinds(&waiting_for(&node, Some(stranger.as_str()), &keys(&[1, 2, 3])).await.unwrap()).contains(&"owner_binding".to_owned()));
        let voice = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft", json!({ "statement": binding, "voicer": pipe_iss }), &pipeline).await;
        keep(&app, &voice, "voice").await;
        assert!(
            !kinds(&waiting_for(&node, None, &only(pipe_iss.as_str())).await.unwrap()).contains(&"owner_binding".to_owned()),
            "the bound key's voice seats it"
        );

        // The grant, holder 1's voice: it waits on holders 2 and 3. Since
        // 0.7.7 a grant is drafted from the agreed plan (#1051,
        // `crate::ceremony_plan`); the plan is the one `tests/ceremony_pipeline.rs`
        // sends (`plan_for`): this pipeline, this project, `infra:attest`.
        let plan = json!({
            "name": "rehearsal",
            "scope": "infra:attest",
            "pipelines": [{ "pipeline": pipe_iss, "project": "ciris-verify" }],
        });
        let g1 = draft_and_sign(
            &app,
            "/v1/ceremony/pipeline/grant-draft",
            json!({ "plan": plan, "pipeline": pipe_iss, "project": "ciris-verify", "holder": identity_ref_of(1) }),
            &h1,
        )
        .await;
        keep(&app, &g1, "put").await;
        let w = waiting_for(&node, None, &keys(&[2])).await.unwrap();
        let g = w.iter().find(|e| e["kind"] == "root_grant").expect("the grant waits on holder 2");
        assert_eq!((g["voices_held"].clone(), g["voices_needed"].clone()), (json!([identity_ref_of(1)]), json!(2)), "{g}");
        assert!(!kinds(&waiting_for(&node, None, &keys(&[1])).await.unwrap()).contains(&"root_grant".to_owned()), "not for its signer");
        assert!(!kinds(&waiting_for(&node, Some(owner_iss.as_str()), &BTreeSet::new()).await.unwrap()).contains(&"grant_acceptance".to_owned()), "short of its count, it asks nothing of the owner yet");

        // Holder 2's voice meets the count; now it waits on the owner alone.
        let g2 = draft_and_sign(&app, "/v1/ceremony/pipeline/voice-draft", json!({ "statement": g1, "voicer": identity_ref_of(2) }), &h2).await;
        keep(&app, &g2, "put").await;
        assert!(!kinds(&waiting_for(&node, None, &keys(&[1, 2, 3])).await.unwrap()).contains(&"root_grant".to_owned()), "a met count leaves the list");
        let w = waiting_for(&node, Some(owner_iss.as_str()), &BTreeSet::new()).await.unwrap();
        println!("waiting for the owner -> {w:?}");
        let grant_row = RowId::of_statement(&hex::decode(&g1).unwrap()).unwrap().hex();
        let a = w.iter().find(|e| e["kind"] == "grant_acceptance").expect("the grant waits on its owner's acceptance");
        assert_eq!((a["row"].clone(), a["grantee"].clone(), a["for"].clone()), (json!(grant_row), json!(pipe_iss), json!([owner_iss])), "{a}");
        assert!(!kinds(&waiting_for(&node, Some(stranger.as_str()), &BTreeSet::new()).await.unwrap()).contains(&"grant_acceptance".to_owned()), "not for another owner");

        // The owner accepts: nothing waits.
        let acc = draft_and_sign(&app, "/v1/ceremony/pipeline/acceptance-draft", json!({ "owner": owner_iss, "grant_row": grant_row }), &owner).await;
        keep(&app, &acc, "voice").await;
        assert!(!kinds(&waiting_for(&node, Some(owner_iss.as_str()), &BTreeSet::new()).await.unwrap()).contains(&"grant_acceptance".to_owned()), "accepted");
    }

    async fn import(engine: &Engine, c: &TestCeremonyV2) {
        let mut statements: Vec<Vec<u8>> = c.rows_in_put_order().into_iter().map(|r| r.statement.clone()).collect();
        statements.extend(c.voices.iter().cloned());
        ciris_persist::federation::edition2::genesis::put_genesis_bundle(engine.federation_directory().as_ref(), &statements, None)
            .await
            .expect("the door takes the bundle");
    }

    /// #1050: a later trust root with one holder's voice waits on the other
    /// holders, and leaves the list when its count is met.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_trust_root_short_of_its_count_waits_on_the_other_holders() {
        let node = node(0xA5).await;
        let v1 = bundle_v2();
        let one = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[1]);
        import(&node, &one).await;
        let w = waiting_for(&node, None, &keys(&[2])).await.unwrap();
        println!("waiting for holder 2 -> {w:?}");
        let s = w.iter().find(|e| e["kind"] == "successor_bundle").expect("the later trust root waits on holder 2");
        assert_eq!(s["row"], json!(RowId(one.object_id).hex()));
        assert_eq!(s["version"], json!(one.version));
        assert_eq!(s["voices_needed"], json!(2));
        assert!(!kinds(&waiting_for(&node, Some("someone-else"), &keys(&[0x7E])).await.unwrap()).contains(&"successor_bundle".to_owned()));
        let two = later_v2(v1, &[1, 2, 3], &[11, 12, 13], &[2]);
        import(&node, &two).await;
        assert!(
            !kinds(&waiting_for(&node, None, &keys(&[1, 2, 3])).await.unwrap()).contains(&"successor_bundle".to_owned()),
            "a met count leaves the list"
        );
    }
}
