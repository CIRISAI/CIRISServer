//! 0.6: CLAIM and OWN on persist v62, on one node, through the HTTP routes.
//!
//! A node on an empty home (its own `key:record` written at boot by
//! `register_self_key`) is claimed by a person whose software key is minted on
//! the node (`POST /v1/self/identity`), with the owner binding the server
//! builds (persist drafts, the person's key signs) posted to
//! `POST /v1/setup/root`. Then:
//! (a) the person's `key:record` (the founding row of their self roster) is held;
//! (b) the owner binding is held with BOTH statements (the owner's, iss =
//!     person; the node's, iss = the row's `sub`), and persist names the owner;
//! (c) Verify's family reader (`verify_row_in_family_with`) reads each Valid.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ciris_persist::federation::edition2::produce::composite_public_key;
#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_verify_core::edition2::family::{
    verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::thumbprint;
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

const PIN: &str = "424242";

fn temp_home() -> std::path::PathBuf {
    let base = std::path::PathBuf::from("/tmp/claude-1000");
    // Two tests start in one instant, and the clock of some machines is coarse: the
    // number keeps them apart.
    static MADE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = base.join(format!(
        "claim-v62-{}-{}-{}",
        std::process::id(),
        MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp home");
    dir
}

async fn post(router: &axum::Router, path: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let mut req = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, json)
}

#[tokio::test]
async fn a_node_is_claimed_and_owned_on_v62() {
    let home = temp_home();
    std::env::set_var("CIRIS_HOME", &home);
    std::env::set_var("CIRIS_DATA_DIR", home.join("data"));
    let seed_dir = home.join("user_seeds");

    // The node: its composite signer, an engine on the home's sqlite file, its
    // own key:record (the boot step).
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let ed = SigningKey::from_bytes(&[0x3C; 32]);
    let node_ed_b64 = base64::engine::general_purpose::STANDARD.encode(ed.verifying_key().to_bytes());
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0x3D; 32], "qa-claim-node-pqc".to_string())
            .expect("pqc seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        ed,
        "qa-claim-node".into(),
        Some(pqc),
        Some("qa-claim-node-pqc".into()),
    ));
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let engine = Arc::new(Engine::with_signer(signer, &dsn).await.expect("engine"));
    let node = engine.local_derived_key_id().await.expect("node id");
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = node.clone();
    ciris_server::register_self_key(&engine, &cfg)
        .await
        .expect("register_self_key");

    let router = ciris_server::identity::router(
        Arc::clone(&engine),
        "qa-claim-node".into(),
        seed_dir.clone(),
    )
    .merge(ciris_server::auth::bootstrap::router(
        Arc::clone(&engine),
        Default::default(),
        node.clone(),
        node_ed_b64.clone(),
        Some(PIN.into()),
        None,
    ));

    // The person's key, minted on the node (software custody).
    let (st, minted) = post(
        &router,
        "/v1/self/identity",
        serde_json::json!({ "backend": "software", "key_id": "qa-owner" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mint: {minted}");
    let person = minted["key_id"].as_str().expect("key_id").to_owned();
    assert!(person.starts_with("urn:ietf:params:oauth:ckt:sha-256:"), "{person}");

    // The owner binding: persist drafts, the person's key signs.
    let person_signer = ciris_server::identity::hardware_user_local_signer(
        ciris_server::identity::UserIdentityBackend::Software,
        "qa-owner",
        seed_dir.clone(),
    )
    .await
    .expect("re-open the person's key");
    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let binding = ciris_server::auth::ownership::build_signed_owner_binding(
        &engine,
        &person_signer,
        &node,
        &scopes,
        "self",
    )
    .await
    .expect("build the owner binding");
    assert_eq!(binding.attesting_key_id, person);

    // The claim.
    let (st, claimed) = post(
        &router,
        "/v1/setup/root",
        serde_json::json!({
            "key_id": node,
            "pubkey_ed25519_base64": node_ed_b64,
            "cohort_scope": "self",
            "claim_pin": PIN,
            "owner_binding": binding,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "claim: {claimed}");
    assert_eq!(claimed["identity_key_id"].as_str(), Some(person.as_str()));
    let row_id = claimed["owner_binding_attestation_id"]
        .as_str()
        .expect("row id")
        .to_owned();

    // Verify's keys: the person's and the node's composite keys.
    let person_key = composite_public_key(&person_signer).await.expect("person key");
    let node_key = composite_public_key(engine.composite_signer("test").expect("signer"))
        .await
        .expect("node key");
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(thumbprint(&person_key), person_key);
    keys.insert(thumbprint(&node_key), node_key);
    let valid = |what: &str, st: &[u8]| match verify_row_in_family_with(
        st,
        &keys,
        &VendoredFamilyModel,
        &SelectContext::default(),
    ) {
        FamilyVerdict::Valid { row, .. } => row.iss.clone(),
        other => panic!("{what} must read Valid: {other:?}"),
    };

    // (a) the person's key record (self roster founding).
    let dir = engine.federation_directory();
    let records = dir
        .edition2_statements_about("key:record", &person)
        .await
        .expect("read the person's key:record");
    assert_eq!(records.len(), 1, "one self-signed record of the person's key");
    assert_eq!(valid("the person's key:record", &records[0]), person);

    // (b) the owner binding, both statements, and persist names the owner.
    let bound = ciris_server::auth::ownership::node_owner(&engine, &node)
        .await
        .expect("owner reading")
        .expect("the node is owned");
    assert_eq!(bound, person);
    // The 0.6 answers to persist's retired admission reads.
    let dir_ = engine.federation_directory();
    assert_eq!(
        ciris_server::auth::ownership::owner_of(dir_.as_ref(), &node).await.expect("owner_of"),
        Some(person.clone())
    );
    assert_eq!(
        ciris_server::auth::ownership::nodes_owned_by(dir_.as_ref(), &person).await.expect("nodes_owned_by"),
        vec![node.clone()],
        "the person owns exactly this node"
    );
    let rid = ciris_persist::federation::edition2::names::RowId(
        hex::decode(&row_id).unwrap().try_into().unwrap(),
    );
    let voices = dir.edition2_voices(&rid).await.expect("the binding's statements");
    assert_eq!(voices.len(), 2, "the owner's statement and the node's");
    // (c) Verify reads each Valid; its iss is the signer.
    let mut issuers: Vec<String> = voices
        .iter()
        .enumerate()
        .map(|(i, v)| valid(&format!("owner binding statement {i}"), v))
        .collect();
    issuers.sort();
    let mut want = vec![person.clone(), node.clone()];
    want.sort();
    assert_eq!(issuers, want, "one statement by the owner, one by the node");

    let _ = std::fs::remove_dir_all(&home);
}

/// 0.6 rev 12 (edge 80bab6d9): a claim held on a key names WHICH key wait, as
/// a flat token the client shows (`FSD/SERVER_0_6_REV12_KERNEL06.md` §5).
#[test]
fn a_held_claim_names_its_key_wait() {
    use ciris_server::auth::ownership::{held_token, held_token_of};
    assert_eq!(held_token_of("waits_on_key", "CoveringRecord { .. }"), "auth.claim.waits_on_key_covering_record");
    assert_eq!(held_token_of("waits_on_key", "Proof { .. }"), "auth.claim.waits_on_key_proof");
    assert_eq!(held_token_of("waits_on_key", ""), "auth.claim.waits_on_key");
    assert_eq!(held_token("waits_on_rows"), "auth.claim.waits_on_rows");
    assert_eq!(held_token("anything else"), "auth.claim.held");
}

/// **The owner's repeat claim finishes the first run and writes no second
/// owner binding** (CIRISServer#1043), and **a mint with no label on an owned
/// home is refused, never moving the owner's pointer** (CIRISServer#1066).
///
/// The first run seated the owner binding and stopped before ROOT (the
/// binding is applied directly here, as the claim did before it failed). The
/// owner's claim is then sent again the way the command line sends it: a
/// fresh draft, another `asserted_at`. It answers 201 naming the FIRST
/// binding, and no statement is added to the store.
#[tokio::test]
async fn the_owners_repeat_claim_finishes_the_first_run_with_one_binding() {
    let home = temp_home();
    let seed_dir = home.join("user_seeds");

    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let ed = SigningKey::from_bytes(&[0x4C; 32]);
    let node_ed_b64 = base64::engine::general_purpose::STANDARD.encode(ed.verifying_key().to_bytes());
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0x4D; 32], "qa-repeat-node-pqc".to_string())
            .expect("pqc seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        ed,
        "qa-repeat-node".into(),
        Some(pqc),
        Some("qa-repeat-node-pqc".into()),
    ));
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let engine = Arc::new(Engine::with_signer(signer, &dsn).await.expect("engine"));
    let node = engine.local_derived_key_id().await.expect("node id");
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = node.clone();
    ciris_server::register_self_key(&engine, &cfg)
        .await
        .expect("register_self_key");
    let router = ciris_server::identity::router(
        Arc::clone(&engine),
        "qa-repeat-node".into(),
        seed_dir.clone(),
    )
    .merge(ciris_server::auth::bootstrap::router(
        Arc::clone(&engine),
        Default::default(),
        node.clone(),
        node_ed_b64.clone(),
        Some(PIN.into()),
        None,
    ));

    // alice's key, minted on the node under the label she gave at setup.
    let (st, minted) = post(
        &router,
        "/v1/self/identity",
        serde_json::json!({ "backend": "software", "key_id": "qa-alice" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mint: {minted}");
    let person = minted["key_id"].as_str().expect("key_id").to_owned();
    let alice = ciris_server::identity::hardware_user_local_signer(
        ciris_server::identity::UserIdentityBackend::Software,
        "qa-alice",
        seed_dir.clone(),
    )
    .await
    .expect("re-open alice's key");
    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();

    // The first run: the binding is seated, then the claim stops (no ROOT).
    let first = ciris_server::auth::ownership::build_signed_owner_binding(&engine, &alice, &node, &scopes, "self")
        .await
        .expect("the first binding");
    let seated = ciris_server::auth::ownership::apply_signed_owner_binding(
        &engine,
        &node,
        "self",
        Default::default(),
        &first,
    )
    .await
    .expect("the first run seats the binding");
    assert!(ciris_server::auth::bootstrap::is_first_run(&engine).await, "premise: still on first run");

    let dir = engine.federation_directory();
    let before = statement_ids(&engine).await;

    // The owner's claim again, drafted afresh as the command line does.
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let again = ciris_server::auth::ownership::build_signed_owner_binding(&engine, &alice, &node, &scopes, "self")
        .await
        .expect("a fresh draft");
    assert_ne!(again.statement_hex, first.statement_hex, "premise: a new draft states a later asserted_at");
    let (st, claimed) = post(
        &router,
        "/v1/setup/root",
        serde_json::json!({
            "key_id": node,
            "pubkey_ed25519_base64": node_ed_b64,
            "cohort_scope": "self",
            "claim_pin": PIN,
            "owner_binding": again,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "the repeat claim finishes the first run: {claimed}");
    assert_eq!(claimed["identity_key_id"].as_str(), Some(person.as_str()));
    assert_eq!(
        claimed["owner_binding_attestation_id"].as_str(),
        Some(seated.attestation_id.as_str()),
        "the answer names the first run's binding"
    );
    assert!(!ciris_server::auth::bootstrap::is_first_run(&engine).await, "ROOT is made");
    assert_eq!(statement_ids(&engine).await, before, "the repeat claim wrote no statement (no key record, no binding)");
    let family = ciris_verify_core::namespace_match::family_id(ciris_server::auth::ownership::OWNERSHIP_FAMILY);
    let rows: std::collections::BTreeSet<_> = dir
        .edition2_statements_about(&family, &node)
        .await
        .expect("the ownership rows about the node")
        .iter()
        .filter_map(|s| ciris_persist::federation::edition2::names::RowId::of_statement(s))
        .collect();
    assert_eq!(rows.len(), 1, "exactly one owner binding about the node");
    assert_eq!(
        ciris_server::auth::ownership::node_owner(&engine, &node).await.expect("owner reading"),
        Some(person.clone())
    );

    // CIRISServer#1066: with alice's session, a mint with no label is refused
    // and her key stays the one this home signs with.
    let token = claimed["access_token"].as_str().expect("the claim's session").to_owned();
    let pointer_before = ciris_server::active_user_alias(&seed_dir, "qa-repeat-node-user");
    assert_eq!(pointer_before, "qa-alice");
    let mut req = Request::post("/v1/self/identity")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from("{}"))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).expect("json");
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["reason_id"].as_str(), Some("self_identity.owner_held"), "{body}");
    assert_eq!(body["owner_key_id"].as_str(), Some(person.as_str()));
    assert_eq!(
        ciris_server::active_user_alias(&seed_dir, "qa-repeat-node-user"),
        "qa-alice",
        "the owner's pointer did not move"
    );
    assert!(
        !seed_dir.join("qa-repeat-node-user.ed25519.seed").exists(),
        "no second person key was made"
    );

    let _ = std::fs::remove_dir_all(&home);
}

/// Every statement id the store holds (its statement index), sorted: what a
/// "nothing was written" check compares before and after.
async fn statement_ids(engine: &Engine) -> Vec<String> {
    let mut ids = engine
        .federation_directory()
        .edition2_statement_ids_since(None, 100_000)
        .await
        .expect("the statement index");
    ids.sort();
    ids
}
