//! 0.6: CLAIM and OWN on a SPLIT HOME (an agent install) on persist v62.
//!
//! The engine the server is handed is the AGENT's (its key registered as
//! "agent" before the node boots); the node mints its own key
//! (`resolve_node_identity`). The owner binding names the NODE key as `sub`,
//! so the node's own statement must come from the node-signed engine: through
//! the agent's engine it was held with no node voice (409 auth.claim.held,
//! the agent's end-to-end run on c4ce2c1b, 2026-12-05).
//!
//! Below, the single-node test's description:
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
    let dir = base.join(format!(
        "claim-split-v62-{}-{}",
        std::process::id(),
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
async fn a_split_home_is_claimed_and_owned_on_v62() {
    let home = temp_home();
    std::env::set_var("CIRIS_HOME", &home);
    std::env::set_var("CIRIS_DATA_DIR", home.join("data"));
    let seed_dir = home.join("user_seeds");

    // The node: its composite signer, an engine on the home's sqlite file, its
    // own key:record (the boot step).
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let ed = SigningKey::from_bytes(&[0x5C; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0x5D; 32], "qa-split-agent-pqc".to_string())
            .expect("pqc seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        ed,
        "qa-split-agent".into(),
        Some(pqc),
        Some("qa-split-agent-pqc".into()),
    ));
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let engine = Arc::new(Engine::with_signer(signer, &dsn).await.expect("engine"));
    // The agent registers its own key first (node_fold.py order).
    let agent = engine
        .register_self_federation_key("agent", None, None)
        .await
        .expect("the agent registers its key");
    // The node's boot: the configured key is the agent's, so the node mints
    // and registers its own.
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = agent.clone();
    ciris_server::register_self_key(&engine, &cfg)
        .await
        .expect("register_self_key leaves the agent's key alone");
    let resolution = ciris_server::node_key::resolve_node_identity(
        &engine,
        &agent,
        "qa-split",
        &home.join("identity"),
    )
    .await
    .expect("the node mints its own key");
    let node = resolution.node_key_id.clone();
    assert_ne!(node, agent, "the node runs on its own key");
    let node_signer = resolution.signer.clone().expect("the split holds the node's signer");
    let node_ed_b64 = node_signer.public_key_b64();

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
    let node_key = composite_public_key(&*node_signer)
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
    // What the agent waits on after the claim (ciris_server.node_owner() and
    // owner_standing()): this node, read as the NODE (compose records the
    // wire identity), is owned by the person, and the owner's signature is
    // verifiable here. Read through the engine the server was handed: the
    // agent's.
    ciris_server::node_key::set_wire_identity(&node);
    let this = ciris_server::node_key::this_node_id(&engine).await.expect("this node");
    assert_eq!(this, node, "this node is the node key, not the agent's");
    assert_eq!(
        ciris_server::auth::ownership::node_owner(&engine, &this).await.expect("node_owner"),
        Some(person.clone())
    );
    assert_eq!(
        ciris_server::auth::ownership::signer_refusal(&engine, &person).await.expect("standing"),
        None,
        "owner_standing: the owner is verifiable"
    );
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
    // What the app's System page reads: the node's key and its owner, not the
    // agent's key, which nobody owns as a node (Agent, 2026-12-25).
    let state = ciris_server::operator_surface::state(&engine, &home, None, None).await;
    assert_eq!(state["node"]["key_id"], node.as_str(), "GET /v1/node/state names the node: {state}");
    assert_eq!(state["owner"], serde_json::json!({ "owned": true, "owner": person }), "and its owner");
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

    // The owner announces (Client 12-05 F1: POST /v1/federation/announce
    // answered 409 because the signer was compared by its label). The
    // signer's own key reference is the owner; a second binding stands at
    // `federation`; the owner reading is unchanged; a re-announce is a no-op.
    use ciris_server::auth::ownership as own;
    assert!(!own::owner_binding_is_announced(&engine, &node, &person).await.expect("announced?"));
    // A key that is not the owner's (here the node's own) may not announce.
    // Once announced, it is a no-op whoever asks (0.6.9).
    let refused = own::promote_owner_binding_to_federation(&engine, &node_signer, &node).await;
    assert!(matches!(refused, Err(own::OwnershipError::Validation(_))), "a key that is not the owner's is refused");
    let promoted = own::promote_owner_binding_to_federation(&engine, &person_signer, &node)
        .await
        .expect("the owner announces their node");
    assert_eq!(promoted.responsible_user_key_id, person);
    assert!(promoted.attestation_id.is_some(), "a new binding at federation");
    assert!(own::owner_binding_is_announced(&engine, &node, &person).await.expect("announced?"));
    assert_eq!(own::owner_of(dir_.as_ref(), &node).await.expect("owner_of"), Some(person.clone()));
    let again = own::promote_owner_binding_to_federation(&engine, &person_signer, &node)
        .await
        .expect("a re-announce");
    assert!(again.attestation_id.is_none(), "already announced: nothing new is signed");

    // A restart of the claimed split home (agent 12-05: the second boot
    // raised node_key.split_awaits_persist): the binding is on the node key,
    // so nothing is moved and nothing more is announced.
    let again = ciris_server::node_key::follow_owner_across_split(&engine, &person_signer, &agent, &node)
        .await
        .expect("a restart finds the split done");
    assert!(again.0.is_none() && again.1.is_none(), "{:?}", again.1);

    // The node's owner owns its agent (persist reads an agent's owner from
    // rows about the agent key): refused for a key that is not the owner's,
    // stated once by the owner, voiced by the agent's engine.
    let not_owner = own::ensure_agent_owned(&engine, &node_signer).await;
    assert!(matches!(not_owner, Err(own::OwnershipError::Validation(_))), "only the node's owner");
    assert_eq!(own::node_owner(&engine, &agent).await.expect("read"), None);
    assert!(own::ensure_agent_owned(&engine, &person_signer).await.expect("the owner owns the agent"));
    assert_eq!(own::node_owner(&engine, &agent).await.expect("read"), Some(person.clone()));
    assert!(!own::ensure_agent_owned(&engine, &person_signer).await.expect("again"), "stated once");
    // An agent is not a device of theirs: what reads a person's devices finds
    // the node alone.
    assert_eq!(own::nodes_owned_by(dir_.as_ref(), &person).await.expect("nodes_owned_by"), [node.clone()]);
    assert_eq!(own::agents_owned_by(dir_.as_ref(), &person).await.expect("agents_owned_by"), [agent.clone()]);
    assert_eq!(own::owner_of(dir_.as_ref(), &node).await.expect("owner_of"), Some(person.clone()));
    // …so the owner can grant analyze:capacity for the agent to this node.
    let pen = ciris_server::rooms::Writer::of(Arc::new(person_signer)).await.expect("the owner's pen");
    let row = ciris_server::traces::share::grant_analysis(&engine, &pen, &agent, &node)
        .await
        .unwrap_or_else(|e| panic!("the owner grants: {e}"));
    assert!(row.is_some(), "the grant is written");
    assert_eq!(
        ciris_server::traces::share::consent_to_analysis_of(&engine, &node, &agent).await.expect("read"),
        ciris_persist::federation::hard_case::ConsentState::Granted
    );

    let _ = std::fs::remove_dir_all(&home);
}
