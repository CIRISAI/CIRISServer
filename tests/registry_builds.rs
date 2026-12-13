//! **The build registry, end to end on a test genesis** (0.7.0,
//! CIRISServer#867): a granted pipeline registers a build manifest row
//! through the routes `ciris-build-sign register-edition2` uses (CIRISVerify
//! v23.16.1), and the read-back says the row stands with its blob held.
//!
//! The mesh harness cannot show this: its nodes boot on the baked production
//! genesis, whose holders are real people, so no pipeline grant can be minted
//! there. This test opens one engine on persist's test genesis
//! (`fixture_genesis`: holders `test_key(1..=3)`) and stands the pipeline up
//! by the recipe persist confirmed on 2026-12-13:
//!
//! 1. the owner's and the pipeline's key records (the pipeline's as `node`);
//! 2. the owner binding of the pipeline's key at `federation`, signed by the
//!    owner AND voiced by the pipeline key (a key that is not this node's
//!    own must add its own voice);
//! 3. the pipeline grant (`infra:attest`, one project) voiced by holders 1
//!    and 2, a strict majority of three;
//! 4. the owner's acceptance of the grant.
//!
//! The pipeline's key is a `CompositeSigningKey` from two seeds, as the tool
//! loads it (`--mldsa-secret`, `--ed25519-seed`); it is not a node.
//!
//! Run: `cargo test --features test-anchor --test registry_builds`.
#![cfg(feature = "test-anchor")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ciris_crypto::composite::CompositeSigningKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, pipeline_grant, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
use ciris_verify_core::edition2::{identity_ref, thumbprint};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PROJECT: &str = "ciris-harness";
const VERSION: &str = "0.7.0";
const TARGET: &str = "x86_64-unknown-linux-gnu";

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "registry-builds").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("registry-builds-{seed}"),
        Some(Arc::new(mldsa)),
        Some("registry-builds".into()),
    ))
}

fn holder_pen(seed: u8) -> Pen {
    Pen { kid: kid_of(seed), iss: identity_ref_of(seed) }
}

fn sign_with(key: &CompositeSigningKey, d: &Draft) -> Vec<u8> {
    d.assemble(key.sign(&d.sig_structure).expect("the key signs"))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

/// One request to the router; the status and the JSON body.
async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = app.clone().oneshot(req).await.expect("the router answers");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024).await.expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

fn post_json(path: &str, body: &serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

struct World {
    node: Arc<Engine>,
    app: axum::Router,
    pipeline: CompositeSigningKey,
    pipeline_pen: Pen,
}

/// A node on the test genesis and a pipeline whose key is two seeds; the
/// pipeline is NOT granted yet.
async fn world() -> World {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Arc::new(
        Engine::with_signer_test_genesis(signer(0xD1), "sqlite::memory:")
            .await
            .expect("a node on the test genesis"),
    );
    node.register_self_federation_key("node", None, None)
        .await
        .expect("the node's key record");
    // The pipeline's key as the tool loads it: ML-DSA-65 seed, Ed25519 seed.
    let pipeline = CompositeSigningKey::from_seeds(&[0x51; 32], &[0x52; 32]);
    let kid = thumbprint(pipeline.public_key());
    let pipeline_pen = Pen { kid, iss: identity_ref(&kid) };
    let app = ciris_server::registry_builds::router(Arc::clone(&node));
    World { node, app, pipeline, pipeline_pen }
}

/// Stand the pipeline up: key records, owner binding (owner + pipeline
/// voices), grant (holders 1 and 2), the owner's acceptance.
async fn grant_pipeline(w: &World) {
    let node = &w.node;
    let base = now_ms() - 10_000;

    // 1. key records.
    let owner_signer = signer(0xB2);
    let owner = Engine::with_signer_pre_genesis(owner_signer.clone(), "sqlite::memory:")
        .await
        .expect("the owner's engine");
    let (okid, oiss) = signer_identity(&owner_signer).await.expect("the owner's identity");
    let owner_pen = Pen { kid: okid, iss: oiss };
    let okey = composite_public_key(&owner_signer).await.expect("the owner's key");
    let orec = key_record_draft(&okey, &["user"], 0, None, None).expect("the owner's record draft");
    let orecord = owner.sign_draft(&orec).await.expect("the owner signs its record");
    node.put_edition2_statement(&orecord, None).await.expect("the owner's key record is kept");
    let prec = key_record_draft(w.pipeline.public_key(), &["node"], base, None, None)
        .expect("the pipeline's record draft");
    node.put_edition2_statement(&sign_with(&w.pipeline, &prec), None)
        .await
        .expect("the pipeline's key record is kept");

    // 2. the owner binding of the pipeline's key, at federation: the owner
    //    signs, and the bound key (not this node's) adds its own voice.
    let draft = node
        .owner_binding_draft(
            &w.pipeline_pen.iss,
            &["infra:attest".to_owned()],
            &owner_pen.iss,
            &hex::encode(owner_pen.kid),
            &BindingScope::Federation,
            None,
            base + 1_000,
        )
        .await
        .expect("the binding draft");
    let signed = owner.sign_draft(&draft).await.expect("the owner signs the binding");
    let first = node.submit_owner_binding(&signed).await.expect("the binding is submitted");
    let voice = further_voice(&signed, &w.pipeline_pen).expect("the pipeline's voice draft");
    let second = node
        .submit_voice(&sign_with(&w.pipeline, &voice))
        .await
        .expect("the pipeline's voice is submitted");
    assert!(
        second.is_seated(),
        "the owner binding seats once the pipeline key voices it: owner's submit {first:?}, pipeline's {second:?}"
    );
    let binding = RowId::of_statement(&signed).expect("the binding's row id");

    // 3. the grant, voiced by a strict majority of the three holders.
    let bundle = node
        .genesis_in_force()
        .await
        .expect("the genesis in force")
        .head
        .expect("one head")
        .object_id;
    let g = pipeline_grant(&holder_pen(1), &w.pipeline_pen.iss, &["infra:attest"], &[PROJECT], &bundle, base)
        .expect("the grant draft");
    let g1 = sign_with(&test_key(1), &g);
    let g2 = sign_with(&test_key(2), &further_voice(&g1, &holder_pen(2)).expect("holder 2's voice"));
    for st in [&g1, &g2] {
        node.put_edition2_statement(st, None).await.expect("a holder's voice is kept");
    }
    let grant = RowId::of_statement(&g1).expect("the grant's row id");

    // 4. the owner's acceptance.
    let acc = node
        .grant_acceptance_draft(&owner_pen.iss, &hex::encode(owner_pen.kid), &grant.hex())
        .await
        .expect("the acceptance draft");
    let acc = owner.sign_draft(&acc).await.expect("the owner signs the acceptance");
    node.submit_voice(&acc).await.expect("the acceptance is admitted");
    let _ = binding;
}

fn draft_body(w: &World, hash: &[u8; 32], size: usize) -> serde_json::Value {
    serde_json::json!({
        "kind": "build_manifest",
        "project": PROJECT,
        "version": VERSION,
        "target": TARGET,
        "manifest_hash": hex::encode(hash),
        "manifest_size": size,
        "pipeline_key_id": w.pipeline_pen.iss,
        "cites": [],
    })
}

fn manifest_blob() -> (Vec<u8>, [u8; 32]) {
    let m = BinaryManifest::new(
        PROJECT,
        VERSION,
        TARGET,
        [9; 32],
        vec![FunctionLeaf { name: "main".into(), offset: 0, size: 16, hash: [7; 32] }],
        true,
        "ciris-manifest-tool/23.16.1",
    )
    .expect("a manifest");
    let blob = encode(&m).expect("the manifest encodes");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    (blob, hash)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_granted_pipeline_registers_a_build_and_reads_it_back_standing() {
    let w = world().await;
    let (blob, hash) = manifest_blob();

    // Before the grant: the draft is refused by name, and nothing is listed.
    let (st, body) = call(&w.app, post_json("/v1/builds/draft", &draft_body(&w, &hash, blob.len()))).await;
    assert_eq!((st, body["refusal"].as_str()), (StatusCode::FORBIDDEN, Some("pipeline_not_granted")), "{body}");

    grant_pipeline(&w).await;

    // 1. the draft: the node supplies the head and the acceptance.
    let (st, body) = call(&w.app, post_json("/v1/builds/draft", &draft_body(&w, &hash, blob.len()))).await;
    assert_eq!(st, StatusCode::OK, "the draft for a granted pipeline: {body}");
    let hexed = |k: &str| hex::decode(body[k].as_str().expect("hex member")).expect("hex");
    let draft = Draft { protected: hexed("protected"), payload: hexed("payload"), sig_structure: hexed("sig_structure") };
    // The pipeline signs the drafted bytes with its own key.
    let statement = sign_with(&w.pipeline, &draft);
    let row = RowId::of_statement(&statement).expect("the row id");

    // 2. the statement.
    let (st, body) = call(&w.app, post_json("/v1/builds", &serde_json::json!({ "statement": hex::encode(&statement) }))).await;
    assert_eq!(st, StatusCode::CREATED, "the statement is admitted: {body}");
    assert_eq!(body["row_id"].as_str(), Some(row.hex().as_str()), "the node names the row the pipeline posted");
    assert_eq!(body["kind"].as_str(), Some("build_manifest"));

    // Read back before the blob: listed, not standing, and it says what it lacks.
    let read = format!("/v1/builds/{PROJECT}/{VERSION}?target={TARGET}");
    let (st, body) = call(&w.app, Request::get(&read).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let mine = |b: &serde_json::Value| {
        b["rows"].as_array().and_then(|r| r.iter().find(|x| x["row_id"].as_str() == Some(row.hex().as_str())).cloned())
    };
    let before = mine(&body).expect("the row is listed before its blob is put");
    assert_eq!(before["blob_held"].as_bool(), Some(false), "{before}");
    assert_ne!(before["stands"].as_bool(), Some(true), "a row without its blob does not stand: {before}");
    assert!(
        before.get("lacks").is_some() || before.get("refusal").is_some(),
        "a row that does not stand says what it lacks or why it is refused: {before}"
    );

    // 3. a wrong blob is refused; the right one is kept.
    let put = |bytes: Vec<u8>| {
        Request::builder()
            .method("PUT")
            .uri(format!("/v1/builds/{}/manifest", row.hex()))
            .header("content-type", "application/octet-stream")
            .body(Body::from(bytes))
            .unwrap()
    };
    let (st, body) = call(&w.app, put(b"not the manifest".to_vec())).await;
    assert_eq!((st, body["refusal"].as_str()), (StatusCode::FORBIDDEN, Some("manifest_hash_mismatch")), "{body}");
    let (st, body) = call(&w.app, put(blob.clone())).await;
    assert_eq!(st, StatusCode::OK, "the blob is kept: {body}");
    assert_eq!(body["manifest_hash"].as_str(), Some(hex::encode(hash).as_str()));
    let (st, body) = call(&w.app, put(blob.clone())).await;
    assert_eq!((st, body["already_held"].as_bool()), (StatusCode::OK, Some(true)), "a second put is answered held: {body}");

    // 4. the read-back: it stands, with its blob held.
    let (st, body) = call(&w.app, Request::get(&read).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let after = mine(&body).expect("the row is listed");
    assert_eq!(
        (after["stands"].as_bool(), after["blob_held"].as_bool()),
        (Some(true), Some(true)),
        "the registered build stands with its blob held: {after}"
    );
    assert_eq!(after["kind"].as_str(), Some("build_manifest"));
    assert_eq!(after["pipeline"].as_str(), Some(w.pipeline_pen.iss.as_str()));
    assert!(after.get("lacks").is_none() && after.get("refusal").is_none(), "{after}");

    // Another version of the project lists nothing; a blob for no row is 404.
    let (st, body) = call(&w.app, Request::get(format!("/v1/builds/{PROJECT}/9.9.9?target={TARGET}")).body(Body::empty()).unwrap()).await;
    assert_eq!((st, body["rows"].as_array().map(Vec::len)), (StatusCode::OK, Some(0)), "{body}");
    let (st, body) = call(
        &w.app,
        Request::builder()
            .method("PUT")
            .uri(format!("/v1/builds/{}/manifest", "ab".repeat(32)))
            .body(Body::from(blob))
            .unwrap(),
    )
    .await;
    assert_eq!((st, body["refusal"].as_str()), (StatusCode::NOT_FOUND, Some("no_row")), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_for_one_project_does_not_draft_another() {
    let w = world().await;
    grant_pipeline(&w).await;
    let (blob, hash) = manifest_blob();
    let mut body = draft_body(&w, &hash, blob.len());
    body["project"] = serde_json::json!("some-other-project");
    let (st, got) = call(&w.app, post_json("/v1/builds/draft", &body)).await;
    assert_eq!((st, got["refusal"].as_str()), (StatusCode::FORBIDDEN, Some("pipeline_not_granted")), "{got}");
}
