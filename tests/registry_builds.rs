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
    /// Milliseconds added to the wall clock the registry reads (the record
    /// of build arrivals and the old build paths' hold): a test moves time.
    ahead_ms: Arc<std::sync::atomic::AtomicU64>,
    /// The node's data directory (the arrivals record is kept there).
    home: Arc<TempDir>,
}

impl World {
    /// Move the registry's clock forward.
    fn advance(&self, ms: u64) {
        self.ahead_ms.fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
    }

    /// Move the registry's clock past the old build paths' hold.
    fn pass_the_hold(&self) {
        self.advance(hold_ms() + 1_000);
    }

    /// The registry's clock: the wall clock plus what the test added.
    fn clock(&self) -> ciris_server::registry_legacy::Clock {
        clock_of(&self.ahead_ms)
    }
}

fn clock_of(ahead_ms: &Arc<std::sync::atomic::AtomicU64>) -> ciris_server::registry_legacy::Clock {
    let ahead = Arc::clone(ahead_ms);
    Arc::new(move || now_ms() + ahead.load(std::sync::atomic::Ordering::SeqCst))
}

/// An upstream that counts what it was asked and answers as told. This test
/// runs one engine with no mesh, so it dials no seat; the test plays the rows
/// landing itself. (A node on the production mesh does reach a seat: run by
/// hand on 2026-12-13, see the commit that added this.)
struct FakeUpstream {
    asked: Arc<std::sync::atomic::AtomicUsize>,
    reachable: bool,
}

#[async_trait::async_trait]
impl ciris_server::registry_builds::Upstream for FakeUpstream {
    async fn rows_about(&self, _key: &str) -> Result<(), String> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.reachable {
            Ok(())
        } else {
            Err("no seat is reachable in this test".into())
        }
    }
}

/// A node on the test genesis and a pipeline whose key is two seeds; the
/// pipeline is NOT granted yet. The upstream answers "no seat could be asked".
async fn world() -> World {
    world_with(false).await.0
}

/// [`world`], with whether a seat can be asked, and the count of asks.
async fn world_with(reachable: bool) -> (World, Arc<std::sync::atomic::AtomicUsize>) {
    world_at(reachable, None).await
}

/// [`world_with`], on a store and a home under `dir` when one is named, so a
/// second PROCESS can open what the first one wrote (the store's rows and the
/// arrivals record). With no `dir` the store is in memory and the home is a
/// temp dir, as every other test here uses.
async fn world_at(reachable: bool, dir: Option<std::path::PathBuf>) -> (World, Arc<std::sync::atomic::AtomicUsize>) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let (dsn, reopened) = match &dir {
        Some(d) => {
            std::fs::create_dir_all(d).expect("the world's directory");
            let store = d.join("store.db");
            (format!("sqlite:///{}", store.display()), store.exists())
        }
        None => ("sqlite::memory:".to_owned(), false),
    };
    let node = Arc::new(
        Engine::with_signer_test_genesis(signer(0xD1), &dsn)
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
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream = Arc::new(FakeUpstream { asked: Arc::clone(&asked), reachable });
    let ahead_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let home = Arc::new(dir.map_or_else(TempDir::new, TempDir::kept));
    // Start the arrivals record as a node that has run before: an empty
    // record on disk, so nothing counts as "arrived at this start". A store
    // that is being REOPENED keeps whatever record its last process left
    // (or lost): that is what a restart is.
    if !reopened {
        std::fs::write(home.path().join(ciris_server::registry_legacy::ARRIVALS_FILE), b"{}").expect("an empty arrivals record");
    }
    let app = ciris_server::registry_builds::router_with_parts(Arc::clone(&node), upstream, Some(home.path()), clock_of(&ahead_ms));
    (World { node, app, pipeline, pipeline_pen, ahead_ms, home }, asked)
}

/// Ask for the draft until the answer is not "waiting" (the node asks a seat
/// about a pipeline it holds nothing for, and answers 202 meanwhile).
async fn draft_until_settled(w: &World, body: &serde_json::Value) -> (StatusCode, serde_json::Value, usize) {
    let mut waits = 0;
    loop {
        let (st, got) = call(&w.app, post_json("/v1/builds/draft", body)).await;
        if st != StatusCode::ACCEPTED || waits >= 50 {
            return (st, got, waits);
        }
        waits += 1;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Stand the pipeline up: key records, owner binding (owner + pipeline
/// voices), grant (holders 1 and 2), the owner's acceptance.
async fn grant_pipeline(w: &World) {
    grant_pipeline_for(w, &[PROJECT]).await;
}

/// [`grant_pipeline`], with the grant naming `projects`. Answers the instant
/// the pipeline's key record and the grant are asserted at (the owner
/// binding is one second later, the acceptance at the time of the call).
async fn grant_pipeline_for(w: &World, projects: &[&str]) -> u64 {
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
    let g = pipeline_grant(&holder_pen(1), &w.pipeline_pen.iss, &["infra:attest"], projects, &bundle, base)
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
    base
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

/// The old build paths' hold, in ms (an hour unless overridden).
fn hold_ms() -> u64 {
    u64::try_from(ciris_server::registry_legacy::legacy_set_hold().as_millis()).unwrap()
}

/// One target's build of a version: its manifest blob and the blob's digest.
struct Built {
    version: String,
    target: String,
    blob: Vec<u8>,
    hash: [u8; 32],
}

fn built(version: &str, target: &str, binary_hash: [u8; 32]) -> Built {
    let m = BinaryManifest::new(
        PROJECT,
        version,
        target,
        binary_hash,
        vec![FunctionLeaf { name: "main".into(), offset: 0, size: 16, hash: [7; 32] }],
        true,
        "ciris-manifest-tool/23.16.1",
    )
    .expect("a manifest");
    let blob = encode(&m).expect("the manifest encodes");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    Built { version: version.to_owned(), target: target.to_owned(), blob, hash }
}

/// A build row for `b` signed by `key` with a CHOSEN asserted time, as
/// `ciris-build-sign register-edition2 --head … --stands-on … --asserted-at`
/// writes it (no draft is asked for). `supersedes`: the statement of an
/// earlier row of the same slot this one replaces.
async fn build_statement_by(
    w: &World,
    key: &CompositeSigningKey,
    b: &Built,
    asserted_at_ms: u64,
    supersedes: Option<&[u8]>,
) -> Vec<u8> {
    use ciris_persist::ask::accord_root::KeyConfers;
    use ciris_persist::ask::produce as pr;
    let kid = thumbprint(key.public_key());
    let pen = Pen { kid, iss: identity_ref(&kid) };
    let head = ciris_server::registry_builds::bundle_in_force_for_node(&w.node)
        .await
        .expect("the root lane")
        .expect("one bundle in force for this node");
    // The acceptance the granted pipeline's rows stand on (an ungranted
    // key's row names none).
    let stands_on = match w
        .node
        .key_confers(&pen.iss, ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE, Some(PROJECT))
        .await
        .expect("the grant reading")
    {
        KeyConfers::Yes(_, acceptance) => Some(acceptance.0),
        _ => None,
    };
    let draft = pr::build_manifest(
        &pen,
        &pr::BuildManifest {
            target: &b.target,
            project: PROJECT,
            version: &b.version,
            manifest_hash: &b.hash,
            manifest_size: b.blob.len() as u64,
            head: &head,
            stands_on: stands_on.as_ref(),
            supersedes,
            cites: &[],
            asserted_at_ms,
        },
    )
    .expect("the build row");
    sign_with(key, &draft)
}

async fn build_statement(w: &World, b: &Built, asserted_at_ms: u64, supersedes: Option<&[u8]>) -> Vec<u8> {
    build_statement_by(w, &w.pipeline, b, asserted_at_ms, supersedes).await
}

/// `POST /v1/builds` with a signed statement: the status and the answer.
async fn post_statement(w: &World, statement: &[u8]) -> (StatusCode, serde_json::Value) {
    call(&w.app, post_json("/v1/builds", &serde_json::json!({ "statement": hex::encode(statement) }))).await
}

/// `PUT /v1/builds/{row}/manifest`: the status and the answer.
async fn put_manifest(w: &World, row: &RowId, blob: &[u8]) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/v1/builds/{}/manifest", row.hex()))
        .header("content-type", "application/octet-stream")
        .body(Body::from(blob.to_vec()))
        .unwrap();
    call(&w.app, req).await
}

/// Register `b`'s row (asserted now) and put its blob; the statement.
async fn register_build(w: &World, b: &Built) -> Vec<u8> {
    let statement = build_statement(w, b, now_ms(), None).await;
    let (st, got) = post_statement(w, &statement).await;
    assert_eq!(st, StatusCode::CREATED, "the row is admitted: {got}");
    let row = RowId::of_statement(&statement).expect("the row id");
    let (st, got) = put_manifest(w, &row, &b.blob).await;
    assert_eq!(st, StatusCode::OK, "the blob is kept: {got}");
    statement
}

/// What `GET /v1/verify/binary-manifest/{version}` answers: the targets it
/// shows, sorted, or `None` for a 404.
async fn shown(w: &World, version: &str) -> Option<Vec<String>> {
    let req = Request::get(format!("/v1/verify/binary-manifest/{version}?project={PROJECT}")).body(Body::empty()).unwrap();
    let (st, body) = call(&w.app, req).await;
    match st {
        StatusCode::OK => Some(body["binaries"].as_object().expect("the binaries map").keys().cloned().collect()),
        StatusCode::NOT_FOUND => None,
        other => panic!("binary-manifest answered {other}: {body}"),
    }
}

/// The rows the edition-2 read lists for `version` and `target`.
async fn rows_listed(w: &World, version: &str, target: &str) -> Vec<serde_json::Value> {
    let req = Request::get(format!("/v1/builds/{PROJECT}/{version}?target={target}")).body(Body::empty()).unwrap();
    let (st, body) = call(&w.app, req).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    body["rows"].as_array().cloned().unwrap_or_default()
}

const OTHER: &str = "aarch64-apple-darwin";
const THIRD: &str = "x86_64-pc-windows-msvc";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_granted_pipeline_registers_a_build_and_reads_it_back_standing() {
    let w = world().await;
    let (blob, hash) = manifest_blob();

    // Before the grant: the node holds nothing about the pipeline, so it
    // tries a seat (none is reachable here) and then refuses by name.
    let (st, body, waits) = draft_until_settled(&w, &draft_body(&w, &hash, blob.len())).await;
    assert_eq!((st, body["refusal"].as_str()), (StatusCode::FORBIDDEN, Some("pipeline_not_granted")), "{body}");
    assert!(waits >= 1, "the first ask about an unheld pipeline answers 202 while a seat is tried");

    grant_pipeline(&w).await;

    // 1. the draft: the node supplies the head and the acceptance.
    let (st, body) = call(&w.app, post_json("/v1/builds/draft", &draft_body(&w, &hash, blob.len()))).await;
    assert_eq!(st, StatusCode::OK, "the draft for a granted pipeline: {body}");
    let hexed = |k: &str| hex::decode(body[k].as_str().expect("hex member")).expect("hex");
    let draft = Draft { protected: hexed("protected"), payload: hexed("payload"), sig_structure: hexed("sig_structure") };
    // The draft names the bundle in force for this node (persist 63.1 reads
    // a manifest's head against the grant's bundle).
    let in_force = ciris_server::registry_builds::bundle_in_force_for_node(&w.node)
        .await
        .expect("the root lane")
        .expect("one bundle in force for this node");
    assert!(
        draft.payload.windows(32).any(|win| win == in_force) || draft.sig_structure.windows(32).any(|win| win == in_force),
        "the drafted manifest names the bundle in force for this node"
    );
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

    // 5. the registry's old paths answer the same standing row in the old
    // shapes (crate::registry_legacy; Verify registry.rs at v23.16.1).
    let get = |p: String| Request::get(p).body(Body::empty()).unwrap();
    // The row and its blob arrived just now, so the old build paths hold the
    // version back (registry_legacy, "a version is shown whole"): 404, as
    // for a version never registered, though the edition-2 read above lists
    // the row standing.
    let (st, body) = call(&w.app, get(format!("/v1/verify/binary-manifest/{VERSION}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "a version inside the hold is not shown to old clients: {body}");
    let (st, body) = call(&w.app, get(format!("/v1/verify/function-manifest/{VERSION}/{TARGET}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    w.pass_the_hold();
    let (st, body) = call(&w.app, get(format!("/v1/verify/binary-manifest/{VERSION}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["version"].as_str(), Some(VERSION));
    assert_eq!(body["binaries"][TARGET].as_str(), Some(format!("sha256:{}", hex::encode([9u8; 32])).as_str()), "{body}");
    let (st, body) = call(&w.app, get(format!("/v1/verify/function-manifest/{VERSION}/{TARGET}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        body["functions"]["main"]["hash"].as_str(),
        Some(format!("sha256:{}", hex::encode([7u8; 32])).as_str()),
        "{body}"
    );
    assert_eq!(body["functions"]["main"]["size"].as_u64(), Some(16));
    for k in ["binary_hash", "binary_version", "generated_at", "manifest_hash", "signature", "target"] {
        assert!(body.get(k).is_some(), "function-manifest carries {k}: {body}");
    }
    let (st, body) = call(&w.app, get(format!("/v1/verify/function-manifests/{VERSION}?project={PROJECT}"))).await;
    assert_eq!((st, body["targets"][0].as_str()), (StatusCode::OK, Some(TARGET)), "{body}");
    let (st, _) = call(&w.app, get(format!("/v1/verify/binary-manifest/9.9.9?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "a version never registered on this mesh is 404, never an empty 200");
    let (st, body) = call(&w.app, get("/v1/revocation/deploy-fa7a731d1b27ae4a".into())).await;
    assert_eq!((st, body["revoked"].as_bool()), (StatusCode::OK, Some(false)), "{body}");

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

// ─── the old read paths, judged by a released client's own comparison ───────
//
// Found by the Bridge on 2026-12-22, the day the old registry was retired:
// the old read paths served hashes as bare hex, and every released Verify
// client compares `sha256:<hex>` STRINGS, so a correct manifest read as a
// mismatch on every file and function. The test that let it through checked
// this file's own reading of the shape. These run the CLIENT: Verify's
// `RegistryClient` over a real socket and its `verify_tree` on a real
// directory (ciris-verify-core, the version the server links; the rule is the
// same at every released tag from 5.1.3 to 25.2.0, per Verify's own reading).

/// Sign the draft the node hands out for `body` and post the statement; the
/// row id.
async fn register_row(w: &World, body: &serde_json::Value) -> RowId {
    let (st, got) = call(&w.app, post_json("/v1/builds/draft", body)).await;
    assert_eq!(st, StatusCode::OK, "the draft for {body}: {got}");
    let hexed = |k: &str| hex::decode(got[k].as_str().expect("hex member")).expect("hex");
    let draft = Draft { protected: hexed("protected"), payload: hexed("payload"), sig_structure: hexed("sig_structure") };
    let statement = sign_with(&w.pipeline, &draft);
    let row = RowId::of_statement(&statement).expect("the row id");
    let (st, got) = call(&w.app, post_json("/v1/builds", &serde_json::json!({ "statement": hex::encode(&statement) }))).await;
    assert_eq!(st, StatusCode::CREATED, "the statement is admitted: {got}");
    row
}

async fn put_blob(w: &World, row: &RowId, blob: Vec<u8>) {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/v1/builds/{}/manifest", row.hex()))
        .header("content-type", "application/octet-stream")
        .body(Body::from(blob))
        .unwrap();
    let (st, got) = call(&w.app, req).await;
    assert_eq!(st, StatusCode::OK, "the blob is kept: {got}");
}

/// Register a file tree of `files` (path, bytes) for `version` and `target`,
/// as `ciris-build-sign register-edition2 --tree` does; the row and the
/// blob's digest.
async fn register_tree(w: &World, version: &str, target: &str, files: &[(&str, &[u8])]) -> (RowId, [u8; 32]) {
    use ciris_verify_core::edition2::file_manifest as fm;
    let entries = files
        .iter()
        .map(|(path, bytes)| fm::FileEntry { path: (*path).to_owned(), size: bytes.len() as u64, sha256: Sha256::digest(bytes).into() })
        .collect();
    let tree = fm::FileManifest::new(PROJECT, version, target, "ciris-build-sign/test", entries).expect("a tree");
    let blob = fm::encode(&tree).expect("the tree encodes");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    let row = register_row(
        w,
        &serde_json::json!({
            "kind": "file_manifest", "project": PROJECT, "version": version, "target": target,
            "manifest_hash": hex::encode(hash), "manifest_size": blob.len(),
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [],
        }),
    )
    .await;
    put_blob(w, &row, blob).await;
    (row, hash)
}

fn write_tree(root: &std::path::Path, files: &[(&str, &[u8])]) {
    for (path, bytes) in files {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("the directory");
        std::fs::write(at, bytes).expect("a file");
    }
}

/// `sha256:` and 64 lowercase hex digits: the only form a client's string
/// comparison accepts (its own side is `format!("sha256:{}", hex::encode(..))`).
fn is_client_hash(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

const PYTHON_TREE: &str = "python-source-tree";
const IOS_TREE: &str = "ios-mobile-bundle";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_released_clients_tree_check_passes_on_the_served_build_record() {
    use ciris_verify_core::registry::RegistryClient;
    use ciris_verify_core::security::build_manifest::FileTreeExtras;
    use ciris_verify_core::tree_verify::{verify_tree, FailedFileKind, TreeVerifyRequest};

    let files: [(&str, &[u8]); 3] = [
        ("pkg/__init__.py", b"VERSION = '0.7.0'\n"),
        ("pkg/main.py", b"print('registry')\n"),
        ("README.txt", b"a tree for the registry test\n"),
    ];
    let w = world().await;
    grant_pipeline(&w).await;
    let (row, _blob_digest) = register_tree(&w, VERSION, PYTHON_TREE, &files).await;
    let base = serve(&w).await;
    let dir = TempDir::new();
    write_tree(dir.path(), &files);

    // The client's own fetch and parse of the build record.
    let client = RegistryClient::new(&base, std::time::Duration::from_secs(10)).expect("Verify's registry client");
    let build = client.get_build_by_version(PROJECT, VERSION).await.expect("the client reads and parses the build record");
    assert_eq!(build.build_id, row.hex());
    assert_eq!(build.file_manifest_count, 3);
    // The files sit inside `file_manifest_json: {"files": {..}}` (the client's
    // FileManifest is untagged, structured first: a flat map parses as empty).
    let served = build.file_manifest_json.files();
    assert_eq!(served.len(), 3, "the client's parse holds every file: {served:?}");
    for (path, bytes) in &files {
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        assert_eq!(served.get(*path), Some(&expected), "{path}");
        assert!(is_client_hash(&served[*path]), "{path}: {}", served[*path]);
    }
    let ordered: std::collections::BTreeMap<String, String> = served.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    // `file_manifest_hash` as the OLD registry wrote it (settled against its
    // records for twelve agent versions): SHA-256 of the compact JSON
    // `{"files":{…}}`, paths sorted, values prefixed. Built here by hand, not
    // through the server's helper.
    let h = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
    let literal = format!(
        "{{\"files\":{{\"README.txt\":\"sha256:{}\",\"pkg/__init__.py\":\"sha256:{}\",\"pkg/main.py\":\"sha256:{}\"}}}}",
        h(files[2].1),
        h(files[0].1),
        h(files[1].1)
    );
    assert_eq!(build.file_manifest_hash, format!("sha256:{}", h(literal.as_bytes())), "the old registry's construction");
    assert!(is_client_hash(&build.file_manifest_hash), "{}", build.file_manifest_hash);
    assert_ne!(
        build.file_manifest_hash,
        FileTreeExtras::compute_tree_hash(&ordered),
        "not Verify's compute_tree_hash: the old registry never served that"
    );

    // The client's own check of a real directory against what the node serves.
    let request = TreeVerifyRequest {
        root: dir.path().to_str().expect("a utf-8 path").to_owned(),
        include_roots: Vec::new(),
        exempt_dirs: Vec::new(),
        exempt_extensions: Vec::new(),
        project: PROJECT.to_owned(),
        binary_version: VERSION.to_owned(),
    };
    let ok = verify_tree(&request, &client).await.expect("the walk completes");
    assert_eq!(ok.registry_error, None, "{ok:?}");
    assert!(ok.valid, "a released client reads the registered tree as untampered: {ok:?}");
    assert_eq!((ok.files_checked, ok.files_passed), (3, 3), "{ok:?}");
    assert!(ok.failed_files.is_empty() && ok.missing_files.is_empty(), "{ok:?}");
    assert_eq!(ok.expected_total_hash.as_deref(), Some(build.file_manifest_hash.as_str()), "{ok:?}");
    // `registry_match` compares the client's own tree hash (compute_tree_hash)
    // with `file_manifest_hash`. The old registry served another
    // construction, so this flag read false against it for every released
    // agent, and reads the same here. Informational; printed, not asserted.
    println!(
        "verify_tree: valid={} registry_match={} (expected false, as against the old registry) total_hash={} expected_total_hash={:?}",
        ok.valid, ok.registry_match, ok.total_hash, ok.expected_total_hash
    );

    // The same check tells a changed file: the test can fail.
    std::fs::write(dir.path().join("pkg/main.py"), b"print('tampered')\n").expect("change one file");
    let bad = verify_tree(&request, &client).await.expect("the walk completes");
    assert!(!bad.valid, "one changed file: {bad:?}");
    assert_eq!(bad.files_passed, 2, "{bad:?}");
    let [only] = bad.failed_files.as_slice() else { panic!("one failed file: {bad:?}") };
    assert_eq!((only.path.as_str(), only.kind), ("pkg/main.py", FailedFileKind::Mismatch), "{only:?}");
    assert!(only.expected_hash.as_deref().is_some_and(is_client_hash), "{only:?}");
    std::fs::write(dir.path().join("pkg/main.py"), files[1].1).expect("put the file back");

    // NOT to be "fixed": Verify's older `file_integrity::check_full` compares
    // BARE hex, so it reads the prefixed form as a mismatch on every file. It
    // read the old registry's answer the same way (the old registry's
    // producer always wrote the prefix), and `verify_tree` above is the check
    // released agents run. Serving bare hex to satisfy this one would break
    // every `verify_tree` and every function check.
    let legacy = ciris_verify_core::security::file_integrity::FileManifest {
        version: build.version.clone(),
        generated_at: String::new(),
        files: ordered,
        manifest_hash: build.file_manifest_hash.clone(),
    };
    let old = ciris_verify_core::security::file_integrity::check_full(&legacy, dir.path());
    assert!(
        !old.integrity_valid && old.files_passed == 0,
        "check_full wants bare hex and is expected to fail on the form verify_tree needs: {old:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untargeted_read_answers_the_python_tree_not_the_newest() {
    let python: [(&str, &[u8]); 2] = [("ciris_engine/__init__.py", b"# the agent\n"), ("main.py", b"print('desktop')\n")];
    let ios: [(&str, &[u8]); 2] = [("Resources/app.py", b"print('ios')\n"), ("Resources/extra.py", b"# bundled\n")];
    let w = world().await;
    grant_pipeline(&w).await;
    // As the agent's release registers them: the Python tree, THEN the iOS one.
    let (py_row, _) = register_tree(&w, VERSION, PYTHON_TREE, &python).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let (ios_row, _) = register_tree(&w, VERSION, IOS_TREE, &ios).await;
    let get = |q: &str| Request::get(format!("/v1/builds/{VERSION}?project={PROJECT}{q}")).body(Body::empty()).unwrap();

    // An old client names no target: the Python tree, though the iOS one is newer.
    let (st, rec) = call(&w.app, get("")).await;
    assert_eq!(st, StatusCode::OK, "{rec}");
    assert_eq!(rec["build_id"].as_str(), Some(py_row.hex().as_str()), "the untargeted read is the Python tree: {rec}");
    assert!(rec["file_manifest_json"]["files"]["main.py"].is_string(), "{rec}");
    assert!(rec["file_manifest_json"]["files"].get("Resources/app.py").is_none(), "never the iOS tree's files: {rec}");

    // A named target answers that tree; one never registered is 404.
    let (st, rec) = call(&w.app, get(&format!("&target={IOS_TREE}"))).await;
    assert_eq!((st, rec["build_id"].as_str()), (StatusCode::OK, Some(ios_row.hex().as_str())), "{rec}");
    let (st, rec) = call(&w.app, get(&format!("&target={PYTHON_TREE}"))).await;
    assert_eq!((st, rec["build_id"].as_str()), (StatusCode::OK, Some(py_row.hex().as_str())), "{rec}");
    let (st, rec) = call(&w.app, get("&target=nope")).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "a target never registered is 404, not another target's tree: {rec}");

    // A version with one tree, of another target: that tree answers.
    let (only_row, _) = register_tree(&w, "0.7.1", IOS_TREE, &ios).await;
    let (st, rec) = call(&w.app, Request::get(format!("/v1/builds/0.7.1?project={PROJECT}")).body(Body::empty()).unwrap()).await;
    assert_eq!((st, rec["build_id"].as_str()), (StatusCode::OK, Some(only_row.hex().as_str())), "{rec}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_released_clients_function_check_reads_the_served_hashes() {
    use ciris_verify_core::registry::RegistryClient;

    // Two functions, each hashed from bytes this test holds, as a client
    // hashes the bytes it finds in its own mapped code.
    let bodies: [(&str, &[u8]); 2] = [("ciris_verify_init", b"\x55\x48\x89\xe5 init"), ("ciris_verify_sign", b"\x55\x48\x89\xe5 sign body")];
    let mut offset = 0u64;
    let leaves = bodies
        .iter()
        .map(|(name, bytes)| {
            let leaf = FunctionLeaf { name: (*name).to_owned(), offset, size: bytes.len() as u64, hash: Sha256::digest(bytes).into() };
            offset += bytes.len() as u64;
            leaf
        })
        .collect();
    let binary_hash = [0xA5u8; 32];
    let manifest = BinaryManifest::new(PROJECT, VERSION, TARGET, binary_hash, leaves, true, "ciris-manifest-tool/23.16.1").expect("a manifest");
    let blob = encode(&manifest).expect("the manifest encodes");
    let hash: [u8; 32] = Sha256::digest(&blob).into();

    let w = world().await;
    grant_pipeline(&w).await;
    let row = register_row(&w, &draft_body(&w, &hash, blob.len())).await;
    put_blob(&w, &row, blob).await;
    // The old build paths show a version once the hold has passed since its
    // last new arrival.
    w.pass_the_hold();
    let base = serve(&w).await;
    let client = RegistryClient::new(&base, std::time::Duration::from_secs(10)).expect("Verify's registry client");

    // The client's own fetch: it parses as its FunctionManifest, so every
    // member it requires is there (version, target, binary_hash,
    // binary_version, generated_at, functions, manifest_hash, signature).
    let served = client
        .get_function_manifest(PROJECT, VERSION, TARGET)
        .await
        .expect("the client reads and parses the function manifest");
    assert_eq!(served.target, TARGET);
    assert_eq!(served.binary_version, VERSION);
    assert_eq!(served.functions.len(), bodies.len(), "{:?}", served.functions.keys());
    for (name, bytes) in &bodies {
        let entry = served.functions.get(*name).unwrap_or_else(|| panic!("{name} is served"));
        // function_integrity.rs: `actual_hash = format!("sha256:{}", hex::encode(..))`,
        // then a constant-time compare of the two strings' bytes. So the
        // served string must be exactly this, lowercase.
        let actual_hash = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        assert!(
            ciris_verify_core::constant_time_eq(entry.hash.as_bytes(), actual_hash.as_bytes()),
            "{name}: served {:?}, a client computes {actual_hash:?}",
            entry.hash
        );
        assert!(is_client_hash(&entry.hash), "{name}: {}", entry.hash);
        assert_eq!(entry.size, bytes.len() as u64, "{name}");
    }
    assert!(is_client_hash(&served.binary_hash), "{}", served.binary_hash);

    // Known and NOT part of this check: a released client also verifies the
    // manifest's signature against the OLD registry's steward key
    // (`ciris-registry-main-v1`). On this mesh the signed object is the build
    // row (the pipeline's key, voiced and granted); the node holds no steward
    // key and serves no signature, so that check reads `signature_invalid`.
    // It is reported only: it stops nothing and no level reads it.
    assert_eq!(served.signature.classical_algorithm, "edition2-build-row");
    assert!(served.signature.classical.is_empty() && served.signature.pqc.is_empty());
    assert_eq!(served.signature.key_id, w.pipeline_pen.iss, "the signature names the pipeline whose row this is");
    // `metadata` is empty: `ciris-binary-manifest/1` carries no
    // `text_section_offset` (what Android's client computes its code address
    // from), so the node has none to serve. A known limit, not invented here.
    assert_eq!(served.metadata.text_section_offset, 0);

    // The binary manifest and the list of targets, parsed by the client too.
    let binaries = client.get_binary_manifest(PROJECT, VERSION).await.expect("the client parses the binary manifest");
    assert_eq!(binaries.version, VERSION);
    assert_eq!(binaries.binaries.get(TARGET), Some(&format!("sha256:{}", hex::encode(binary_hash))), "{binaries:?}");
    let targets = client.list_function_manifest_targets(PROJECT, VERSION).await.expect("the client parses the targets");
    assert!(format!("{targets:?}").contains(TARGET), "{targets:?}");
}

// ─── the real tool ──────────────────────────────────────────────────────────
//
// `ciris-build-sign` from the CIRISVerify release, as a process, against the
// routes on a real socket. Set `CIRIS_BUILD_SIGN_BIN` to the binary (the
// `build-tool/ciris-build-sign` of `ciris-verify-v23.16.1-build-tool-linux-
// x86_64.tar.gz`); without it these two tests say so and pass without
// running anything.

fn tool() -> Option<std::path::PathBuf> {
    match std::env::var_os("CIRIS_BUILD_SIGN_BIN") {
        Some(p) if !p.is_empty() => Some(p.into()),
        _ => {
            eprintln!("SKIPPED: CIRIS_BUILD_SIGN_BIN is not set; the real ciris-build-sign was not run");
            None
        }
    }
}

/// Serve the world's router on a loopback port; the base URL.
async fn serve(w: &World) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a loopback port");
    let addr = listener.local_addr().expect("the bound address");
    let app = w.app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// A directory of this test's own under the system temp dir, removed on drop.
struct TempDir(std::path::PathBuf, bool);

impl TempDir {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ciris-registry-builds-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temp dir");
        Self(dir, false)
    }

    /// A directory the caller named: made if absent and NOT removed on drop,
    /// so a second process can open what the first one left.
    fn kept(dir: std::path::PathBuf) -> Self {
        std::fs::create_dir_all(&dir).expect("the kept directory");
        Self(dir, true)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.1 {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// The pipeline's two seed files, as the tool reads them (32 raw bytes each).
fn seed_files(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let ed = dir.join("pipeline.ed25519.seed");
    let ml = dir.join("pipeline.mldsa65.seed");
    std::fs::write(&ed, [0x52u8; 32]).expect("write the Ed25519 seed");
    std::fs::write(&ml, [0x51u8; 32]).expect("write the ML-DSA-65 seed");
    (ed, ml)
}

async fn run_tool(bin: std::path::PathBuf, args: Vec<String>) -> (bool, String) {
    tokio::task::spawn_blocking(move || {
        let out = std::process::Command::new(&bin)
            .args(&args)
            .env_remove("REGISTRY_ADMIN_TOKEN")
            .env_remove("REGISTRY_URL")
            .output()
            .expect("the tool runs");
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    })
    .await
    .expect("the tool's thread")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_tool_registers_a_build_manifest_and_it_stands() {
    let Some(bin) = tool() else { return };
    let w = world().await;
    grant_pipeline(&w).await;
    let base = serve(&w).await;
    let dir = TempDir::new();
    let (ed, ml) = seed_files(dir.path());
    let (blob, hash) = manifest_blob();
    let manifest = dir.path().join("build.ciris-binary-manifest");
    std::fs::write(&manifest, &blob).expect("write the manifest blob");

    let args = [
        "register-edition2", "--server", &base, "--project", PROJECT, "--version", VERSION, "--target", TARGET,
        "--manifest", manifest.to_str().unwrap(), "--ed25519-seed", ed.to_str().unwrap(),
        "--mldsa-secret", ml.to_str().unwrap(), "--wait-secs", "30", "--poll-secs", "1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let (ok, text) = run_tool(bin, args).await;
    assert!(ok, "ciris-build-sign register-edition2 exits 0 against the node:\n{text}");

    let (st, body) = call(
        &w.app,
        Request::get(format!("/v1/builds/{PROJECT}/{VERSION}?target={TARGET}")).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().cloned().unwrap_or_default();
    let standing: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| r["stands"].as_bool() == Some(true) && r["blob_held"].as_bool() == Some(true))
        .collect();
    assert_eq!(standing.len(), 1, "one build row stands with its blob after the tool's run: {body}");
    assert_eq!(standing[0]["manifest_hash"].as_str(), Some(hex::encode(hash).as_str()));
    assert_eq!(standing[0]["pipeline"].as_str(), Some(w.pipeline_pen.iss.as_str()), "the tool's key is the granted pipeline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_tool_is_refused_for_an_ungranted_pipeline() {
    let Some(bin) = tool() else { return };
    let w = world().await; // no grant
    let base = serve(&w).await;
    let dir = TempDir::new();
    let (ed, ml) = seed_files(dir.path());
    let (blob, _) = manifest_blob();
    let manifest = dir.path().join("build.ciris-binary-manifest");
    std::fs::write(&manifest, &blob).expect("write the manifest blob");
    let args = [
        "register-edition2", "--server", &base, "--project", PROJECT, "--version", VERSION, "--target", TARGET,
        "--manifest", manifest.to_str().unwrap(), "--ed25519-seed", ed.to_str().unwrap(),
        "--mldsa-secret", ml.to_str().unwrap(), "--wait-secs", "10", "--poll-secs", "1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let (ok, text) = run_tool(bin, args).await;
    assert!(!ok, "the tool fails when the node refuses the draft:\n{text}");
    assert!(text.contains("pipeline_not_granted"), "the tool prints the node's refusal token:\n{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_tool_registers_a_file_tree_and_its_approval() {
    let Some(bin) = tool() else { return };
    const TREE_TARGET: &str = "python-source-tree";
    let w = world().await;
    grant_pipeline(&w).await;
    let base = serve(&w).await;
    let dir = TempDir::new();
    let (ed, ml) = seed_files(dir.path());
    let tree = dir.path().join("tree");
    std::fs::create_dir_all(tree.join("pkg")).expect("the tree");
    std::fs::write(tree.join("pkg/__init__.py"), b"VERSION = '0.7.0'\n").expect("a file");
    std::fs::write(tree.join("pkg/main.py"), b"print('registry')\n").expect("a file");
    std::fs::write(tree.join("README.txt"), b"a tree for the registry test\n").expect("a file");

    let args = [
        "register-edition2", "--server", &base, "--project", PROJECT, "--version", VERSION, "--target", TREE_TARGET,
        "--tree", tree.to_str().unwrap(), "--approve", "--ed25519-seed", ed.to_str().unwrap(),
        "--mldsa-secret", ml.to_str().unwrap(), "--wait-secs", "30", "--poll-secs", "1",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let (ok, text) = run_tool(bin, args).await;
    let (st, body) = call(
        &w.app,
        Request::get(format!("/v1/builds/{PROJECT}/{VERSION}?target={TREE_TARGET}")).body(Body::empty()).unwrap(),
    )
    .await;
    assert!(ok, "ciris-build-sign register-edition2 --tree --approve exits 0:\n{text}\nread-back: {st} {body}");
    assert_eq!(st, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().cloned().unwrap_or_default();
    let stands = |kind: &str| {
        rows.iter().any(|r| {
            r["kind"].as_str() == Some(kind) && r["stands"].as_bool() == Some(true) && r["blob_held"].as_bool() == Some(true)
        })
    };
    assert!(stands("file_manifest"), "the file-tree row stands with its blob held: {body}");
    assert!(stands("build_approval"), "the approval stands: {body}");

    // The old path: the newest standing tree, as Verify's BuildRecord.
    let (st, rec) = call(&w.app, Request::get(format!("/v1/builds/{VERSION}?project={PROJECT}")).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK, "{rec}");
    assert_eq!(rec["file_manifest_count"].as_u64(), Some(3), "{rec}");
    assert!(rec["file_manifest_json"]["files"]["pkg/main.py"].is_string(), "{rec}");
    // By hash: the tree BLOB's digest (`build_hash`). `file_manifest_hash` is
    // the tree hash a client computes, with its `sha256:` prefix, and is not
    // what this route looks a tree up by.
    let h = rec["build_hash"].as_str().expect("the tree blob's digest").to_owned();
    let (st, by_hash) = call(&w.app, Request::get(format!("/v1/builds/hash/{h}")).body(Body::empty()).unwrap()).await;
    assert_eq!((st, by_hash["build_id"].clone()), (StatusCode::OK, rec["build_id"].clone()), "{by_hash}");
}


// ─── a version is shown to old clients whole, or not at all ─────────────────
//
// registry_legacy, "A version is shown whole, or not at all". A 200 from
// `binary-manifest` that lacks a client's own target makes Verify report
// `binary_valid: false` over its good cached copy, and the agent stops
// itself; a 404 is harmless. So the old build paths answer a version only
// when every target a granted pipeline named is settled (a standing row with
// its blob held), and the hold has passed since the last NEW arrival of a
// build row or blob of that version.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_is_shown_to_old_clients_whole_and_only_after_the_hold() {
    let w = world().await;
    grant_pipeline(&w).await;
    let get = |p: String| Request::get(p).body(Body::empty()).unwrap();
    let a = built(VERSION, TARGET, [0xA1; 32]);
    let b = built(VERSION, OTHER, [0xB2; 32]);
    let c = built(VERSION, THIRD, [0xC3; 32]);

    // 1. One target of two lands, row and blob.
    let a_statement = register_build(&w, &a).await;
    // The edition-2 read lists it at once, standing...
    let listed = rows_listed(&w, VERSION, TARGET).await;
    assert!(
        listed.iter().any(|r| r["stands"].as_bool() == Some(true) && r["blob_held"].as_bool() == Some(true)),
        "the edition-2 read shows a row as soon as it stands: {listed:?}"
    );
    // ...and a file tree is answered at once too: the hold is for build sets.
    let tree: [(&str, &[u8]); 1] = [("main.py", b"print('tree')\n")];
    register_tree(&w, VERSION, PYTHON_TREE, &tree).await;
    let (st, rec) = call(&w.app, get(format!("/v1/builds/{VERSION}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::OK, "a tree is not held back: {rec}");
    // No old build path shows the version.
    for p in [
        format!("/v1/verify/binary-manifest/{VERSION}?project={PROJECT}"),
        format!("/v1/verify/function-manifest/{VERSION}/{TARGET}?project={PROJECT}"),
        format!("/v1/verify/function-manifests/{VERSION}?project={PROJECT}"),
    ] {
        let (st, body) = call(&w.app, get(p.clone())).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{p} inside the hold: {body}");
    }

    // The second target lands inside the hold: still hidden.
    w.advance(hold_ms() / 2);
    register_build(&w, &b).await;
    assert_eq!(shown(&w, VERSION).await, None, "both registered, the hold not over");
    // The hold runs from the LAST arrival: half a hold after the first is
    // not enough, a whole hold after the second is.
    w.advance(hold_ms() / 2 + 1_000);
    assert_eq!(shown(&w, VERSION).await, None, "a hold after the first arrival, half a hold after the last");
    w.advance(hold_ms() / 2);
    assert_eq!(shown(&w, VERSION).await, Some(vec![OTHER.to_owned(), TARGET.to_owned()]), "the whole version, in one answer");
    let (st, body) = call(&w.app, get(format!("/v1/verify/function-manifest/{VERSION}/{TARGET}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // 3. A repeat of a row and of a blob this node already holds leaves the
    // version showing and does not move the clock: anyone can re-send them.
    let (st, got) = post_statement(&w, &a_statement).await;
    assert!(st.is_success(), "a repeated row is answered, not refused: {st} {got}");
    let a_row = RowId::of_statement(&a_statement).unwrap();
    let (st, got) = put_manifest(&w, &a_row, &a.blob).await;
    assert_eq!((st, got["already_held"].as_bool()), (StatusCode::OK, Some(true)), "{got}");
    assert_eq!(shown(&w, VERSION).await.map(|t| t.len()), Some(2), "a repeat does not hide a version that shows");

    // 2. A late third target. Its row names a target with no blob yet: the
    // whole version is hidden at once...
    let c_statement = build_statement(&w, &c, now_ms(), None).await;
    let (st, got) = post_statement(&w, &c_statement).await;
    assert_eq!(st, StatusCode::CREATED, "{got}");
    assert_eq!(shown(&w, VERSION).await, None, "a named target without its blob hides the version");
    // ...and stays hidden however long the blob takes.
    w.pass_the_hold();
    assert_eq!(shown(&w, VERSION).await, None, "an unfinished upload stays hidden whatever the clock says");
    // The blob arrives: complete, and the hold runs from that arrival.
    let c_row = RowId::of_statement(&c_statement).unwrap();
    let (st, got) = put_manifest(&w, &c_row, &c.blob).await;
    assert_eq!(st, StatusCode::OK, "{got}");
    assert_eq!(shown(&w, VERSION).await, None, "complete, inside the hold of the last arrival");
    // The registry's clock is the wall clock plus what the test added, so
    // the margin must exceed the time a slow runner spends between the
    // arrival and this read (CI took over five seconds once: with a margin
    // of five the version showed "early").
    w.advance(hold_ms() - 600_000);
    assert_eq!(shown(&w, VERSION).await, None, "ten minutes before the hold ends");
    w.advance(601_000);
    let mut all = vec![OTHER.to_owned(), TARGET.to_owned(), THIRD.to_owned()];
    all.sort();
    assert_eq!(shown(&w, VERSION).await, Some(all), "all three, together");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rows_without_their_blobs_hide_the_version_whatever_the_clock_says() {
    let w = world().await;
    grant_pipeline(&w).await;
    let a = built(VERSION, TARGET, [0xA1; 32]);
    let b = built(VERSION, OTHER, [0xB2; 32]);

    // Rows first, as a publisher sends them: the rows say what the set is.
    let a_statement = build_statement(&w, &a, now_ms(), None).await;
    let b_statement = build_statement(&w, &b, now_ms(), None).await;
    for st in [&a_statement, &b_statement] {
        let (code, got) = post_statement(&w, st).await;
        assert_eq!(code, StatusCode::CREATED, "{got}");
    }
    // One blob of two.
    let (code, got) = put_manifest(&w, &RowId::of_statement(&a_statement).unwrap(), &a.blob).await;
    assert_eq!(code, StatusCode::OK, "{got}");
    w.pass_the_hold();
    w.pass_the_hold();
    assert_eq!(shown(&w, VERSION).await, None, "two targets named, one blob: never a 200, however long ago");

    // The second blob arrives: complete, then the hold from that arrival.
    let (code, got) = put_manifest(&w, &RowId::of_statement(&b_statement).unwrap(), &b.blob).await;
    assert_eq!(code, StatusCode::OK, "{got}");
    assert_eq!(shown(&w, VERSION).await, None, "complete, inside the hold");
    w.pass_the_hold();
    assert_eq!(shown(&w, VERSION).await, Some(vec![OTHER.to_owned(), TARGET.to_owned()]));

    // An older row of a target, left without its blob, does not hide the
    // version once a later row of that target SUPERSEDES it and stands with
    // its blob: one settled row settles the target.
    let stale = built(VERSION, THIRD, [0xD0; 32]);
    let stale_statement = build_statement(&w, &stale, now_ms(), None).await;
    let (code, got) = post_statement(&w, &stale_statement).await;
    assert_eq!(code, StatusCode::CREATED, "{got}");
    assert_eq!(shown(&w, VERSION).await, None, "a third target named, no blob");
    let fresh = built(VERSION, THIRD, [0xD1; 32]);
    let fresh_statement = build_statement(&w, &fresh, now_ms() + 1, Some(&stale_statement)).await;
    let (code, got) = post_statement(&w, &fresh_statement).await;
    assert_eq!(code, StatusCode::CREATED, "the superseding row: {got}");
    let (code, got) = put_manifest(&w, &RowId::of_statement(&fresh_statement).unwrap(), &fresh.blob).await;
    assert_eq!(code, StatusCode::OK, "{got}");
    let third = rows_listed(&w, VERSION, THIRD).await;
    println!("THIRD target, a stale row superseded by a row with its blob:");
    for r in &third {
        println!("  row {} stands={} blob_held={} refusal={} lacks={}", &r["row_id"].as_str().unwrap_or("")[..8], r["stands"], r["blob_held"], r["refusal"], r["lacks"]);
    }
    assert_eq!(third.len(), 2, "{third:?}");
    assert_eq!(third.iter().filter(|r| r["stands"].as_bool() == Some(true) && r["blob_held"].as_bool() == Some(true)).count(), 1, "{third:?}");
    w.pass_the_hold();
    let mut all = vec![OTHER.to_owned(), TARGET.to_owned(), THIRD.to_owned()];
    all.sort();
    assert_eq!(shown(&w, VERSION).await, Some(all), "the target is settled by its one standing row");
}

/// An outsider can sign rows only with a key no grant names. Such a row is
/// admitted by the statement door like any validly signed row; it must
/// neither name a target of the set nor move the clock, or anyone could hide
/// a version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ungranted_keys_rows_neither_hide_a_version_nor_move_its_clock() {
    let w = world().await;
    grant_pipeline(&w).await;
    let a = built(VERSION, TARGET, [0xA1; 32]);
    register_build(&w, &a).await;
    w.pass_the_hold();
    assert_eq!(shown(&w, VERSION).await, Some(vec![TARGET.to_owned()]));

    // A key with a key record on the node and no grant.
    let outsider = CompositeSigningKey::from_seeds(&[0x61; 32], &[0x62; 32]);
    let record = key_record_draft(outsider.public_key(), &["node"], now_ms() - 10_000, None, None).expect("the record draft");
    w.node.put_edition2_statement(&sign_with(&outsider, &record), None).await.expect("the outsider's key record is kept");
    // Its build row for a target the pipeline never named, and the blob.
    let junk = built(VERSION, THIRD, [0xEE; 32]);
    let junk_statement = build_statement_by(&w, &outsider, &junk, now_ms(), None).await;
    let (code, got) = post_statement(&w, &junk_statement).await;
    println!("an ungranted key's build row: POST /v1/builds answered {code} {got}");
    if code == StatusCode::CREATED {
        let row = RowId::of_statement(&junk_statement).unwrap();
        let (code, got) = put_manifest(&w, &row, &junk.blob).await;
        println!("its blob: PUT answered {code} {got}");
        for r in rows_listed(&w, VERSION, THIRD).await {
            println!("  listed: stands={} blob_held={} refusal={} lacks={}", r["stands"], r["blob_held"], r["refusal"], r["lacks"]);
            assert_ne!(r["stands"].as_bool(), Some(true), "an ungranted key's row never stands: {r}");
        }
    }
    // The version still shows, at once (the clock did not move), without the
    // junk target.
    assert_eq!(shown(&w, VERSION).await, Some(vec![TARGET.to_owned()]), "junk neither hides the version nor restarts its hold");
}

/// The open question (Persist and the Bridge, 2026-12-22): is a second row
/// in one slot (project, version, target), by the same granted pipeline,
/// equivocation? Verify's rule (`build_row_state`): two rows of a slot that
/// name the SAME blob are one build said twice, and both stand; two that
/// name DIFFERENT blobs with no `supersedes` link between them are
/// equivocation, and neither stands. The old build paths then hide the whole
/// version (the target is named and not settled) until the pipeline
/// supersedes. A stuck 404 is harmless; serving the version without that
/// target would stop its agents.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_row_in_one_slot_same_blob_stands_and_another_blob_is_equivocation() {
    let w = world().await;
    let granted_at = grant_pipeline_for(&w, &[PROJECT]).await;
    let print = |what: &str, rows: &[serde_json::Value]| {
        println!("{what}:");
        for r in rows {
            println!(
                "  row {} stands={} blob_held={} refusal={} lacks={}",
                &r["row_id"].as_str().unwrap_or("")[..8],
                r["stands"],
                r["blob_held"],
                r["refusal"],
                r["lacks"]
            );
        }
    };

    // (a) The same build registered twice with two asserted times (a run
    // repeated with a new `--asserted-at`), both after the pipeline's grant
    // and its acceptance.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let a = built(VERSION, TARGET, [0xA1; 32]);
    let t = now_ms();
    let first = build_statement(&w, &a, t - 10, None).await;
    let second = build_statement(&w, &a, t, None).await;
    assert_ne!(RowId::of_statement(&first).unwrap().hex(), RowId::of_statement(&second).unwrap().hex(), "two rows");
    for st in [&first, &second] {
        let (code, got) = post_statement(&w, st).await;
        assert_eq!(code, StatusCode::CREATED, "{got}");
    }
    let (code, got) = put_manifest(&w, &RowId::of_statement(&first).unwrap(), &a.blob).await;
    assert_eq!(code, StatusCode::OK, "{got}");
    let rows = rows_listed(&w, VERSION, TARGET).await;
    print("(a) one slot, two rows, the SAME blob, two asserted times", &rows);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|r| r["stands"].as_bool() == Some(true) && r["blob_held"].as_bool() == Some(true)),
        "the same build said twice is not equivocation: both rows stand: {rows:?}"
    );
    w.pass_the_hold();
    assert_eq!(shown(&w, VERSION).await, Some(vec![TARGET.to_owned()]), "(a) the version shows");

    // (c) A row signed with an asserted time BEFORE the pipeline's key
    // record and grant (a republished old build carries the time its
    // publisher fixes): the statement door keeps the statement (201), but no
    // build row comes of it. It is not listed, and its blob is not taken
    // (202, waiting on the row itself). So an old build must be republished
    // with an asserted time AFTER the pipeline key's record and grant.
    for (version, what, at, becomes_a_row) in [
        ("0.6.1", "one second before the key record and the grant", granted_at - 1_000, false),
        ("0.6.2", "half a second after them (before the owner binding)", granted_at + 500, true),
        ("0.6.3", "two seconds after them (after the owner binding)", granted_at + 2_000, true),
    ] {
        let b = built(version, TARGET, [0xC9; 32]);
        let st = build_statement(&w, &b, at, None).await;
        let row = RowId::of_statement(&st).unwrap();
        let (code, got) = post_statement(&w, &st).await;
        let (put_code, put_got) = put_manifest(&w, &row, &b.blob).await;
        let listed = rows_listed(&w, version, TARGET).await;
        println!("(c) a row asserted {what}: POST {code} {got}; PUT {put_code} {put_got}; listed {} row(s)", listed.len());
        print("    the listing", &listed);
        assert_eq!(code, StatusCode::CREATED, "the statement door keeps the statement: {got}");
        if becomes_a_row {
            assert_eq!(put_code, StatusCode::OK, "{what}: {put_got}");
            assert!(listed.iter().any(|r| r["stands"].as_bool() == Some(true)), "{what}: {listed:?}");
        } else {
            assert_eq!(put_code, StatusCode::ACCEPTED, "{what}: the blob waits on a row that never comes: {put_got}");
            assert!(listed.is_empty(), "{what}: no build row is listed: {listed:?}");
        }
    }

    // (b) Another version: one slot, two rows naming DIFFERENT blobs, no
    // supersedes link (a run repeated after a rebuild).
    let x = built("0.7.2", TARGET, [0xB1; 32]);
    let y = built("0.7.2", TARGET, [0xB2; 32]);
    let other = built("0.7.2", OTHER, [0xB3; 32]);
    register_build(&w, &other).await;
    let x_statement = register_build(&w, &x).await;
    w.pass_the_hold();
    let mut both = vec![OTHER.to_owned(), TARGET.to_owned()];
    both.sort();
    assert_eq!(shown(&w, "0.7.2").await, Some(both), "(b) before the second row: the version shows");
    let y_statement = register_build(&w, &y).await;
    let rows = rows_listed(&w, "0.7.2", TARGET).await;
    print("(b) one slot, two rows, DIFFERENT blobs, no supersedes", &rows);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|r| r["stands"].as_bool() != Some(true) && r["refusal"].as_str() == Some("build_manifest_equivocation")),
        "two blobs in one slot with no supersedes link: equivocation, neither stands: {rows:?}"
    );
    w.pass_the_hold();
    w.pass_the_hold();
    assert_eq!(
        shown(&w, "0.7.2").await,
        None,
        "(b) the slot's target is named and not settled: the whole version is hidden, never served without that target"
    );
    let _ = (x_statement, y_statement);
}

/// The arrivals record survives a restart: a node that was hiding a version
/// comes back hiding it; a node that lost the record hides every version
/// for a hold from its start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_does_not_show_what_was_hidden() {
    let w = world().await;
    grant_pipeline(&w).await;
    let a = built(VERSION, TARGET, [0xA1; 32]);
    register_build(&w, &a).await;
    assert_eq!(shown(&w, VERSION).await, None, "inside the hold");
    let file = w.home.path().join(ciris_server::registry_legacy::ARRIVALS_FILE);
    let text = std::fs::read_to_string(&file).expect("the arrivals record is on disk");
    assert!(text.contains(PROJECT) && text.contains(VERSION), "the arrival is recorded: {text}");

    // "Restart": a new router over the same store and home, a little later.
    let restart = |w: &World| {
        let upstream = Arc::new(FakeUpstream { asked: Arc::new(std::sync::atomic::AtomicUsize::new(0)), reachable: false });
        ciris_server::registry_builds::router_with_parts(Arc::clone(&w.node), upstream, Some(w.home.path()), w.clock())
    };
    let get = || Request::get(format!("/v1/verify/binary-manifest/{VERSION}?project={PROJECT}")).body(Body::empty()).unwrap();
    w.advance(hold_ms() / 2);
    let again = restart(&w);
    let (st, body) = call(&again, get()).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "the record was read: still inside the hold after a restart: {body}");
    w.advance(hold_ms() / 2 + 1_000);
    let (st, body) = call(&again, get()).await;
    assert_eq!(st, StatusCode::OK, "the hold from the arrival, across the restart: {body}");

    // The record lost: every version counts as arrived at that start.
    std::fs::remove_file(&file).expect("delete the arrivals record");
    let lost = restart(&w);
    let (st, body) = call(&lost, get()).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "no record: nothing this node holds is shown at the start: {body}");
    assert!(file.exists(), "the start is written down, so a second restart does not forget it");
    w.advance(hold_ms() / 2);
    let lost_again = restart(&w);
    let (st, _) = call(&lost_again, get()).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "half a hold after the start with no record, restarted again");
    w.advance(hold_ms() / 2 + 1_000);
    let (st, body) = call(&lost_again, get()).await;
    assert_eq!(st, StatusCode::OK, "a hold after the start with no record: {body}");
}

/// **A granted world held open for an outside tool** (run by hand): the
/// node of this file's tests, with the pipeline granted for the projects
/// named, served on a loopback port until the time runs out. For pointing
/// `ciris-build-sign register-edition2` and a validator at the old read
/// paths, to compare what they serve with the old registry's exact strings.
///
/// ```text
/// CIRIS_HOLD_PROJECT=ciris-agent,ciris-verify CIRIS_HOLD_PORT=7650 \
/// CIRIS_HOLD_DIR=/tmp/hold CIRIS_HOLD_SECS=3600 CIRIS_LEGACY_SET_HOLD_SECS=0 \
///   cargo test --features test-anchor --test registry_builds -- \
///   --ignored --nocapture serve_a_granted_world_for_an_outside_tool
/// ```
///
/// `CIRIS_LEGACY_SET_HOLD_SECS` is the server's own override of the old
/// build paths' set hold (registry_legacy; 900 s unless set): at `0` a build
/// row is shown as soon as it stands, so a validator need not wait 15 minutes.
///
/// It prints one line, `HOLD base=… ed25519_seed=… mldsa_seed=… projects=…
/// legacy_set_hold_secs=…`, when it is ready. The pipeline's key is this file's test key (the two
/// seed files it writes); the trust root is persist's test genesis. Nothing
/// here is a real key or reaches a real node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "serves a granted world for an outside tool; run by hand"]
async fn serve_a_granted_world_for_an_outside_tool() {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let projects: Vec<String> = env("CIRIS_HOLD_PROJECT").map_or_else(
        || vec![PROJECT.to_owned()],
        |list| list.split(',').map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()).collect(),
    );
    let port: u16 = env("CIRIS_HOLD_PORT").and_then(|p| p.parse().ok()).unwrap_or(7650);
    let secs: u64 = env("CIRIS_HOLD_SECS").and_then(|p| p.parse().ok()).unwrap_or(3600);
    let kept;
    let named_dir = env("CIRIS_HOLD_DIR").map(std::path::PathBuf::from);
    let dir = match &named_dir {
        Some(d) => {
            std::fs::create_dir_all(d).expect("the hold directory");
            d.clone()
        }
        None => {
            kept = TempDir::new();
            kept.path().to_owned()
        }
    };

    // With CIRIS_HOLD_DIR the store and the arrivals record live under it,
    // so this can be killed and started again on the same directory: a real
    // process restart (run by hand for the hold, 2026-12-22). The pipeline is
    // granted once, by the process that made the store.
    let reopened = named_dir.as_ref().is_some_and(|d| d.join("granted").exists());
    let w = match &named_dir {
        Some(d) => world_at(false, Some(d.join("world"))).await.0,
        None => world().await,
    };
    let named: Vec<&str> = projects.iter().map(String::as_str).collect();
    if !reopened {
        grant_pipeline_for(&w, &named).await;
    }
    // Every project named drafts, or this stops before anyone is pointed at it.
    for project in projects.iter().filter(|_| !reopened) {
        let body = serde_json::json!({
            "kind": "file_manifest", "project": project, "version": "0.0.0", "target": PYTHON_TREE,
            "manifest_hash": hex::encode([0u8; 32]), "manifest_size": 1,
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [],
        });
        let (st, got) = call(&w.app, post_json("/v1/builds/draft", &body)).await;
        assert_eq!(st, StatusCode::OK, "the grant confers {project}: {got}");
    }

    // On a real socket with the peer's address, so a loopback caller is this
    // device's own (600 requests a minute, not an unknown address's 60).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.expect("the hold port is free");
    let app = w.app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await;
    });
    let (ed, ml) = seed_files(&dir);
    if let Some(d) = &named_dir {
        std::fs::write(d.join("granted"), b"1").expect("the granted mark");
        // A binary manifest to register with the tool (`--manifest`): the old
        // build paths hold a version by its build-manifest rows.
        std::fs::write(d.join("build.ciris-binary-manifest"), manifest_blob().0).expect("the manifest blob");
    }
    println!(
        "HOLD base=http://127.0.0.1:{port} ed25519_seed={} mldsa_seed={} projects={} legacy_set_hold_secs={} reopened={reopened}",
        ed.display(),
        ml.display(),
        projects.join(","),
        ciris_server::registry_legacy::legacy_set_hold().as_secs()
    );
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
}

// ─── slice 2: a pipeline this node holds nothing about, and the limits ──────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_draft_for_an_unheld_pipeline_asks_a_seat_once_and_drafts_when_the_rows_land() {
    let (w, asked) = world_with(true).await;
    let (blob, hash) = manifest_blob();
    let body = draft_body(&w, &hash, blob.len());

    // Nothing is held about the pipeline: the node asks a seat and answers 202.
    let (st, got) = call(&w.app, post_json("/v1/builds/draft", &body)).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{got}");
    assert_eq!(got["lacks"][0].as_str(), Some("pipeline_rows"), "{got}");
    // Asking again while the rows are landing starts no second pull.
    for _ in 0..5 {
        let (st, got) = call(&w.app, post_json("/v1/builds/draft", &body)).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{got}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1, "one pull per pipeline");

    // The rows land (here: the test puts them, as the replication door would).
    grant_pipeline(&w).await;
    let (st, got) = call(&w.app, post_json("/v1/builds/draft", &body)).await;
    assert_eq!(st, StatusCode::OK, "once the grant is held the draft is answered: {got}");
    assert!(got["sig_structure"].is_string(), "{got}");
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pipeline_no_seat_knows_is_refused_and_not_asked_about_again() {
    let (w, asked) = world_with(false).await;
    let (blob, hash) = manifest_blob();
    let body = draft_body(&w, &hash, blob.len());
    let (st, got, _) = draft_until_settled(&w, &body).await;
    assert_eq!((st, got["refusal"].as_str()), (StatusCode::FORBIDDEN, Some("pipeline_not_granted")), "{got}");
    for _ in 0..10 {
        let (st, _) = call(&w.app, post_json("/v1/builds/draft", &body)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "a remembered miss is refused locally");
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1, "a miss is not pulled again inside its lifetime");
}

/// What an unknown address may read in a minute (`Limits` in
/// `src/registry_builds.rs`).
const READS_A_MINUTE: usize = 300;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_over_the_minutes_allowance_is_429_with_a_constant_retry_after() {
    let w = world().await;
    // Uploads have an allowance of their own, the smaller one.
    for i in 0..=60 {
        let (st, _) = call(&w.app, post_json("/v1/builds/draft", &serde_json::json!({}))).await;
        let want = if i < 60 { StatusCode::BAD_REQUEST } else { StatusCode::TOO_MANY_REQUESTS };
        assert_eq!(st, want, "draft {} of the minute", i + 1);
    }
    let read = format!("/v1/builds/{PROJECT}/{VERSION}?target={TARGET}");
    let mut last = None;
    for i in 0..=READS_A_MINUTE {
        let resp = w.app.clone().oneshot(Request::get(&read).body(Body::empty()).unwrap()).await.expect("answer");
        if i < READS_A_MINUTE {
            assert_eq!(resp.status(), StatusCode::OK, "request {} of the minute is served", i + 1);
        }
        last = Some(resp);
    }
    let resp = last.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers().get("retry-after").and_then(|v| v.to_str().ok()), Some("60"));
    for h in resp.headers().keys() {
        assert!(!h.as_str().to_ascii_lowercase().starts_with("x-ratelimit"), "no limiter state is sent: {h}");
    }
    let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["refusal"].as_str(), Some("rate_limited"), "{body}");
    assert_eq!(body["reason_id"].as_str(), Some("builds.rate_limited"), "{body}");
}

/// Behind this node's own proxy every request has one peer address. Each
/// caller still has its own allowance, and a caller cannot get a fresh one by
/// naming another address (CIRISServer#1012).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn callers_behind_the_nodes_proxy_are_limited_one_by_one() {
    let w = world().await;
    let read = format!("/v1/builds/{PROJECT}/{VERSION}?target={TARGET}");
    let ask = |peer: &str, headers: Vec<(&'static str, String)>| {
        let mut req = Request::get(&read);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let peer: std::net::SocketAddr = format!("{peer}:40000").parse().unwrap();
        let req = req.extension(axum::extract::ConnectInfo(peer)).body(Body::empty()).unwrap();
        let app = w.app.clone();
        async move { app.oneshot(req).await.expect("answer").status() }
    };
    let gateway = "172.18.0.1";
    // One caller spends its minute, claiming a new address each time.
    for i in 0..READS_A_MINUTE {
        let h = vec![("x-forwarded-for", format!("198.51.100.{}, 203.0.113.7", i % 250)), ("cf-connecting-ip", format!("198.51.100.{}", i % 250))];
        assert_eq!(ask(gateway, h).await, StatusCode::OK, "request {}", i + 1);
    }
    let spent = vec![("x-forwarded-for", "203.0.113.7".to_owned())];
    assert_eq!(ask(gateway, spent).await, StatusCode::TOO_MANY_REQUESTS);
    // Another caller through the same proxy has its own minute.
    let other = vec![("x-forwarded-for", "203.0.113.8".to_owned())];
    assert_eq!(ask(gateway, other).await, StatusCode::OK);
    // A caller that reaches the node directly is its socket address, whatever it claims.
    for i in 0..READS_A_MINUTE {
        let h = vec![("x-forwarded-for", format!("198.51.100.{}", i % 250))];
        assert_eq!(ask("203.0.113.9", h).await, StatusCode::OK, "direct request {}", i + 1);
    }
    let claim = vec![("x-forwarded-for", "198.51.100.200".to_owned())];
    assert_eq!(ask("203.0.113.9", claim).await, StatusCode::TOO_MANY_REQUESTS);
}
