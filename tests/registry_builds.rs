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
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream = Arc::new(FakeUpstream { asked: Arc::clone(&asked), reachable });
    let app = ciris_server::registry_builds::router_with(Arc::clone(&node), upstream);
    (World { node, app, pipeline, pipeline_pen }, asked)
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
    let (st, body) = call(&w.app, get(format!("/v1/verify/binary-manifest/{VERSION}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["version"].as_str(), Some(VERSION));
    assert_eq!(body["binaries"][TARGET].as_str(), Some(format!("sha256:{}", hex::encode([9u8; 32])).as_str()), "{body}");
    let (st, body) = call(&w.app, get(format!("/v1/verify/function-manifest/{VERSION}/{TARGET}?project={PROJECT}"))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["functions"]["main"]["hash"].as_str(), Some(hex::encode([7u8; 32]).as_str()), "{body}");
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
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ciris-registry-builds-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
    let h = rec["file_manifest_hash"].as_str().expect("the tree's digest").to_owned();
    let (st, by_hash) = call(&w.app, Request::get(format!("/v1/builds/hash/{h}")).body(Body::empty()).unwrap()).await;
    assert_eq!((st, by_hash["build_id"].clone()), (StatusCode::OK, rec["build_id"].clone()), "{by_hash}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sixty_first_request_in_a_minute_is_429_with_a_constant_retry_after() {
    let w = world().await;
    let read = format!("/v1/builds/{PROJECT}/{VERSION}?target={TARGET}");
    let mut last = None;
    for i in 0..61 {
        let resp = w.app.clone().oneshot(Request::get(&read).body(Body::empty()).unwrap()).await.expect("answer");
        if i < 60 {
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
    for i in 0..60 {
        let h = vec![("x-forwarded-for", format!("198.51.100.{i}, 203.0.113.7")), ("cf-connecting-ip", format!("198.51.100.{i}"))];
        assert_eq!(ask(gateway, h).await, StatusCode::OK, "request {}", i + 1);
    }
    let spent = vec![("x-forwarded-for", "203.0.113.7".to_owned())];
    assert_eq!(ask(gateway, spent).await, StatusCode::TOO_MANY_REQUESTS);
    // Another caller through the same proxy has its own minute.
    let other = vec![("x-forwarded-for", "203.0.113.8".to_owned())];
    assert_eq!(ask(gateway, other).await, StatusCode::OK);
    // A caller that reaches the node directly is its socket address, whatever it claims.
    for i in 0..60 {
        let h = vec![("x-forwarded-for", format!("198.51.100.{i}"))];
        assert_eq!(ask("203.0.113.9", h).await, StatusCode::OK, "direct request {}", i + 1);
    }
    let claim = vec![("x-forwarded-for", "198.51.100.200".to_owned())];
    assert_eq!(ask("203.0.113.9", claim).await, StatusCode::TOO_MANY_REQUESTS);
}
