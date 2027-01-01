//! **A node checks its own files against its registered build**
//! (CIRISServer#1091), on persist's test genesis with a granted pipeline, as
//! `tests/registry_builds.rs` stands one up.
//!
//! These tests do not re-test any rule of the record's standing or of
//! Verify's file comparison. They assert that the node finds the rows, shows
//! the standing Persist returns unchanged (a refusal and a wait among them),
//! hands real installed files to Verify's `check_file_tree` and shows its
//! reading (equal, caches only, a changed, missing or added file), and
//! answers `GET /v1/system/verify-status` in the shape settled with the
//! Client.
//!
//! Run: `cargo test --features test-anchor --test self_manifest`.
#![cfg(feature = "test-anchor")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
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
use ciris_server::self_manifest::{self as sm, InstalledTree, State, Subject};
use ciris_verify_core::edition2::file_manifest as fm;
use ciris_verify_core::edition2::{identity_ref, thumbprint};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PROJECT: &str = "ciris-server";
const VERSION: &str = "0.7.7";
const TARGET: &str = "wheel-x86_64-unknown-linux-gnu";
/// Another project's record, as a host checks it with `check_build`.
const AGENT: &str = "ciris-agent";
const AGENT_TARGET: &str = "python-source-tree";

/// What a wheel installs, as the release registers it: the package folder
/// and the folder of libraries the wheel repair tool put beside it.
const FILES: [(&str, &[u8]); 4] = [
    ("ciris_server/__init__.py", b"from ciris_server._native import *\n"),
    ("ciris_server/_native.abi3.so", b"\x7fELF not really a library, but bytes all the same"),
    ("ciris_server/cli.py", b"def main():\n    pass\n"),
    ("ciris_server.libs/libsqlite3-0a1b2c3d.so.0", b"a bundled shared library"),
];

fn signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "self-manifest").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("self-manifest-{seed}"),
        Some(Arc::new(mldsa)),
        Some("self-manifest".into()),
    ))
}

fn holder_pen(seed: u8) -> Pen {
    Pen { kid: kid_of(seed), iss: identity_ref_of(seed) }
}

fn pen_of(key: &CompositeSigningKey) -> Pen {
    let kid = thumbprint(key.public_key());
    Pen { kid, iss: identity_ref(&kid) }
}

fn sign_with(key: &CompositeSigningKey, d: &Draft) -> Vec<u8> {
    d.assemble(key.sign(&d.sig_structure).expect("the key signs"))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let resp = app.clone().oneshot(req).await.expect("the router answers");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024).await.expect("body");
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

fn post_json(path: &str, body: &serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// A temp directory removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ciris-self-manifest-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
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

/// An upstream that counts what it was asked and answers as told; this
/// test runs no mesh, so the rows a seat would send never land.
struct FakeUpstream {
    asked: Arc<AtomicUsize>,
    keys: std::sync::Mutex<Vec<String>>,
    reachable: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl ciris_server::registry_builds::Upstream for FakeUpstream {
    async fn rows_about(&self, key: &str) -> Result<(), String> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.keys.lock().unwrap().push(key.to_owned());
        if self.reachable.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err("no seat is reachable in this test".into())
        }
    }
}

struct World {
    node: Arc<Engine>,
    /// The build registry's routes, to register rows as the tool does.
    app: axum::Router,
    pipeline: CompositeSigningKey,
    pipeline_pen: Pen,
    asked: Arc<AtomicUsize>,
    upstream: Arc<FakeUpstream>,
    /// The installed tree (`site-packages`).
    site: TempDir,
}

async fn world() -> World {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(
        ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der(),
    );
    let node = Arc::new(Engine::with_signer_test_genesis(signer(0xD3), "sqlite::memory:").await.expect("a node on the test genesis"));
    node.register_self_federation_key("node", None, None).await.expect("the node's key record");
    let pipeline = CompositeSigningKey::from_seeds(&[0x61; 32], &[0x62; 32]);
    let pipeline_pen = pen_of(&pipeline);
    let asked = Arc::new(AtomicUsize::new(0));
    let upstream = Arc::new(FakeUpstream {
        asked: Arc::clone(&asked),
        keys: std::sync::Mutex::new(Vec::new()),
        reachable: std::sync::atomic::AtomicBool::new(true),
    });
    let app = ciris_server::registry_builds::router_with(Arc::clone(&node), Arc::clone(&upstream) as Arc<dyn ciris_server::registry_builds::Upstream>);
    let site = TempDir::new();
    for (path, bytes) in FILES {
        let at = site.path().join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }
    World { node, app, pipeline, pipeline_pen, asked, upstream, site }
}

fn subject(version: &str) -> Subject {
    Subject { project: PROJECT.into(), version: version.into(), target: TARGET.into() }
}

fn installed(w: &World) -> InstalledTree {
    InstalledTree {
        root: w.site.path().to_path_buf(),
        loaded_from: w.site.path().join("ciris_server/_native.abi3.so"),
        walk: sm::Walk::ListedDirectories,
    }
}

/// One check as a release makes it: the shipped pipeline hint, no wait for
/// rows to land (none can here).
async fn check(w: &World, version: &str) -> sm::Report {
    check_with(w, version, &[sm::PIPELINE_HINT]).await
}

async fn check_with(w: &World, version: &str, hints: &[&str]) -> sm::Report {
    let tree = installed(w);
    let ask = sm::Asking { upstream: w.upstream.as_ref(), hints, landing: std::time::Duration::ZERO };
    sm::check(&w.node, ask, &subject(version), Ok(&tree)).await
}

/// Key records, owner binding, the grant (holders 1 and 2 of 3) naming
/// `ciris-server`, and the owner's acceptance: as `tests/registry_builds.rs`.
async fn grant_pipeline(w: &World) {
    let node = &w.node;
    let base = now_ms() - 10_000;
    let owner_signer = signer(0xB4);
    let owner = Engine::with_signer_pre_genesis(owner_signer.clone(), "sqlite::memory:").await.expect("the owner's engine");
    let (okid, oiss) = signer_identity(&owner_signer).await.expect("the owner's identity");
    let owner_pen = Pen { kid: okid, iss: oiss };
    let okey = composite_public_key(&owner_signer).await.expect("the owner's key");
    let orec = key_record_draft(&okey, &["user"], 0, None, None).expect("the owner's record draft");
    node.put_edition2_statement(&owner.sign_draft(&orec).await.expect("signed"), None).await.expect("the owner's record");
    put_key_record(w, &w.pipeline, base).await;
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
    node.submit_owner_binding(&signed).await.expect("the binding is submitted");
    let voice = further_voice(&signed, &w.pipeline_pen).expect("the pipeline's voice draft");
    let second = node.submit_voice(&sign_with(&w.pipeline, &voice)).await.expect("the pipeline's voice");
    assert!(second.is_seated(), "the owner binding seats: {second:?}");
    let bundle = node.genesis_in_force().await.expect("the genesis").head.expect("one head").object_id;
    // The grant names the assistant's project too, for `check_build`'s test.
    let g = pipeline_grant(&holder_pen(1), &w.pipeline_pen.iss, &["infra:attest"], &[PROJECT, AGENT], &bundle, base)
        .expect("the grant draft");
    let g1 = sign_with(&test_key(1), &g);
    let g2 = sign_with(&test_key(2), &further_voice(&g1, &holder_pen(2)).expect("holder 2's voice"));
    for st in [&g1, &g2] {
        node.put_edition2_statement(st, None).await.expect("a holder's voice is kept");
    }
    let grant = RowId::of_statement(&g1).expect("the grant's row id");
    let acc = node.grant_acceptance_draft(&owner_pen.iss, &hex::encode(owner_pen.kid), &grant.hex()).await.expect("the acceptance draft");
    let acc = owner.sign_draft(&acc).await.expect("the owner signs the acceptance");
    node.submit_voice(&acc).await.expect("the acceptance is admitted");
}

async fn put_key_record(w: &World, key: &CompositeSigningKey, at: u64) {
    let rec = key_record_draft(key.public_key(), &["node"], at, None, None).expect("a record draft");
    w.node.put_edition2_statement(&sign_with(key, &rec), None).await.expect("the key record is kept");
}

/// The tree blob of `files` for `version`.
fn tree_blob(version: &str, files: &[(&str, &[u8])]) -> (Vec<u8>, [u8; 32]) {
    tree_blob_of(PROJECT, version, TARGET, files)
}

fn tree_blob_of(project: &str, version: &str, target: &str, files: &[(&str, &[u8])]) -> (Vec<u8>, [u8; 32]) {
    let entries = files
        .iter()
        .map(|(path, bytes)| fm::FileEntry { path: (*path).to_owned(), size: bytes.len() as u64, sha256: Sha256::digest(bytes).into() })
        .collect();
    let tree = fm::FileManifest::new(project, version, target, "ciris-build-sign/test", entries).expect("a tree");
    let blob = fm::encode(&tree).expect("the tree encodes");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    (blob, hash)
}

/// Draft, sign and post a row through the registry's routes; the row and
/// its statement.
async fn register_row(w: &World, body: &serde_json::Value) -> (RowId, Vec<u8>) {
    let (st, got) = call(&w.app, post_json("/v1/builds/draft", body)).await;
    assert_eq!(st, StatusCode::OK, "the draft for {body}: {got}");
    let hexed = |k: &str| hex::decode(got[k].as_str().expect("hex member")).expect("hex");
    let draft = Draft { protected: hexed("protected"), payload: hexed("payload"), sig_structure: hexed("sig_structure") };
    let statement = sign_with(&w.pipeline, &draft);
    let row = RowId::of_statement(&statement).expect("the row id");
    let (st, got) = call(&w.app, post_json("/v1/builds", &serde_json::json!({ "statement": hex::encode(&statement) }))).await;
    assert_eq!(st, StatusCode::CREATED, "the statement is admitted: {got}");
    (row, statement)
}

async fn put_blob(w: &World, row: &RowId, blob: Vec<u8>) -> StatusCode {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/v1/builds/{}/manifest", row.hex()))
        .header("content-type", "application/octet-stream")
        .body(Body::from(blob))
        .unwrap();
    call(&w.app, req).await.0
}

/// Register the file-tree row of `FILES` for `version` and put its blob, as
/// `ciris-build-sign register-edition2 --tree` does; the row, its statement
/// and the blob's digest.
async fn register_tree(w: &World, version: &str) -> (RowId, Vec<u8>, [u8; 32]) {
    let (blob, hash) = tree_blob(version, &FILES);
    let (row, statement) = register_row(
        w,
        &serde_json::json!({
            "kind": "file_manifest", "project": PROJECT, "version": version, "target": TARGET,
            "manifest_hash": hex::encode(hash), "manifest_size": blob.len(),
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [],
        }),
    )
    .await;
    assert_eq!(put_blob(w, &row, blob).await, StatusCode::OK, "the tree blob is kept");
    (row, statement, hash)
}

/// The pipeline's approval of the tree, citing the tree row, as `--approve`.
async fn approve(w: &World, version: &str, tree_row: &RowId, hash: &[u8; 32]) -> RowId {
    let (blob, _) = tree_blob(version, &FILES);
    register_row(
        w,
        &serde_json::json!({
            "kind": "build_approval", "project": PROJECT, "version": version, "target": TARGET,
            "manifest_hash": hex::encode(hash), "manifest_size": blob.len(),
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [tree_row.hex()],
        }),
    )
    .await
    .0
}

/// Register and approve `files` as `project` `version` `target`, as
/// `ciris-build-sign register-edition2 --tree --approve` does.
async fn register_and_approve(w: &World, project: &str, version: &str, target: &str, files: &[(&str, &[u8])]) -> RowId {
    let (blob, hash) = tree_blob_of(project, version, target, files);
    let size = blob.len();
    let (row, _) = register_row(
        w,
        &serde_json::json!({
            "kind": "file_manifest", "project": project, "version": version, "target": target,
            "manifest_hash": hex::encode(hash), "manifest_size": size,
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [],
        }),
    )
    .await;
    assert_eq!(put_blob(w, &row, blob).await, StatusCode::OK, "the tree blob is kept");
    register_row(
        w,
        &serde_json::json!({
            "kind": "build_approval", "project": project, "version": version, "target": target,
            "manifest_hash": hex::encode(hash), "manifest_size": size,
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [row.hex()],
        }),
    )
    .await;
    row
}

/// Registered, approved, granted: the whole release side.
async fn released(w: &World) -> (RowId, Vec<u8>, RowId) {
    grant_pipeline(w).await;
    let (tree_row, statement, hash) = register_tree(w, VERSION).await;
    let approval = approve(w, VERSION, &tree_row, &hash).await;
    (tree_row, statement, approval)
}

/// The tokens Persist's own reading gives (Verify's verdicts), to compare
/// the node's answer with.
async fn persists_tokens(w: &World, approval: Option<&RowId>) -> (String, Option<String>) {
    let list = w.node.file_trees_of(PROJECT, VERSION, Some(TARGET)).await.expect("the tree rows");
    let tree = list.iter().find(|e| e.standing.stands).or_else(|| list.first()).expect("a tree row is held").standing.token();
    let appr = match approval {
        Some(a) => Some(w.node.approval_standing(a).await.expect("the approval").standing.token()),
        None => None,
    };
    (tree, appr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_stands_and_is_approved_and_unchanged_files_read_verified() {
    let w = world().await;
    let (tree_row, _, approval) = released(&w).await;
    // Another package beside ours is not ours: Verify walks only the folders
    // the record lists.
    std::fs::create_dir_all(w.site.path().join("requests")).unwrap();
    std::fs::write(w.site.path().join("requests/__init__.py"), b"# another package\n").unwrap();
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::Verified, "self_manifest.verified"), "{r:?}");
    assert_eq!(r.row_id.as_deref(), Some(tree_row.hex().as_str()));
    // The standings, as Persist returned them, unchanged.
    let (tree, appr) = persists_tokens(&w, Some(&approval)).await;
    assert_eq!(r.standing.as_deref(), Some(tree.as_str()));
    assert_eq!(r.approval, appr);
    assert_eq!((r.standing.as_deref(), r.approval.as_deref()), (Some("stands"), Some("stands")));
    // Verify's reading, passed on.
    let f = r.files.as_ref().expect("Verify's reading");
    assert_eq!((f.token.as_str(), f.listed, f.matched, f.failed_count(), f.caches), ("equal", 4, 4, 0, 0), "{f:?}");
    assert!(r.checked_at.is_some());
    assert_eq!(w.asked.load(Ordering::SeqCst), 0, "nothing was fetched for rows already held");
    let m = r.to_json(true);
    assert_eq!((m["files"]["checked"].as_u64(), m["files"]["reason"].as_str()), (Some(4), Some("equal")), "{m}");
    assert!(m["files_failed_count"] == 0 && m["files_failed"] == serde_json::json!([]), "{m}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn python_caches_beside_unchanged_files_are_a_match_with_caches_not_a_fault() {
    let w = world().await;
    released(&w).await;
    let cache = w.site.path().join("ciris_server/__pycache__");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("__init__.cpython-312.pyc"), b"bytecode").unwrap();
    std::fs::write(cache.join("cli.cpython-312.pyc"), b"bytecode").unwrap();
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::FilesMatchWithCaches, "self_manifest.files_match_with_caches"), "{r:?}");
    let m = r.to_json(false);
    assert_eq!((m["files"]["caches"].as_u64(), m["files"]["reason"].as_str()), (Some(2), Some("not_equal")), "{m}");
    assert_eq!(m["files_failed_count"].as_u64(), Some(0), "a cache is not a failed file");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_changed_byte_is_a_mismatch_naming_the_file() {
    let w = world().await;
    released(&w).await;
    let at = w.site.path().join("ciris_server/cli.py");
    let mut bytes = std::fs::read(&at).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&at, bytes).unwrap();
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::Mismatch, "self_manifest.files_differ"), "{r:?}");
    let f = r.files.as_ref().unwrap();
    assert_eq!(f.paths, vec![("ciris_server/cli.py".to_owned(), "mismatched")]);
    assert_eq!(r.to_json(true)["files_failed"], serde_json::json!(["ciris_server/cli.py"]));
    assert!(r.to_json(false).get("files_failed").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_file_is_a_mismatch_naming_it() {
    let w = world().await;
    released(&w).await;
    std::fs::remove_file(w.site.path().join("ciris_server.libs/libsqlite3-0a1b2c3d.so.0")).unwrap();
    let r = check(&w, VERSION).await;
    assert_eq!(r.state, State::Mismatch, "{r:?}");
    assert_eq!(r.files.as_ref().unwrap().paths, vec![("ciris_server.libs/libsqlite3-0a1b2c3d.so.0".to_owned(), "missing")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_added_file_of_any_kind_is_a_mismatch_even_beside_caches() {
    let w = world().await;
    released(&w).await;
    std::fs::create_dir_all(w.site.path().join("ciris_server/__pycache__")).unwrap();
    std::fs::write(w.site.path().join("ciris_server/__pycache__/cli.cpython-312.pyc"), b"bytecode").unwrap();
    std::fs::write(w.site.path().join("ciris_server/extra.so"), b"a library nobody listed").unwrap();
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::Mismatch, "self_manifest.files_differ"), "{r:?}");
    let f = r.files.as_ref().unwrap();
    assert_eq!((f.unlisted, f.caches), (1, 1), "{f:?}");
    assert_eq!(f.paths, vec![("ciris_server/extra.so".to_owned(), "unlisted")]);
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_no_record_held_nobody_asked_waits_and_a_seat_asked_is_not_registered() {
    let w = world().await;
    // No seat can be asked: a wait, not "not registered".
    w.upstream.reachable.store(false, Ordering::SeqCst);
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::Waiting, "self_manifest.nobody_asked_yet"), "{r:?}");
    assert!(r.asked_about.is_empty() && r.standing.is_none() && r.files.is_none());
    assert_eq!(*w.upstream.keys.lock().unwrap(), vec![sm::PIPELINE_HINT.to_owned()], "the shipped hint is whom it asks");

    // A seat was asked about the hint and nothing landed: not registered,
    // never more (the hint is whom to ask, not a reason to trust).
    w.upstream.reachable.store(true, Ordering::SeqCst);
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::NotRegistered, "self_manifest.not_registered"), "{r:?}");
    assert_eq!(r.asked_about, vec![sm::PIPELINE_HINT.to_owned()]);

    // Another version's tree is held: its signer is asked about too, after
    // the hint (a later key works without a new release).
    grant_pipeline(&w).await;
    register_tree(&w, "0.7.6").await;
    let r = check(&w, VERSION).await;
    assert_eq!(r.state, State::NotRegistered, "{r:?}");
    assert_eq!(r.asked_about, vec![sm::PIPELINE_HINT.to_owned(), w.pipeline_pen.iss.clone()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_by_an_ungranted_key_is_not_taken() {
    use ciris_persist::ask::produce as pr;
    let w = world().await;
    grant_pipeline(&w).await;
    let stranger = CompositeSigningKey::from_seeds(&[0x71; 32], &[0x72; 32]);
    put_key_record(&w, &stranger, now_ms() - 5_000).await;
    let (blob, hash) = tree_blob(VERSION, &FILES);
    let head = ciris_server::registry_builds::bundle_in_force_for_node(&w.node).await.expect("the root lane").expect("a bundle");
    let draft = pr::file_manifest(
        &pen_of(&stranger),
        &pr::FileManifest {
            target: TARGET,
            project: PROJECT,
            version: VERSION,
            manifest_hash: &hash,
            manifest_size: blob.len() as u64,
            head: &head,
            stands_on: None,
            cites: &[],
            supersedes: None,
            asserted_at_ms: now_ms(),
        },
    )
    .expect("the row");
    let statement = sign_with(&stranger, &draft);
    let kept = w.node.put_edition2_statement(&statement, None).await;
    println!("an ungranted key's tree row at the door: {kept:?}");
    let row = RowId::of_statement(&statement).unwrap();
    println!("its blob: {}", put_blob(&w, &row, blob).await);

    // The stranger is even the hint: a hint is whom to ask, never trust.
    let hint = pen_of(&stranger).iss;
    let r = check_with(&w, VERSION, &[hint.as_str()]).await;
    assert!(!matches!(r.state, State::Verified | State::FilesMatchWithCaches), "{r:?}");
    assert!(r.files.is_none(), "no file is compared against a row that does not stand: {r:?}");
    if r.row_id.is_some() {
        // Held: Persist's word for it, unchanged, and not a standing one.
        let (tree, _) = persists_tokens(&w, None).await;
        assert_eq!(r.standing.as_deref(), Some(tree.as_str()));
        assert!(tree.starts_with("refused:") || tree.starts_with("waiting:"), "{tree}");
    } else {
        assert_eq!(r.state, State::NotRegistered);
    }
}

/// What Verify's Level 1 rests on: the very blob the row names, with the standing the
/// store reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn this_builds_manifest_is_handed_over_as_the_store_reads_it() {
    use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
    let w = world().await;
    grant_pipeline(&w).await;
    let triple = ciris_server::own_build::build_target(TARGET).unwrap();
    assert_eq!(ciris_server::own_build::held(&w.node, PROJECT, VERSION, triple).await, Ok(None));
    let leaves = vec![FunctionLeaf { name: "f".into(), offset: 64, size: 16, hash: [7; 32] }];
    let m = BinaryManifest::new(PROJECT, VERSION, triple, [9; 32], leaves, true, "test/1").expect("a manifest");
    let blob = encode(&m).unwrap();
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    let (row, _) = register_row(
        &w,
        &serde_json::json!({
            "kind": "build_manifest", "project": PROJECT, "version": VERSION, "target": triple,
            "manifest_hash": hex::encode(hash), "manifest_size": blob.len(),
            "pipeline_key_id": w.pipeline_pen.iss, "cites": [],
        }),
    )
    .await;
    assert_eq!(put_blob(&w, &row, blob.clone()).await, StatusCode::OK);
    let b = ciris_server::own_build::held(&w.node, PROJECT, VERSION, triple).await.unwrap().expect("held");
    assert_eq!((b.manifest.as_str(), b.stands, b.row_id.as_deref()), (hex::encode(&blob).as_str(), true, Some(row.hex().as_str())), "{b:?}");
    let read = b.read();
    assert!(read.stands && read.refused.is_none() && read.running.is_some(), "Verify reads it: {read:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_without_its_approval_waits_and_compares_nothing() {
    let w = world().await;
    grant_pipeline(&w).await;
    register_tree(&w, VERSION).await;
    let r = check(&w, VERSION).await;
    assert_eq!((r.state, r.reason_id), (State::Waiting, "self_manifest.approval_not_held"), "{r:?}");
    assert_eq!(r.standing.as_deref(), Some("stands"));
    assert!(r.approval.is_none() && r.files.is_none(), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_row_is_shown_in_the_records_words_and_never_verified() {
    let w = world().await;
    let (_, statement, approval) = released(&w).await;
    assert_eq!(check(&w, VERSION).await.reason_id, "self_manifest.verified");
    // The pipeline withdraws its tree row.
    let wd = ciris_persist::ask::produce::claim_withdraw(&w.pipeline_pen, &statement, None, now_ms()).expect("the withdrawal");
    let kept = w.node.put_edition2_statement(&sign_with(&w.pipeline, &wd), None).await;
    println!("the pipeline's withdrawal of its tree row: {kept:?}");
    let r = check(&w, VERSION).await;
    let (tree, _) = persists_tokens(&w, Some(&approval)).await;
    assert_eq!(r.standing.as_deref(), Some(tree.as_str()), "the record's word, unchanged");
    assert!(tree.starts_with("refused:"), "a withdrawn row does not stand: {tree}");
    assert_eq!(tree, "refused:build_manifest_withdrawn", "the pipeline's withdrawal is read as one");
    assert_eq!((r.state, r.reason_id), (State::NotRegistered, "self_manifest.record_withdrawn"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_status_answers_at_once_in_the_settled_shape_and_refreshes_at_most_once_a_minute() {
    let w = world().await;
    released(&w).await;
    let up: Arc<dyn ciris_server::registry_builds::Upstream> = Arc::clone(&w.upstream) as _;
    let check = sm::SelfCheck::with(
        Arc::clone(&w.node),
        up,
        vec![sm::PIPELINE_HINT],
        std::time::Duration::ZERO,
        subject(VERSION),
        Ok(installed(&w)),
    );
    let app = ciris_server::health::verify_status_router(Arc::clone(&w.node), "SOFTWARE_ONLY".into(), Arc::clone(&check));
    let get = |ip: [u8; 4], q: &str| {
        let mut req = Request::get(format!("/v1/system/verify-status{q}")).body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 40_000))));
        req
    };
    const STRANGER: [u8; 4] = [203, 0, 113, 7];
    const HERE: [u8; 4] = [127, 0, 0, 1];

    // Before any check: waiting (the node will check by itself), and the
    // other fields as settled with the Client.
    let (st, body) = call(&app, get(STRANGER, "")).await;
    assert_eq!(st, StatusCode::OK);
    let d = &body["data"];
    assert_eq!(d["loaded"].as_bool(), Some(true));
    assert_eq!(d["binary_ok"].as_bool(), Some(false), "no self-check runs, none is claimed");
    assert_eq!(d["binary_self_check"].as_str(), Some("unavailable:not_run"));
    assert_eq!(d["registry_ok"].as_bool(), Some(true), "registry_ok keeps its meaning: the key is registered");
    assert!(d.get("file_integrity_ok").is_none(), "the file check lives in `manifest` only");
    assert!(d["verify_version"].as_str().is_some_and(|v| v.split('.').count() == 3), "{d}");
    assert_eq!(d["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(d["manifest"]["state"].as_str(), Some("waiting"), "{body}");
    assert_eq!(d["manifest"]["reason_id"].as_str(), Some("self_manifest.not_checked_yet"));

    // `?refresh=true` starts one check and answers at once; a second inside
    // the minute starts nothing.
    let (st, _) = call(&app, get(STRANGER, "?refresh=true")).await;
    assert_eq!(st, StatusCode::OK);
    let m = wait_checked(&app, get(STRANGER, "")).await;
    assert_eq!((m["state"].as_str(), m["reason_id"].as_str()), (Some("verified"), Some("self_manifest.verified")), "{m}");
    assert!(!check.refresh(), "a second refresh inside the minute starts nothing");
    let (st, body) = call(&app, get(STRANGER, "?refresh=true&x=%zz")).await;
    assert_eq!((st, body["data"]["manifest"]["checked_at"].clone()), (StatusCode::OK, m["checked_at"].clone()), "the last result, at once");

    // A stranger gets the count; this device gets the paths (none here).
    assert!(m.get("files_failed").is_none() && m["files_failed_count"] == 0, "{m}");
    let (_, body) = call(&app, get(HERE, "")).await;
    assert_eq!(body["data"]["manifest"]["files_failed"], serde_json::json!([]), "{body}");
}

/// Read verify-status until its manifest carries a finished check.
async fn wait_checked(app: &axum::Router, req: Request<Body>) -> serde_json::Value {
    let uri = req.uri().clone();
    let ci = req.extensions().get::<ConnectInfo<SocketAddr>>().copied();
    for _ in 0..100 {
        let mut r = Request::get(uri.clone()).body(Body::empty()).unwrap();
        if let Some(ci) = ci {
            r.extensions_mut().insert(ci);
        }
        let (_, body) = call(app, r).await;
        let m = body["data"]["manifest"].clone();
        if !m["checked_at"].is_null() {
            return m;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no check finished within 10 s");
}

// ─── a host's own tree: `ciris_server.check_build`'s code ───────────────────

/// The assistant's tree, as its release registers it.
const AGENT_FILES: [(&str, &[u8]); 3] = [
    ("ciris_engine/__init__.py", b"VERSION = '3.0.11'\n"),
    ("ciris_engine/logic/run.py", b"def run():\n    pass\n"),
    ("ciris_adapters/api/adapter.py", b"class Adapter: ...\n"),
];

async fn check_agent(w: &World, version: &str, root: &std::path::Path, walk: sm::Walk) -> sm::Report {
    let subject = Subject { project: AGENT.into(), version: version.into(), target: AGENT_TARGET.into() };
    sm::check_build(&w.node, w.upstream.as_ref(), &subject, root, walk, std::time::Duration::ZERO).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_build_reads_another_projects_tree_by_the_same_code() {
    let w = world().await;
    grant_pipeline(&w).await;
    let row = register_and_approve(&w, AGENT, "3.0.11", AGENT_TARGET, &AGENT_FILES).await;
    let root = TempDir::new();
    for (path, bytes) in AGENT_FILES {
        let at = root.path().join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }

    // Equal.
    let r = check_agent(&w, "3.0.11", root.path(), sm::Walk::ListedDirectories).await;
    assert_eq!((r.state, r.reason_id), (State::Verified, "self_manifest.verified"), "{r:?}");
    assert_eq!(r.row_id.as_deref(), Some(row.hex().as_str()));
    let doc = r.to_json_for_host();
    assert_eq!((doc["project"].as_str(), doc["target"].as_str()), (Some(AGENT), Some(AGENT_TARGET)));
    assert_eq!(doc["files"]["checked"].as_u64(), Some(3));

    // One changed file: named in full, with its class, for the host.
    std::fs::write(root.path().join("ciris_engine/logic/run.py"), b"def run():\n    raise SystemExit\n").unwrap();
    let r = check_agent(&w, "3.0.11", root.path(), sm::Walk::ListedDirectories).await;
    assert_eq!((r.state, r.reason_id), (State::Mismatch, "self_manifest.files_differ"), "{r:?}");
    let doc = r.to_json_for_host();
    assert_eq!(doc["files_failed"], serde_json::json!(["ciris_engine/logic/run.py"]), "{doc}");
    assert_eq!(doc["files_failed_by_class"]["mismatched"], serde_json::json!(["ciris_engine/logic/run.py"]), "{doc}");

    // No record of that version: a seat is asked about the project's hint.
    let r = check_agent(&w, "9.9.9", root.path(), sm::Walk::ListedDirectories).await;
    assert_eq!((r.state, r.reason_id), (State::NotRegistered, "self_manifest.not_registered"), "{r:?}");
    assert_eq!(r.asked_about.first().map(String::as_str), sm::hints_for(AGENT).first().copied(), "the assistant's hint first");
    assert!(r.asked_about.contains(&w.pipeline_pen.iss), "and the signer of a held tree of the project");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_build_walks_an_app_folder_whole_when_asked() {
    let w = world().await;
    grant_pipeline(&w).await;
    // An app folder: a file at its own top level beside the package.
    let files: [(&str, &[u8]); 2] = [("main.py", b"import ciris_engine\n"), ("ciris_engine/__init__.py", b"# engine\n")];
    register_and_approve(&w, AGENT, "3.0.12", AGENT_TARGET, &files).await;
    let root = TempDir::new();
    for (path, bytes) in files {
        let at = root.path().join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }
    let r = check_agent(&w, "3.0.12", root.path(), sm::Walk::WholeRoot).await;
    assert_eq!((r.state, r.reason_id), (State::Verified, "self_manifest.verified"), "{r:?}");
    // Walking only the listed folders cannot speak for a loose top-level
    // file's neighbours: Verify says so, and the node shows it.
    let r = check_agent(&w, "3.0.12", root.path(), sm::Walk::ListedDirectories).await;
    assert_eq!((r.state, r.reason_id), (State::NotCheckable, "self_manifest.record_unusable"), "{r:?}");
    assert_eq!(r.files.as_ref().map(|f| f.token.as_str()), Some("not_checked:occupied_root_not_walked"));
    // Something added anywhere in a whole-root walk is unlisted.
    std::fs::write(root.path().join("extra.py"), b"x").unwrap();
    let r = check_agent(&w, "3.0.12", root.path(), sm::Walk::WholeRoot).await;
    assert_eq!(r.state, State::Mismatch, "{r:?}");
}
