//! **A build registered on any node is on every serve node** (owner,
//! 2026-12-22: "make sure a manifest uploaded to any node, canonical or not,
//! by a blessed key, flows to the canonicals and replicates to all 3 (if
//! there were more than 10-20 or so it would not replicate to all but at 3 it
//! should be 100%)").
//!
//! The old registry is retired; the registry names reach the serve nodes by
//! multi-A DNS, so a build that stands on one serve node and not on another
//! is a 404 for a client at random.
//!
//! Four nodes in one process, each with its own store and edge mesh on
//! loopback, on persist's test genesis: three serve nodes (`s1`, `s2`, `s3`,
//! seated by a later bundle two of the three test holders voice, as the
//! ceremony of 2026-12-20 seated the registry nodes) and one ordinary node
//! (`d`). The links are real edge sessions; nothing is carried by the test.
//!
//! - **Case A**: a build manifest (with its blob), a file-tree manifest
//!   (blob), its approval, and a second, large file-tree manifest are
//!   registered on `s1` through the registry's routes. Read on `s2` and `s3`
//!   over live links.
//! - **Case B**: the same kinds registered on the ordinary node `d`. Read on
//!   all three serve nodes.
//! - **Case C**: `s2`'s mesh is stopped and started (new links) and read
//!   again.
//! - **The pull**: on `s2`, which holds the rows without their blobs, edge's
//!   `blobs().pull(row, None)` is called from the test, per row kind, with
//!   nothing signed by hand first; then whether `s1` wrote its own custody
//!   receipt (`here`) for the blob; and, only where the blob did not arrive,
//!   again after `s1`'s `here` is signed by hand. (Is the fix "a serve node
//!   pulls when such a row is admitted", and does it need signing code?)
//!
//! The serve nodes' meshes are started again once the later bundle seats
//! them, so each starts as a serve node: it shapes by default (class Seat,
//! offering) and is given the serve-node list. Cases A and B therefore run
//! over the links three shaping serve nodes agree with each other; the mesh
//! start lines and edge's `shape` counters are printed.
//!
//! Two ways to hold the pipeline's rows (`BUILDS3_PIPELINE_ROWS`):
//! `registrar` (default): only the node a build is registered on is given the
//! pipeline's key record, owner binding, grant and acceptance by hand, and
//! the others hold what replication brought. `everywhere`: every node is
//! given them by hand first (production on persist 63.2.1, where an
//! acceptance never travels: CIRISPersist#1357).
//!
//! The test ASSERTS the requirement and prints each node's state first.
//!
//! **Recorded 2026-12-22** (edge 47.6.1 / persist 63.3.0, and edge 47.5.4 /
//! persist 63.2.1), the same on both unless said:
//! - the build, file-tree and approval ROWS reach every node over live links
//!   in seconds, between shaping serve nodes too;
//! - no BLOB travels: nothing lists a build's blob as owed, so no node asks;
//! - a pull by a build-manifest or an approval row is refused at once
//!   (`blob_row_not_a_file`); a pull by a file-tree row is planned and then
//!   parks, because the holder never signs its own custody receipt (`here`)
//!   after a registry upload, and a `here` signed by hand on the holder does
//!   not reach the puller;
//! - so a row that arrived does not stand anywhere but where it was
//!   registered, and the registry's old read paths answer 404 there;
//! - on persist 63.2.1 a node that lacks the owner's acceptance (it never
//!   travels there) answers the read 202 and the old paths 503;
//! - the store refuses a file-tree blob over 1 MiB (`inline blob size …
//!   exceeds deployment cap`), although the registry takes up to 8 MiB.
//!
//! Run: `RUST_MIN_STACK=67108864 cargo test --features test-anchor --test
//! builds_on_all_seats -- --ignored --nocapture`.
#![cfg(feature = "test-anchor")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ciris_crypto::composite::CompositeSigningKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, pipeline_grant, BindingScope, Pen};
use ciris_persist::ceremony::{bundle_voice_draft, Hint};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::fixture_genesis::{identity_ref_of, kid_of, test_key};
use ciris_persist::federation::edition2::genesis;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_server::ceremony_seat::{seat_bundle_terms, NewSeat};
use ciris_server::ceremony_sign::{seed_signer, sign};
use ciris_server::mesh_runtime::{MeshRuntime, MeshStart};
use ciris_verify_core::edition2::build_manifest::{encode, BinaryManifest, FunctionLeaf};
use ciris_verify_core::edition2::file_manifest::{encode as encode_tree, FileEntry, FileManifest};
use ciris_verify_core::edition2::{identity_ref, thumbprint};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PROJECT: &str = "ciris-harness";
const VERSION_A: &str = "0.7.0";
const VERSION_B: &str = "0.7.1";
const TARGET: &str = "x86_64-unknown-linux-gnu";
const TREE_TARGET: &str = "python-source-tree";
const LARGE_TARGET: &str = "python-source-tree-large";
const PIN: &str = "424242";

/// How long a row and its blob are given to reach another node over a live
/// link.
const TRAVEL: Duration = Duration::from_secs(120);
/// How long a pull the test starts is given.
const PULL_WAIT: Duration = Duration::from_secs(60);

/// Every node's log lines (one process), kept in a file so the mesh's start
/// lines can be read back.
fn log_file() -> PathBuf {
    PathBuf::from("/tmp/claude-1000").join(format!("builds3-{}.log", std::process::id()))
}

fn capture_logs() {
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    let path = log_file();
    let file = std::fs::File::create(&path).expect("the log file");
    let file = std::sync::Mutex::new(file);
    let writer = BoxMakeWriter::new(move || {
        let f = file.lock().unwrap().try_clone().expect("a handle on the log file");
        Box::new(f) as Box<dyn std::io::Write + Send>
    });
    let _ = tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .try_init();
}

/// The log lines that contain `needle`, shortened.
fn log_lines(needle: &str, width: usize) -> Vec<String> {
    std::fs::read_to_string(log_file())
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(needle))
        .map(|l| l.chars().take(width).collect())
        .collect()
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
}

fn node_signer(seed: u8, alias: &str) -> Arc<LocalSigner> {
    let pqc = Arc::new(MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0x55; 32], format!("{alias}-pqc")).expect("pqc seed"));
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        alias.to_owned(),
        Some(pqc),
        Some(format!("{alias}-pqc")),
    ))
}

fn person_signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "builds3").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        format!("builds3-{seed}"),
        Some(Arc::new(mldsa)),
        Some("builds3".into()),
    ))
}

fn holder_pen(seed: u8) -> Pen {
    Pen { kid: kid_of(seed), iss: identity_ref_of(seed) }
}

fn sign_with(key: &CompositeSigningKey, d: &Draft) -> Vec<u8> {
    d.assemble(key.sign(&d.sig_structure).expect("the key signs"))
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = PathBuf::from("/tmp/claude-1000").join(format!(
        "builds3-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp home");
    dir
}

/// One request to a router, as this device's own caller.
async fn call(app: &axum::Router, mut req: Request<Body>) -> (StatusCode, Value) {
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.clone().oneshot(req).await.expect("the router answers");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 32 * 1024 * 1024).await.expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn post_json(path: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

/// No seat is asked by the registry in this test: what a node holds about a
/// pipeline is what the test put or replication brought.
struct NoUpstream;

#[async_trait::async_trait]
impl ciris_server::registry_builds::Upstream for NoUpstream {
    async fn rows_about(&self, _key: &str) -> Result<(), String> {
        Err("no seat is asked in this test".into())
    }
}

struct Node {
    name: &'static str,
    home: PathBuf,
    engine: Arc<Engine>,
    key: String,
    listen: SocketAddr,
    bootstrap: Vec<SocketAddr>,
    owned: bool,
    mesh: Arc<MeshRuntime>,
    transport: ciris_persist::ceremony::BindTransport,
    app: axum::Router,
}

fn mesh_start(home: &std::path::Path, key: &str, listen: SocketAddr, bootstrap: Vec<SocketAddr>, owned: bool) -> MeshStart {
    MeshStart {
        identity_dir: home.join("identity"),
        data_dir: home.join("data"),
        key_id: key.to_owned(),
        listen: Some(listen),
        bootstrap,
        ws: Default::default(),
        serve_nodes: Vec::new(),
        announced: true,
        owned,
        mail_host: None,
        call_ports: None,
        choices: None,
        interfaces: Vec::new(),
        transport: false,
        port_mapping: false,
    }
}

/// A node on the test genesis with its own store, claimed by a person minted
/// on it (as `tests/rooms_support` claims one), its mesh started.
async fn node(name: &'static str, seed: u8, listen: SocketAddr, bootstrap: Vec<SocketAddr>) -> Node {
    let home = temp_home(name);
    std::env::set_var("CIRIS_HOME", &home);
    let seed_dir = home.join("user_seeds");
    std::fs::create_dir_all(&seed_dir).unwrap();
    let alias = format!("b3-{name}-node");
    let signer = node_signer(seed, &alias);
    let node_ed_b64 = base64::engine::general_purpose::STANDARD
        .encode(SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes());
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let engine = Arc::new(Engine::with_signer_test_genesis(signer, &dsn).await.expect("an engine on the test genesis"));
    let key = engine.local_derived_key_id().await.expect("node id");
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = key.clone();
    ciris_server::register_self_key(&engine, &cfg).await.expect("register_self_key");

    // The claim (an owner binding at `self`), as the two-node suites make it.
    let setup = ciris_server::identity::router(Arc::clone(&engine), alias.clone(), seed_dir.clone()).merge(
        ciris_server::auth::bootstrap::router(Arc::clone(&engine), Default::default(), key.clone(), node_ed_b64.clone(), Some(PIN.into()), None),
    );
    let owner_alias = format!("b3-{name}-owner");
    let (st, minted) = call(&setup, post_json("/v1/self/identity", &json!({ "backend": "software", "key_id": owner_alias }))).await;
    let mut owned = false;
    if st == StatusCode::OK {
        let person = ciris_server::identity::hardware_user_local_signer(
            ciris_server::identity::UserIdentityBackend::Software,
            &owner_alias,
            seed_dir.clone(),
        )
        .await
        .expect("re-open the person's key");
        let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_string()).collect();
        match ciris_server::auth::ownership::build_signed_owner_binding(&engine, &person, &key, &scopes, "self").await {
            Ok(binding) => {
                let (st, claimed) = call(
                    &setup,
                    post_json(
                        "/v1/setup/root",
                        &json!({
                            "key_id": key,
                            "pubkey_ed25519_base64": node_ed_b64,
                            "cohort_scope": "self",
                            "claim_pin": PIN,
                            "owner_binding": binding,
                        }),
                    ),
                )
                .await;
                owned = st == StatusCode::CREATED;
                if !owned {
                    println!("{name}: the claim answered {st}: {claimed}");
                }
            }
            Err(e) => println!("{name}: no owner binding was built: {e:#}"),
        }
    } else {
        println!("{name}: the person was not minted ({st}): {minted}");
    }

    let mesh = MeshRuntime::start(Arc::clone(&engine), mesh_start(&home, &key, listen, bootstrap.clone(), owned))
        .await
        .expect("mesh start step")
        .unwrap_or_else(|| panic!("{name}: edge refused the mesh start (see the log)"));
    // The transport this mesh runs on (a process-wide cell the last start wrote).
    let transport = ciris_server::mesh_runtime::own_bind_transport().expect("the transport of the mesh just started");
    let app = ciris_server::registry_builds::router_with(Arc::clone(&engine), Arc::new(NoUpstream));
    println!("{name}: node {key} listen {listen} owned={owned}");
    Node { name, home, engine, key, listen, bootstrap, owned, mesh, transport, app }
}

/// The pipeline's standing, as signed statements any node's doors take.
struct PipelineRows {
    owner_record: Vec<u8>,
    pipeline_record: Vec<u8>,
    binding: Vec<u8>,
    binding_voice: Vec<u8>,
    grant_1: Vec<u8>,
    grant_2: Vec<u8>,
    acceptance: Vec<u8>,
}

struct Pipeline {
    key: CompositeSigningKey,
    pen: Pen,
}

fn pipeline() -> Pipeline {
    let key = CompositeSigningKey::from_seeds(&[0x51; 32], &[0x52; 32]);
    let kid = thumbprint(key.public_key());
    Pipeline { key, pen: Pen { kid, iss: identity_ref(&kid) } }
}

/// Stand the pipeline up on `n` (the recipe of `tests/registry_builds.rs`)
/// and keep every statement, so another node can be given the same rows.
async fn grant_pipeline(n: &Node, p: &Pipeline) -> PipelineRows {
    let node = &n.engine;
    let base = now_ms() - 10_000;
    let owner_signer = person_signer(0xB2);
    let owner = Engine::with_signer_pre_genesis(owner_signer.clone(), "sqlite::memory:").await.expect("the owner's engine");
    let (okid, oiss) = signer_identity(&owner_signer).await.expect("the owner's identity");
    let owner_pen = Pen { kid: okid, iss: oiss };
    let okey = composite_public_key(&owner_signer).await.expect("the owner's key");
    let orec = key_record_draft(&okey, &["user"], 0, None, None).expect("the owner's record draft");
    let owner_record = owner.sign_draft(&orec).await.expect("the owner signs its record");
    node.put_edition2_statement(&owner_record, None).await.expect("the owner's key record is kept");
    let prec = key_record_draft(p.key.public_key(), &["node"], base, None, None).expect("the pipeline's record draft");
    let pipeline_record = sign_with(&p.key, &prec);
    node.put_edition2_statement(&pipeline_record, None).await.expect("the pipeline's key record is kept");

    let draft = node
        .owner_binding_draft(
            &p.pen.iss,
            &["infra:attest".to_owned()],
            &owner_pen.iss,
            &hex::encode(owner_pen.kid),
            &BindingScope::Federation,
            None,
            base + 1_000,
        )
        .await
        .expect("the binding draft");
    let binding = owner.sign_draft(&draft).await.expect("the owner signs the binding");
    node.submit_owner_binding(&binding).await.expect("the binding is submitted");
    let binding_voice = sign_with(&p.key, &further_voice(&binding, &p.pen).expect("the pipeline's voice draft"));
    let second = node.submit_voice(&binding_voice).await.expect("the pipeline's voice is submitted");
    assert!(second.is_seated(), "the owner binding seats once the pipeline key voices it: {second:?}");

    let bundle = node.genesis_in_force().await.expect("the genesis in force").head.expect("one head").object_id;
    let g = pipeline_grant(&holder_pen(1), &p.pen.iss, &["infra:attest"], &[PROJECT], &bundle, base).expect("the grant draft");
    let grant_1 = sign_with(&test_key(1), &g);
    let grant_2 = sign_with(&test_key(2), &further_voice(&grant_1, &holder_pen(2)).expect("holder 2's voice"));
    for st in [&grant_1, &grant_2] {
        node.put_edition2_statement(st, None).await.expect("a holder's voice is kept");
    }
    let grant = RowId::of_statement(&grant_1).expect("the grant's row id");
    let acc = node
        .grant_acceptance_draft(&owner_pen.iss, &hex::encode(owner_pen.kid), &grant.hex())
        .await
        .expect("the acceptance draft");
    let acceptance = owner.sign_draft(&acc).await.expect("the owner signs the acceptance");
    node.submit_voice(&acceptance).await.expect("the acceptance is admitted");
    println!(
        "pipeline {} stood up on {}: grant {} acceptance {}",
        p.pen.iss,
        n.name,
        &grant.hex()[..8],
        RowId::of_statement(&acceptance).map(|r| r.hex()[..8].to_owned()).unwrap_or_default()
    );
    PipelineRows { owner_record, pipeline_record, binding, binding_voice, grant_1, grant_2, acceptance }
}

/// Give `n` the pipeline's rows by hand, through the same doors.
async fn place_pipeline(n: &Node, r: &PipelineRows) {
    let e = &n.engine;
    let mut said = Vec::new();
    let put = |name: &str, out: String| format!("{name}={out}");
    said.push(put("owner_record", e.put_edition2_statement(&r.owner_record, None).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    said.push(put("pipeline_record", e.put_edition2_statement(&r.pipeline_record, None).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    said.push(put("binding", e.submit_owner_binding(&r.binding).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    said.push(put("binding_voice", e.submit_voice(&r.binding_voice).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    said.push(put("grant_1", e.put_edition2_statement(&r.grant_1, None).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    said.push(put("grant_2", e.put_edition2_statement(&r.grant_2, None).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    said.push(put("acceptance", e.submit_voice(&r.acceptance).await.map(|_| "ok".into()).unwrap_or_else(|x| x.to_string())));
    println!("{}: the pipeline's rows placed by hand: {}", n.name, said.join(" "));
}

fn draft_body(p: &Pipeline, kind: &str, version: &str, target: &str, hash: &[u8; 32], size: usize, cites: &[String]) -> Value {
    json!({
        "kind": kind,
        "project": PROJECT,
        "version": version,
        "target": target,
        "manifest_hash": hex::encode(hash),
        "manifest_size": size,
        "pipeline_key_id": p.pen.iss,
        "cites": cites,
    })
}

/// Ask for a draft until the answer is not "waiting"; the status and body.
async fn draft_until_settled(app: &axum::Router, body: &Value) -> (StatusCode, Value) {
    for _ in 0..50 {
        let (st, got) = call(app, post_json("/v1/builds/draft", body)).await;
        if st != StatusCode::ACCEPTED {
            return (st, got);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    call(app, post_json("/v1/builds/draft", body)).await
}

/// Can `n` draft for the pipeline now (does it hold the grant AND the
/// acceptance)? The status and the refusal or what it lacks.
async fn can_draft(n: &Node, p: &Pipeline) -> String {
    let (st, got) = draft_until_settled(&n.app, &draft_body(p, "build_manifest", "9.9.9", TARGET, &[1; 32], 1, &[])).await;
    match st.as_u16() {
        200 => "200".into(),
        202 => format!("202 lacks {}", got["lacks"]),
        s => format!("{s} {}", got["refusal"].as_str().unwrap_or("?")),
    }
}

/// Register one row on `n` as the tool does: draft, sign, post, put the blob.
async fn register(
    n: &Node,
    p: &Pipeline,
    kind: &str,
    version: &str,
    target: &str,
    hash: &[u8; 32],
    size: usize,
    blob: Option<&[u8]>,
    cites: &[String],
) -> Result<RowId, String> {
    let (st, body) = draft_until_settled(&n.app, &draft_body(p, kind, version, target, hash, size, cites)).await;
    if st != StatusCode::OK {
        return Err(format!("{}: draft {kind} answered {st}: {body}", n.name));
    }
    let hexed = |k: &str| hex::decode(body[k].as_str().expect("hex member")).expect("hex");
    let draft = Draft { protected: hexed("protected"), payload: hexed("payload"), sig_structure: hexed("sig_structure") };
    let statement = sign_with(&p.key, &draft);
    let row = RowId::of_statement(&statement).ok_or("no row id")?;
    let (st, body) = call(&n.app, post_json("/v1/builds", &json!({ "statement": hex::encode(&statement) }))).await;
    if st != StatusCode::CREATED {
        return Err(format!("{}: post {kind} answered {st}: {body}", n.name));
    }
    if let Some(bytes) = blob {
        let req = Request::builder()
            .method("PUT")
            .uri(format!("/v1/builds/{}/manifest", row.hex()))
            .header("content-type", "application/octet-stream")
            .body(Body::from(bytes.to_vec()))
            .unwrap();
        let (st, body) = call(&n.app, req).await;
        if st != StatusCode::OK {
            return Err(format!("{}: put the {kind} blob ({} bytes) answered {st}: {body}", n.name, bytes.len()));
        }
    }
    Ok(row)
}

fn manifest_blob(version: &str) -> (Vec<u8>, [u8; 32]) {
    let m = BinaryManifest::new(
        PROJECT,
        version,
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

/// A file-tree manifest of `files` entries (a few bytes each of content).
fn tree_blob(version: &str, target: &str, files: usize) -> (Vec<u8>, [u8; 32]) {
    let entries = (0..files)
        .map(|i| FileEntry {
            path: format!("pkg/sub{:03}/module_{i:06}.py", i % 257),
            size: 17 + (i as u64 % 4096),
            sha256: Sha256::digest(format!("file {i}")).into(),
        })
        .collect();
    let m = FileManifest::new(PROJECT, version, target, "ciris-manifest-tool/23.16.1", entries).expect("a tree");
    let blob = encode_tree(&m).expect("the tree encodes");
    let hash: [u8; 32] = Sha256::digest(&blob).into();
    (blob, hash)
}

/// The rows of one registration.
#[derive(Clone)]
struct Registered {
    label: &'static str,
    kind: &'static str,
    version: &'static str,
    target: &'static str,
    row: RowId,
    has_blob: bool,
}

/// What a node says of one row: held, stands, blob_held, and what it lacks.
#[derive(Clone, Debug, Default, PartialEq)]
struct Seen {
    held: bool,
    stands: bool,
    blob_held: bool,
    note: String,
}

async fn see(n: &Node, r: &Registered) -> Seen {
    let (st, body) = call(&n.app, get(&format!("/v1/builds/{PROJECT}/{}?target={}", r.version, r.target))).await;
    if st != StatusCode::OK {
        // The read itself did not answer (202: it waits on a row this node
        // lacks). Is the statement in the store at all?
        let voices = n.engine.federation_directory().edition2_voices(&r.row).await.map(|v| v.len()).unwrap_or(0);
        let why: String = body.to_string().chars().take(150).collect();
        return Seen { note: format!("the read answered {}: {why}; statements of the row in the store: {voices}", st.as_u16()), ..Seen::default() };
    }
    let rows = body["rows"].as_array().cloned().unwrap_or_default();
    match rows.iter().find(|x| x["row_id"].as_str() == Some(r.row.hex().as_str())) {
        // Not listed by the read: is the statement in the store at all?
        None => {
            let voices = n.engine.federation_directory().edition2_voices(&r.row).await.map(|v| v.len()).unwrap_or(0);
            Seen { note: format!("not listed by the read; statements of the row in the store: {voices}"), ..Seen::default() }
        }
        Some(x) => Seen {
            held: true,
            stands: x["stands"].as_bool() == Some(true),
            blob_held: x["blob_held"].as_bool() == Some(true),
            note: if x.get("lacks").is_some() {
                format!("lacks {}", x["lacks"])
            } else if x.get("refusal").is_some() {
                format!("refusal {}", x["refusal"])
            } else {
                String::new()
            },
        },
    }
}

/// Does the row meet the requirement on this node? An approval carries no
/// blob of its own.
fn met(r: &Registered, s: &Seen) -> bool {
    s.held && s.stands && (!r.has_blob || s.blob_held)
}

/// Wait up to [`TRAVEL`] for every row to meet the requirement on every
/// reader, on live links; each (node, row)'s last state and when it was first
/// held, first stood and first had its blob.
async fn travel(readers: &[&Node], rows: &[Registered]) -> BTreeMap<(String, &'static str), (Seen, [Option<f32>; 3])> {
    let t0 = Instant::now();
    let mut out: BTreeMap<(String, &'static str), (Seen, [Option<f32>; 3])> = BTreeMap::new();
    loop {
        let mut all = true;
        for n in readers {
            for r in rows {
                let s = see(n, r).await;
                let e = out.entry((n.name.to_owned(), r.label)).or_insert_with(|| (Seen::default(), [None; 3]));
                let at = t0.elapsed().as_secs_f32();
                for (i, hit) in [s.held, s.stands, s.blob_held].into_iter().enumerate() {
                    if hit && e.1[i].is_none() {
                        e.1[i] = Some(at);
                    }
                }
                all &= met(r, &s);
                e.0 = s;
            }
        }
        if all || t0.elapsed() >= TRAVEL {
            return out;
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
}

fn secs(t: Option<f32>) -> String {
    t.map_or_else(|| "-".to_owned(), |v| format!("{v:.0}s"))
}

fn print_table(title: &str, rows: &[Registered], t: &BTreeMap<(String, &'static str), (Seen, [Option<f32>; 3])>) {
    println!("\n=== {title} ===");
    println!("{:<5} {:<16} {:<8} {:<5} {:<6} {:<9} first held/stood/blob   note", "node", "row", "id", "held", "stands", "blob_held");
    for ((node, label), (s, at)) in t {
        let r = rows.iter().find(|r| r.label == *label).expect("the row");
        println!(
            "{:<5} {:<16} {:<8} {:<5} {:<6} {:<9} {:>4}/{:>4}/{:>4}          {}",
            node,
            label,
            &r.row.hex()[..8],
            s.held,
            s.stands,
            if r.has_blob { s.blob_held.to_string() } else { "n/a".to_owned() },
            secs(at[0]),
            secs(at[1]),
            secs(at[2]),
            s.note
        );
    }
}

/// The registry's old read paths on `n`, for `version`.
async fn legacy(n: &Node, version: &str) -> String {
    let (b, _) = call(&n.app, get(&format!("/v1/verify/binary-manifest/{version}?project={PROJECT}"))).await;
    let (f, _) = call(&n.app, get(&format!("/v1/verify/function-manifest/{version}/{TARGET}?project={PROJECT}"))).await;
    let (t, _) = call(&n.app, get(&format!("/v1/builds/{version}?project={PROJECT}"))).await;
    format!("binary-manifest {} function-manifest {} build-record(tree) {}", b.as_u16(), f.as_u16(), t.as_u16())
}

/// Edge's counters for row and blob traffic on `n` that are not zero.
fn counters(n: &Node) -> String {
    let t = n.mesh.metrics_totals();
    let pick: Vec<String> = t
        .iter()
        .filter(|(k, v)| **v > 0 && ["blob", "bulk", "repl", "advertise", "shape"].iter().any(|w| k.contains(w)))
        .map(|(k, v)| format!("{}={v}", k.trim_start_matches("mesh_")))
        .collect();
    pick.join(" ")
}

/// Start edge's pull of `row`'s bytes on `n` (no room) and wait for its end.
async fn pull(n: &Node, row: &RowId) -> String {
    let blobs = {
        let g = n.mesh.handle().await;
        match g.as_ref().and_then(|h| h.blobs()) {
            Some(b) => b,
            None => return "no Files plane".into(),
        }
    };
    let mut p = match blobs.pull(ciris_edge::store_port::RowId(row.0), None).await {
        Ok(p) => p,
        Err(e) => return format!("pull did not start: {e}"),
    };
    let parked = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let watcher = p.events().map(|mut ev| {
        let parked = Arc::clone(&parked);
        tokio::spawn(async move {
            while let Some(e) = ev.recv().await {
                let s = format!("{e:?}");
                if !s.starts_with("Progress") {
                    let mut g = parked.lock().unwrap();
                    if g.len() < 6 {
                        g.push(s.chars().take(90).collect());
                    }
                }
            }
        })
    });
    let t0 = Instant::now();
    let end = tokio::time::timeout(PULL_WAIT, p.done()).await;
    if let Some(w) = watcher {
        w.abort();
    }
    let events = parked.lock().unwrap().join(" | ");
    match end {
        Ok(e) => format!("ended {e:?} after {:.1}s; events: {events}", t0.elapsed().as_secs_f32()),
        Err(_) => format!("no end in {}s (parked); events: {events}", PULL_WAIT.as_secs()),
    }
}

/// The custody rows (`custody:*`) in `n`'s store that `n`'s own node key
/// signed: read from its database file, read-only.
fn own_custody_rows(n: &Node) -> String {
    custody_rows(n, n)
}

/// The custody rows in `store`'s database that `signer`'s node key signed.
fn custody_rows(store: &Node, signer: &Node) -> String {
    let db = store.home.join("ciris.db");
    let q = format!(
        "select family || ' ' || lower(hex(substr(row_id,1,4))) from ceg_statements where family like 'custody%' and (iss = '{k}' or author = '{k}');",
        k = signer.key
    );
    match std::process::Command::new("sqlite3").arg(format!("file:{}?mode=ro", db.display())).arg(q).output() {
        Ok(o) => {
            let rows: Vec<String> = String::from_utf8_lossy(&o.stdout).lines().map(str::to_owned).collect();
            format!("{} row(s) {:?} {}", rows.len(), rows, String::from_utf8_lossy(&o.stderr).trim())
        }
        Err(e) => format!("sqlite3 did not run: {e}"),
    }
}

/// Sign `n`'s own custody receipt (`here`) for the file row `row` by hand:
/// persist's draft, the node's pen, the statement door.
async fn sign_here(n: &Node, row: &RowId) -> String {
    use ciris_persist::ask::produce::RoomVoice;
    use ciris_persist::federation::custody_ack::CustodyState;
    let signer = match n.engine.composite_signer("builds3-here") {
        Ok(s) => s,
        Err(e) => return format!("no node signer: {e}"),
    };
    let (kid, iss) = match signer_identity(signer).await {
        Ok(x) => x,
        Err(e) => return format!("no node identity: {e}"),
    };
    let pen = Pen { kid, iss };
    let dir = n.engine.federation_directory();
    let draft = match ciris_persist::ask::blobs::own_receipt(dir.as_ref(), &pen, row, CustodyState::Here, RoomVoice::Public, now_ms()).await {
        Ok(d) => d,
        Err(e) => return format!("own_receipt refused: {e}"),
    };
    let st = match n.engine.sign_draft(&draft).await {
        Ok(s) => s,
        Err(e) => return format!("the node did not sign: {e}"),
    };
    match n.engine.put_edition2_statement(&st, None).await {
        Ok(_) => "signed and kept".into(),
        Err(e) => format!("the door refused the receipt: {e}"),
    }
}

async fn linked(a: &Node, others: &[&Node], secs_: u64) -> bool {
    let t0 = Instant::now();
    loop {
        let peers = a.mesh.attributed_peers();
        if others.iter().all(|o| peers.iter().any(|p| *p == o.key)) {
            return true;
        }
        if t0.elapsed().as_secs() >= secs_ {
            println!("{}: linked to {:?}, wanted {:?}", a.name, peers, others.iter().map(|o| o.name).collect::<Vec<_>>());
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Register the kinds of one case on `on`: a build manifest (blob), a file
/// tree (blob), its approval, and (case A) a large file tree.
async fn register_case(on: &Node, p: &Pipeline, version: &'static str, large: bool) -> Vec<Registered> {
    let mut rows = Vec::new();
    let (blob, hash) = manifest_blob(version);
    let row = register(on, p, "build_manifest", version, TARGET, &hash, blob.len(), Some(&blob), &[]).await.expect("the build manifest registers");
    rows.push(Registered { label: "build_manifest", kind: "build_manifest", version, target: TARGET, row, has_blob: true });
    let (tree, thash) = tree_blob(version, TREE_TARGET, 3);
    let trow = register(on, p, "file_manifest", version, TREE_TARGET, &thash, tree.len(), Some(&tree), &[]).await.expect("the file tree registers");
    rows.push(Registered { label: "file_manifest", kind: "file_manifest", version, target: TREE_TARGET, row: trow, has_blob: true });
    match register(on, p, "build_approval", version, TREE_TARGET, &thash, tree.len(), None, &[trow.hex()]).await {
        Ok(arow) => rows.push(Registered { label: "build_approval", kind: "build_approval", version, target: TREE_TARGET, row: arow, has_blob: false }),
        Err(e) => println!("the approval did not register: {e}"),
    }
    if large {
        // A tree of a real release's size: several hundred KB, in chunks
        // over the blob plane. (A row is a few KB whatever the tree's size.)
        let mut n = 9_000usize;
        let (mut big, mut bhash) = tree_blob(version, LARGE_TARGET, n);
        while big.len() < 900_000 {
            n += n / 8;
            (big, bhash) = tree_blob(version, LARGE_TARGET, n);
        }
        println!("the large file tree: {n} files, {} bytes", big.len());
        match register(on, p, "file_manifest", version, LARGE_TARGET, &bhash, big.len(), Some(&big), &[]).await {
            Ok(brow) => rows.push(Registered { label: "file_manifest_big", kind: "file_manifest", version, target: LARGE_TARGET, row: brow, has_blob: true }),
            Err(e) => println!("the large file tree did not register: {e}"),
        }
        // Recorded, not required: persist takes a file-tree manifest up to
        // FILE_MANIFEST_MAX_BYTES (8 MiB); does the store keep one of 2 MiB?
        let (huge, hhash) = tree_blob(version, "python-source-tree-2mib", 24_000);
        let out = register(on, p, "file_manifest", version, "python-source-tree-2mib", &hhash, huge.len(), Some(&huge), &[]).await;
        println!("a file tree of {} bytes: {}", huge.len(), out.map(|r| format!("registered {}", &r.hex()[..8])).unwrap_or_else(|e| e.chars().take(230).collect()));
    }
    for r in &rows {
        let s = see(on, r).await;
        println!("{}: registered {} {} ({}): {:?}", on.name, r.label, &r.row.hex()[..8], r.kind, s);
    }
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "CIRISServer#1074: a build's blob does not travel (persist owes and serves no build blob); run with --ignored"]
async fn a_build_registered_on_any_node_stands_with_its_blob_on_every_serve_node() {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    capture_logs();
    genesis::add_test_attestation_root(ciris_persist::federation::edition2::fixture_genesis::mock_attestation_root_der());
    let everywhere = std::env::var("BUILDS3_PIPELINE_ROWS").as_deref() == Ok("everywhere");
    println!("pipeline rows: {}", if everywhere { "placed on every node by hand" } else { "on the registering node only" });

    // Loopback ports 7500-7599 (`BUILDS3_PORT_BASE` moves the four, so two
    // runs can share a machine).
    let base: u16 = std::env::var("BUILDS3_PORT_BASE").ok().and_then(|v| v.parse().ok()).unwrap_or(7500);
    let a = |p: u16| SocketAddr::from(([127, 0, 0, 1], base + p));
    let s1 = node("s1", 0xA1, a(0), vec![]).await;
    let s2 = node("s2", 0xA2, a(2), vec![a(0)]).await;
    let s3 = node("s3", 0xA3, a(4), vec![a(0), a(2)]).await;
    let d = node("d", 0xD4, a(6), vec![a(0), a(2), a(4)]).await;
    for (n, others) in [(&s1, vec![&s2, &s3, &d]), (&s2, vec![&s1, &s3, &d]), (&s3, vec![&s1, &s2, &d]), (&d, vec![&s1, &s2, &s3])] {
        assert!(linked(n, &others, 120).await, "{} is not linked to every other node", n.name);
    }
    println!("all four nodes are linked to each other");

    // The pipeline, granted over the first bundle (as production's grants are).
    let p = pipeline();
    let rows = grant_pipeline(&s1, &p).await;
    if everywhere {
        for n in [&s2, &s3, &d] {
            place_pipeline(n, &rows).await;
        }
    }

    // The later bundle that seats s1, s2 and s3, voiced by two of the three
    // holders, imported on every node (as v2 was: by hand and by the release).
    let now = now_ms();
    let mut statements = Vec::new();
    let mut seats = Vec::new();
    for n in [&s1, &s2, &s3] {
        let key = composite_public_key(n.engine.composite_signer("t").unwrap()).await.unwrap();
        let hints = vec![Hint::Tcp { host: "127.0.0.1".into(), port: n.listen.port() }];
        let r = ciris_server::ceremony_pipeline::seat_rows(&n.engine, &key, n.transport.clone(), hints, now, now + 300 * 24 * 3600 * 1000)
            .await
            .unwrap_or_else(|_| panic!("{}: seat rows", n.name));
        let h = |k: &str| hex::decode(r[k]["statement"].as_str().unwrap()).unwrap();
        let id = |k: &str| <[u8; 32]>::try_from(hex::decode(r[k]["row_id"].as_str().unwrap()).unwrap()).unwrap();
        println!("{}: seat rows binding_check={} later={}", n.name, r["binding_check"], r["later_bundle"]);
        statements.push(h("record"));
        statements.push(h("binding"));
        seats.push(NewSeat { identity_ref: r["seat"].as_str().unwrap().to_owned(), record: id("record"), binding: id("binding") });
    }
    let head = genesis::genesis_in_force(s1.engine.federation_directory().as_ref()).await.unwrap().head.expect("a head");
    let terms = seat_bundle_terms(&head, &seats, now + 1).expect("the successor's terms");
    for n in [1u8, 2] {
        let holder = seed_signer(&[100 + n; 32], &[n; 32]).await.unwrap();
        let k = composite_public_key(&holder).await.unwrap();
        statements.push(sign(holder, &bundle_voice_draft(&k, &terms)).await.unwrap());
    }
    for n in [&s1, &s2, &s3, &d] {
        let dir = n.engine.federation_directory();
        let put = genesis::put_genesis_bundle(dir.as_ref(), &statements, None).await.map(|a| a.placed.len()).map_err(|e| e.to_string());
        let f = genesis::genesis_in_force(dir.as_ref()).await.unwrap();
        let in_force = n.engine.seats_in_force_for_node().await.map(|s| s.len()).map_err(|e| format!("{e:?}"));
        println!(
            "{}: the later bundle put={put:?}; head v{} with {} serve nodes; seats in force for this node: {in_force:?}",
            n.name,
            f.head.as_ref().map_or(0, |h| u64::from(h.version)),
            f.head.as_ref().map_or(0, |h| h.seats.len()),
        );
    }
    for n in [&s1, &s2, &s3, &d] {
        println!("{}: can it draft for the pipeline? {}", n.name, can_draft(n, &p).await);
    }

    // The serve nodes start again, now seated: each shapes by default and is
    // given the serve-node list (a node reads both at its mesh's start).
    for n in [&s1, &s2, &s3] {
        n.mesh.shutdown(Duration::from_secs(5)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let restart = |n: Node| async move {
        let mesh = MeshRuntime::start(Arc::clone(&n.engine), mesh_start(&n.home, &n.key, n.listen, n.bootstrap.clone(), n.owned))
            .await
            .expect("mesh start step")
            .unwrap_or_else(|| panic!("{}: its mesh did not start again", n.name));
        Node { mesh, ..n }
    };
    let s1 = restart(s1).await;
    let s2 = restart(s2).await;
    let s3 = restart(s3).await;
    for (n, others) in [(&s1, vec![&s2, &s3, &d]), (&s2, vec![&s1, &s3, &d]), (&s3, vec![&s1, &s2, &d]), (&d, vec![&s1, &s2, &s3])] {
        let ok = linked(n, &others, 150).await;
        println!("{}: linked to every other node after the serve nodes started again: {ok}", n.name);
    }
    // Edge re-reads the seat list and negotiates shaping on a link's start;
    // give the links a moment to agree before anything is registered.
    tokio::time::sleep(Duration::from_secs(20)).await;
    println!("\n=== The serve nodes' mesh starts (from the log) ===");
    for l in log_lines("mesh started (edge", 330) {
        println!("{l}");
    }
    for l in log_lines("shaping: the serve nodes", 230) {
        println!("{l}");
    }
    for n in [&s1, &s2, &s3, &d] {
        let t = n.mesh.metrics_totals();
        let shape: Vec<String> = t.iter().filter(|(k, v)| **v > 0 && k.contains("shape")).map(|(k, v)| format!("{k}={v}")).collect();
        println!("{}: shape counters: {}", n.name, shape.join(" "));
    }

    // ── Case A: registered on serve node s1 ────────────────────────────────
    let rows_a = register_case(&s1, &p, VERSION_A, true).await;
    let t_a = travel(&[&s2, &s3, &d], &rows_a).await;
    print_table("Case A: registered on s1, read over live links", &rows_a, &t_a);
    for n in [&s1, &s2, &s3, &d] {
        println!("{}: legacy reads of {VERSION_A}: {}", n.name, legacy(n, VERSION_A).await);
        println!("{}: can it draft for the pipeline? {}", n.name, can_draft(n, &p).await);
        println!("{}: counters: {}", n.name, counters(n));
    }

    // ── Case B: registered on the ordinary node d ──────────────────────────
    if !everywhere {
        place_pipeline(&d, &rows).await;
    }
    println!("d: can it draft for the pipeline? {}", can_draft(&d, &p).await);
    let rows_b = register_case(&d, &p, VERSION_B, false).await;
    let t_b = travel(&[&s1, &s2, &s3], &rows_b).await;
    print_table("Case B: registered on the ordinary node d, read on the serve nodes", &rows_b, &t_b);
    for n in [&s1, &s2, &s3, &d] {
        println!("{}: legacy reads of {VERSION_B}: {}", n.name, legacy(n, VERSION_B).await);
        println!("{}: counters: {}", n.name, counters(n));
    }

    // ── Case C: s2's mesh is stopped and started; new links ────────────────
    s2.mesh.shutdown(Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let s2_mesh = MeshRuntime::start(Arc::clone(&s2.engine), mesh_start(&s2.home, &s2.key, s2.listen, s2.bootstrap.clone(), s2.owned))
        .await
        .expect("mesh start step")
        .expect("s2's mesh starts again");
    let s2 = Node { mesh: s2_mesh, ..s2 };
    let relinked = linked(&s2, &[&s1], 120).await;
    println!("s2: its mesh was restarted; linked to s1 again: {relinked}");
    let mut both = rows_a.clone();
    both.extend(rows_b.iter().cloned());
    let t_c = travel(&[&s2], &both).await;
    print_table("Case C: s2 after its mesh restarted (new links)", &both, &t_c);
    println!("s2: counters after the restart: {}", counters(&s2));

    // ── The pull, called by the test on s2, which lacks the blobs ──────────
    println!("\n=== The pull (edge's blobs().pull(row, None)), called on s2; nothing signed by hand ===");
    println!("s1: its own custody rows before any pull: {}", own_custody_rows(&s1));
    let mut not_arrived = Vec::new();
    for r in &rows_a {
        let before = see(&s2, r).await;
        if r.has_blob && before.blob_held {
            println!("s2: {} {}: not pulled, the blob is held", r.label, &r.row.hex()[..8]);
            continue;
        }
        let out = pull(&s2, &r.row).await;
        let after = see(&s2, r).await;
        println!("s2: pull by the {} row {}: {out}\n    after: {after:?}", r.label, &r.row.hex()[..8]);
        if r.has_blob && !after.blob_held && r.kind == "file_manifest" {
            not_arrived.push(r.clone());
        }
    }
    println!("s1: its own custody rows after the pulls: {}", own_custody_rows(&s1));
    println!("s2: its own custody rows after the pulls: {}", own_custody_rows(&s2));
    println!("s1: counters after the pulls: {}", counters(&s1));
    println!("s2: counters after the pulls: {}", counters(&s2));
    if !not_arrived.is_empty() {
        println!("\n=== The pull again, after s1's `here` is signed by hand (tree rows whose blob did not arrive) ===");
        for r in &not_arrived {
            println!("s1: `here` for the {} row {}: {}", r.label, &r.row.hex()[..8], sign_here(&s1, &r.row).await);
        }
        println!("s1: its own custody rows now: {}", own_custody_rows(&s1));
        tokio::time::sleep(Duration::from_secs(20)).await;
        println!("s2: the custody rows it holds that s1 signed (did the receipt travel?): {}", custody_rows(&s2, &s1));
        for r in &not_arrived {
            let out = pull(&s2, &r.row).await;
            let after = see(&s2, r).await;
            println!("s2: pull by the {} row {}: {out}\n    after: {after:?}", r.label, &r.row.hex()[..8]);
        }
        println!("s2: the custody rows it holds that s1 signed, after the second pull: {}", custody_rows(&s2, &s1));
        println!("s2: its own custody rows: {}", own_custody_rows(&s2));
        println!("s1: counters: {}", counters(&s1));
        println!("s2: counters: {}", counters(&s2));
    }
    for r in &rows_a {
        println!("s2: at the end, {} {}: {:?}", r.label, &r.row.hex()[..8], see(&s2, r).await);
    }
    println!("s2: legacy reads of {VERSION_A} after the pulls: {}", legacy(&s2, VERSION_A).await);

    // ── The requirement ────────────────────────────────────────────────────
    let mut missing = Vec::new();
    for (case, rows, t) in [("A", &rows_a, &t_a), ("B", &rows_b, &t_b)] {
        for ((node, label), (s, _)) in t {
            if node == "d" {
                continue;
            }
            let r = rows.iter().find(|r| r.label == *label).expect("the row");
            if !met(r, s) {
                missing.push(format!("case {case}: {node} {label}: held={} stands={} blob_held={} {}", s.held, s.stands, s.blob_held, s.note));
            }
        }
    }
    for n in [&s1, &s2, &s3, &d] {
        n.mesh.shutdown(Duration::from_secs(5)).await;
        let _ = std::fs::remove_dir_all(&n.home);
    }
    assert!(
        missing.is_empty(),
        "a build registered on any node must stand with its blob on every serve node; it does not:\n{}",
        missing.join("\n")
    );
}
