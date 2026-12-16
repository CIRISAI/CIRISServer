//! **A home is one node, with an AI or without one** (0.7.2).
//!
//! A key id covers both halves of a key (RFC 9679). The node's Ed25519 key is
//! one file, but two seeds can supply its ML-DSA-65 half: `ml_dsa_65.seed`, the
//! engine's, and `node_ml_dsa_65.seed`. Starting with the other one made the
//! home another node, without its owner (0.6.0 to 0.7.1, harness 2026-12-16).
//! The owned and the already switched home are covered by CIRISHarness
//! (`home_gains_ai`, `home_loses_ai`, `home_switched_before`).

use ciris_keyring::{HardwareSigner, MlDsa65SoftwareSigner, PqcSigner};
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::node_key;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NODE: &str = "cirisserver-testhost-node";
const AGENT: &str = "ciris-agent-bootstrap";

fn scratch(test: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("one-node-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let d = d.join("identity");
    std::fs::create_dir_all(&d).expect("identity dir");
    std::fs::write(d.join(node_key::NODE_ALIAS_FILE), NODE).expect("alias");
    std::fs::write(d.join("ml_dsa_65.seed"), [0x4Du8; 32]).expect("engine seed");
    d
}

fn ed(dir: &Path) -> Arc<dyn HardwareSigner> {
    Arc::from(ciris_server::key_tier::ed25519_open_or_create(NODE, dir).expect("node Ed25519"))
}

async fn signer(dir: &Path, pqc: Arc<dyn PqcSigner>) -> Arc<LocalSigner> {
    Arc::new(
        LocalSigner::from_hardware_parts(ed(dir), NODE.into(), Some(pqc), Some(format!("{NODE}-pqc")))
            .await
            .expect("signer"),
    )
}

/// The node as a start without an AI signs: the engine's seed, or the half
/// `node_key` names instead.
async fn bare(dir: &Path, engine: &Engine) -> Arc<LocalSigner> {
    let half = node_key::node_half_beside_the_engines(engine.federation_directory().as_ref(), &ed(dir), NODE, dir)
        .await
        .expect("which half");
    let half = half.unwrap_or_else(|| {
        Arc::new(MlDsa65SoftwareSigner::from_seed_file(dir.join("ml_dsa_65.seed"), "probe".to_string()).expect("seed"))
    });
    signer(dir, half).await
}

async fn with_ai(dir: &Path, engine: &Engine) -> Arc<LocalSigner> {
    node_key::node_signer(AGENT, dir, Some(engine.federation_directory().as_ref()))
        .await
        .expect("node signer")
        .0
}

async fn store() -> Engine {
    let host = LocalSigner::from_hardware_parts(
        Arc::new(ciris_keyring::Ed25519SoftwareSigner::from_bytes(&[0x21; 32], "store-host").expect("host")),
        "store-host".into(),
        Some(Arc::new(MlDsa65SoftwareSigner::from_seed_bytes(&[0x22; 32], "store-host-pqc".to_string()).expect("pqc"))),
        Some("store-host-pqc".to_string()),
    )
    .await
    .expect("host signer");
    Engine::with_signer(Arc::new(host), "sqlite::memory:").await.expect("engine")
}

#[tokio::test]
async fn a_home_that_ran_without_an_ai_stays_that_node_when_one_is_added() {
    let (dir, engine) = (scratch("gains"), store().await);
    let before = bare(&dir, &engine).await;
    node_key::register_node_key_with_record(&engine, &before).await.expect("register");
    assert_eq!(with_ai(&dir, &engine).await.federation_id().await, before.federation_id().await);
    assert_eq!(
        std::fs::read(dir.join("node_ml_dsa_65.seed")).expect("kept"),
        std::fs::read(dir.join("ml_dsa_65.seed")).expect("engine's"),
        "the node keeps the seed it signed with"
    );
    // The agent's seed file may be replaced later; the node's is its own now.
    std::fs::write(dir.join("ml_dsa_65.seed"), [0x7Eu8; 32]).expect("another engine seed");
    assert_eq!(with_ai(&dir, &engine).await.federation_id().await, before.federation_id().await);
    assert_eq!(bare(&dir, &engine).await.federation_id().await, before.federation_id().await);
}

#[tokio::test]
async fn a_home_born_with_an_ai_stays_that_node_without_it() {
    let (dir, engine) = (scratch("loses"), store().await);
    let before = with_ai(&dir, &engine).await;
    node_key::register_node_key_with_record(&engine, &before).await.expect("register");
    assert_ne!(
        std::fs::read(dir.join("node_ml_dsa_65.seed")).expect("minted"),
        std::fs::read(dir.join("ml_dsa_65.seed")).expect("engine's")
    );
    assert_eq!(bare(&dir, &engine).await.federation_id().await, before.federation_id().await);
    assert_eq!(node_key::pqc_seed_path(NODE, &dir), dir.join("node_ml_dsa_65.seed"));
    assert_eq!(node_key::pqc_seed_path(AGENT, &dir), dir.join("ml_dsa_65.seed"), "the agent keeps its own");
    assert_eq!(with_ai(&dir, &engine).await.federation_id().await, before.federation_id().await);
}

#[tokio::test]
async fn a_node_key_whose_engine_seed_is_gone_is_whole_while_its_own_is_there() {
    let (dir, engine) = (scratch("whole"), store().await);
    with_ai(&dir, &engine).await;
    std::fs::remove_file(dir.join("ml_dsa_65.seed")).expect("remove");
    assert!(node_key::set_aside_half_identity(NODE, &dir).expect("check").is_empty());
}
