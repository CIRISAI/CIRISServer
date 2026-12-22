//! **The trust root's version 2 ships in the release, and a node holds it
//! after its first start** (0.7.5; `src/trust_root_shipped.rs`).
//!
//! Version 2 of the humanity accord (2026-12-20) adds registry-us and
//! registry-eu as serve nodes. It was signed by two of the three holders and
//! imported by hand on the three serve nodes; from edge 47.5.3 the mesh
//! carries no later trust root at all. The release carries the six
//! statements, and the start offers them to the node's own store.
//!
//! These run against the REAL statements and the baked production trust
//! root: the door verifies the holders' signatures under the keys version 1
//! seats, so a changed or truncated file is refused here. A node on another
//! trust root is covered in `tests/ceremony_seat.rs`, which runs on the test
//! genesis (the two must not share a process: the test root is switched on
//! by a process-wide setting).
use std::sync::Arc;

use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::trust_root_shipped::{
    offer, v2_statements, Offered, HUMANITY_ACCORD_V1, HUMANITY_ACCORD_V2, HUMANITY_ACCORD_V2_BODY,
};
use ed25519_dalek::SigningKey;

fn signer(seed: u8, name: &str) -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        name.into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], name.to_string()).unwrap())),
        Some(name.into()),
    ))
}

/// The file is the one imported on the serve nodes, byte for byte.
#[test]
fn the_shipped_file_is_the_one_imported_on_the_serve_nodes() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(HUMANITY_ACCORD_V2_BODY.as_bytes())),
        "04b4d7cbf1cf5693e9f3456a3fc8582b9bb07c78a5e137cbc1cd76bfcb21c977",
        "assets/trust_root/humanity-accord-v2.json is not the import file of 2026-12-20"
    );
    assert_eq!(v2_statements().expect("the shipped statements").len(), 6, "two rows a seat and two voices");
    for id in [HUMANITY_ACCORD_V1, HUMANITY_ACCORD_V2] {
        assert_eq!(hex::decode(id).expect("hex").len(), 32);
    }
}

/// A node on the baked version 1 holds version 2 after the offer: the head
/// moves, three serve nodes are named, nothing reads undecided, and a second
/// offer changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_on_version_1_holds_version_2_after_the_offer() {
    let node = Engine::with_signer(signer(0xA7, "shipped-root"), "sqlite::memory:").await.expect("an engine on the baked trust root");
    let before = node.genesis_in_force().await.expect("the genesis held");
    assert_eq!(
        before.head.as_ref().map(|h| hex::encode(h.object_id)).as_deref(),
        Some(HUMANITY_ACCORD_V1),
        "the engine starts on the baked version 1"
    );

    assert_eq!(offer(&node).await, Offered::Placed(1));

    let after = node.genesis_in_force().await.expect("the genesis held");
    assert!(after.forks.is_empty(), "no fork");
    assert_eq!(after.valid.len(), 2, "version 1 and version 2 are both Valid");
    let head = after.head.expect("one head");
    assert_eq!(hex::encode(head.object_id), HUMANITY_ACCORD_V2);
    assert_eq!(head.version, 2);
    assert_eq!(head.holders.len(), before.head.as_ref().unwrap().holders.len(), "the holders are unchanged");
    let seats: Vec<&str> = head.seats.iter().map(|s| s.identity_ref.as_str()).collect();
    assert_eq!(seats.len(), 3, "{seats:?}");
    for want in [
        "IiG-eTvirkDbYiqa-tuv3MxShjEDJen7FQMkiItujzQ", // canonical-1, kept
        "4Jap7GeCyyOfsaNg6tnqaM54b3f4pervy0L47knIHik", // registry-us
        "sPLFUzKByQphUWpum1K4TW8Ww-AlluwIxyoWhaI-TvY", // registry-eu
    ] {
        assert!(seats.iter().any(|s| s.ends_with(want)), "{want} is not a serve node of version 2: {seats:?}");
    }

    // Every reading a node makes of its trust root still answers. On persist
    // 63.2.1 the node goes on counting version 1 for itself.
    node.seats_in_force_for_node().await.expect("the seats in force");
    let in_force = ciris_server::registry_builds::bundle_in_force_for_node(&node).await.expect("the bundle in force");
    eprintln!("bundle in force for the node after the offer: {:?}", in_force.map(hex::encode));
    assert!(in_force.is_some());
    let posture = node.genesis_posture().await;
    assert!(posture.entrenched(), "{:?}", posture.banner());

    // The shaper is told all three serve nodes of the head held, not only
    // the one seat the node counts on persist 63.2.1.
    let seats = ciris_server::mesh_runtime::held_serve_seats(&node).await;
    assert_eq!(seats.len(), 3, "{seats:?}");

    // A second start.
    assert_eq!(offer(&node).await, Offered::Held);
    assert_eq!(node.genesis_in_force().await.unwrap().valid.len(), 2);
}
