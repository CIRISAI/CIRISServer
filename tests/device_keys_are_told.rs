//! **Persist is told the device keys this node keeps** (persist 63.1,
//! `Engine::set_local_device_keys`). Untold, persist keeps every withdrawn
//! copy of an author; a node with no person's device tells the empty set.
//! The server tells it at every start (`RoomsHost::report_device_keys`, from
//! compose's one start path) and again when a device key is minted
//! (`RoomsHost::device_key`, under `ensure_device_occurrence`). A split
//! node engine shares the set with the engine it was split from.

#![cfg(feature = "test-anchor")]

use std::sync::Arc;

use ciris_persist::engine::LocalDeviceKeys;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_server::rooms::{Inbox, RoomsHost, Writer};
use ed25519_dalek::SigningKey;

fn signer(seed: u8, name: &str) -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        name.into(),
        Some(Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], name.to_string()).unwrap())),
        Some(name.into()),
    ))
}

fn dir(test: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("device-keys-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

async fn host(test: &str) -> (Arc<Engine>, RoomsHost) {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    let engine = Arc::new(Engine::with_signer_test_genesis(signer(0xD1, "node"), "sqlite::memory:").await.expect("engine"));
    let host = RoomsHost::new(Arc::clone(&engine), dir(test), None, Inbox::new());
    (engine, host)
}

#[tokio::test]
async fn a_node_with_no_device_tells_the_empty_set() {
    let (engine, host) = host("empty").await;
    assert_eq!(engine.local_device_keys(), LocalDeviceKeys::NeverTold, "untold before the start's report");
    host.report_device_keys().await;
    assert_eq!(engine.local_device_keys(), LocalDeviceKeys::Told(Default::default()));
}

#[tokio::test]
async fn a_minted_device_key_is_told_at_once_and_a_split_engine_shares_it() {
    let (engine, host) = host("minted").await;
    // A split home's node engine over the same store (what compose's mesh
    // engine is): one report reaches it.
    let node = engine.try_split_node_engine(signer(0xD2, "split-node")).expect("split node engine");
    host.report_device_keys().await;
    assert_eq!(node.local_device_keys(), LocalDeviceKeys::Told(Default::default()), "the split engine shares the set");
    let person = Writer::of(signer(0xD3, "person")).await.expect("person");
    // The occurrence may wait for rows this bare node lacks; the key is
    // minted before it, and told.
    let _ = host.ensure_device_occurrence(&person).await;
    for (who, keys) in [("own", engine.local_device_keys()), ("split", node.local_device_keys())] {
        match keys {
            LocalDeviceKeys::Told(keys) => assert_eq!(keys.len(), 1, "{who}: the one device key kept here: {keys:?}"),
            LocalDeviceKeys::NeverTold => panic!("{who}: not told"),
        }
    }
}

/// A person's later device signs as the person with another key; persist
/// 63.1 refuses such a founder of a public room. The server names it
/// (`community.founder_needs_first_key`) before the producer is asked.
#[tokio::test]
async fn a_later_device_founding_a_public_room_is_refused_by_name() {
    let (_engine, host) = host("later-founder").await;
    let first = Writer::of(signer(0xD4, "first")).await.expect("first key");
    let mut later = Writer::of(signer(0xD5, "later")).await.expect("later key");
    later.pen.iss = first.pen.iss.clone();
    // Public rooms are off for everybody, and that is said first.
    let r = host.found(&later, "a public room", false).await.err().expect("refused");
    assert_eq!(r.reason, ciris_server::rooms::PUBLIC_ROOMS_OFF, "{r:?}");
    host.public_rooms_for_tests();
    let r = host.found(&later, "a public room", false).await.err().expect("refused");
    assert_eq!(r.reason, ciris_server::rooms::FOUNDER_NEEDS_FIRST_KEY, "{r:?}");
    assert_eq!(r.status, 403);
}
