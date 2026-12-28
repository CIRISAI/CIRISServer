//! **The mesh runs as the node** (0.7.2). Persist 63.1 refuses a route an
//! agent's key writes (`occurrence_transport_not_node`), so `start_mesh` (the
//! wheel's entry) asks `node_key::mesh_identity` which engine and key the mesh
//! runs as. Its own process: no node signer is held here, as in an agent that
//! opened its engine without the server's boot.

use std::sync::Arc;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::prelude::{Engine, LocalSigner};

async fn engine(seed: u8) -> Arc<Engine> {
    let signer = LocalSigner::from_hardware_parts(
        Arc::new(ciris_keyring::Ed25519SoftwareSigner::from_bytes(&[seed; 32], "mesh-host").expect("ed")),
        "mesh-host".into(),
        Some(Arc::new(
            MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0x5A; 32], "mesh-host-pqc".to_string()).expect("pqc"),
        )),
        Some("mesh-host-pqc".to_string()),
    )
    .await
    .expect("signer");
    Arc::new(Engine::with_signer(Arc::new(signer), "sqlite::memory:").await.expect("engine"))
}

#[tokio::test]
async fn an_agents_key_with_no_node_key_held_is_refused_by_name() {
    assert!(ciris_server::node_key::held_node_signer().is_none());
    let e = engine(0x31).await;
    let agent = e
        .register_self_federation_key("agent", None, None)
        .await
        .expect("the agent registers its own key as agent");
    let err = ciris_server::node_key::mesh_identity(&e)
        .await
        .err()
        .expect("the mesh does not run as an agent's key");
    assert!(err.starts_with(ciris_server::node_key::MESH_NEEDS_THE_NODE_KEY), "{err}");
    assert!(err.contains(&agent), "{err}");
}

#[tokio::test]
async fn a_key_with_no_record_is_registered_as_the_node() {
    let e = engine(0x32).await;
    let (mesh, key_id) = ciris_server::node_key::mesh_identity(&e).await.expect("a fresh engine is the node");
    assert!(Arc::ptr_eq(&mesh, &e), "standalone: the engine itself");
    assert_eq!(key_id, e.local_derived_key_id().await.expect("own key"));
    let held = ciris_server::held_key::held(e.federation_directory().as_ref(), &key_id)
        .await
        .expect("read")
        .expect("the record is held");
    assert!(held.identity_type.iter().any(|t| t == "node"), "{:?}", held.identity_type);
    // Asked again, the node key is kept, not re-registered.
    let (_, again) = ciris_server::node_key::mesh_identity(&e).await.expect("again");
    assert_eq!(again, key_id);
}
