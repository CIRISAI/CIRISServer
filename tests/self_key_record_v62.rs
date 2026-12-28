//! 0.6: the node's own `key:record` is persist's statement
//! (`Engine::register_self_federation_key`, reached through the server's boot
//! `register_self_key`), and it reads Valid under Verify's family reader
//! (`verify_row_in_family_with`, the vendored `key:record` family) with only
//! the node's own composite key known: a self-signed record of the engine's
//! ONE identity. A restart signs nothing new.

use std::sync::Arc;

use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::prelude::{Engine, LocalSigner};
#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use ciris_verify_core::edition2::family::{
    verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::{identity_ref, thumbprint};

async fn engine_with_alias(alias: &str) -> Arc<Engine> {
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let ed = SigningKey::from_bytes(&[0x5A; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0x5B; 32], format!("{alias}-pqc"))
            .expect("pqc seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        ed,
        alias.to_string(),
        Some(pqc),
        Some(format!("{alias}-pqc")),
    ));
    Arc::new(
        Engine::with_signer_pre_genesis(signer, "sqlite::memory:")
            .await
            .expect("Engine::with_signer_pre_genesis"),
    )
}

#[tokio::test]
async fn self_key_record_statement_reads_valid_in_its_family() {
    let engine = engine_with_alias("qa-node").await;
    let derived = engine.local_derived_key_id().await.expect("derived id");
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = derived.clone();
    ciris_server::register_self_key(&engine, &cfg)
        .await
        .expect("register_self_key");
    ciris_server::register_self_key(&engine, &cfg)
        .await
        .expect("a restart re-registers");

    let key = composite_public_key(engine.composite_signer("test").expect("signer"))
        .await
        .expect("composite key");
    let kid = thumbprint(&key);
    assert_eq!(identity_ref(&kid), derived, "the record's identity is the engine's");

    let statements = engine
        .federation_directory()
        .edition2_statements_about("key:record", &derived)
        .await
        .expect("read the held key:record statements");
    assert_eq!(statements.len(), 1, "one self-signed record; a restart signs none");

    let mut keys = std::collections::BTreeMap::new();
    keys.insert(kid, key);
    match verify_row_in_family_with(
        &statements[0],
        &keys,
        &VendoredFamilyModel,
        &SelectContext::default(),
    ) {
        FamilyVerdict::Valid { row, .. } => {
            assert_eq!(row.author.as_deref(), Some(derived.as_str()));
        }
        other => panic!("the self key:record must read Valid in its family: {other:?}"),
    }
}
