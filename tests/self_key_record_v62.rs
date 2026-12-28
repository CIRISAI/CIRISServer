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

/// CIRISServer#1155: the records of the network's founding name no placement.
/// They read as waiting everywhere, so every node refused what canonical-1
/// asked, and its start kept the record because it ran for a year.
#[tokio::test]
async fn a_record_of_the_founding_is_followed_by_one_that_others_take() {
    use ciris_persist::federation::edition2::emit::{key_record_statement_draft, self_key_record_payload};
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::{verify_row_statement, Verdict};
    let engine = engine_with_alias("founding-node").await;
    let derived = engine.local_derived_key_id().await.expect("derived id");
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = derived.clone();
    let signer = engine.composite_signer("test").expect("signer");
    let key = composite_public_key(signer).await.expect("composite key");
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).expect("after 1970");
    let Value::Map(mut members) = self_key_record_payload(&key, &["node"], now - 37 * 86_400_000, None, None).expect("payload") else {
        panic!("a payload is a map")
    };
    members.retain(|(k, _)| k.as_text() != Some("cohort_scope"));
    let draft = key_record_statement_draft(&key, &Value::Map(members)).expect("draft");
    let sig = signer.sign_composite(&draft.sig_structure).await.expect("sign");
    let old = draft.assemble(sig);
    let _ = engine.put_edition2_statement(&old, None).await;
    let held = || async { engine.federation_directory().edition2_statements_about("key:record", &derived).await.expect("read") };
    assert_eq!(held().await, vec![old.clone()], "the founding's record is held");

    let keys = std::collections::BTreeMap::from([(thumbprint(&key), key.clone())]);
    let taken = |st: &[u8]| matches!(verify_row_statement(st, &keys), Verdict::Valid(_));
    assert!(!taken(&old), "and nobody takes it");
    for start in 1..=3 {
        ciris_server::register_self_key(&engine, &cfg).await.expect("a start");
        let now_held = held().await;
        assert_eq!((now_held.len(), now_held.iter().filter(|st| taken(st)).count()), (2, 1), "start {start}: one new record, once");
    }
}
