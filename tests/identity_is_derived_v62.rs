//! 0.6 rev 16 — the release gate `identity-derived`, rebuilt on persist 62.
//!
//! A key id is DERIVED from the public key (RFC 9679 thumbprint,
//! `urn:ietf:params:oauth:ckt:sha-256:<b64url>`), never taken from a claim:
//!
//! 1. the node's id (`Engine::local_derived_key_id`) and the person's id the
//!    server minted (`POST /v1/self/identity`) are the identity-refs of their
//!    composite keys' thumbprints, and each held `key:record` states as `sub`
//!    the identity-ref of the key it carries;
//! 2. a row signed by the node's key that CLAIMS another key id is refused:
//!    (a) `iss` names the person while `kid` is the node's; (b) `kid` and `iss`
//!    both name the person while the node's key signs. Each reads Invalid under
//!    Verify's reader; persist's statement door refuses (b) and HOLDS (a)
//!    without concluding it (`key_not_yet_of_iss`, waiting on a roster that
//!    would make the key the person's). The same
//!    construction with the honest kid and iss reads Valid (so the refusal is
//!    the claim's, not the construction's).
//!
//! `cargo test --test identity_is_derived_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use ciris_crypto::composite::CompositePublicKey;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, row_protected};
use ciris_persist::federation::FederationDirectory;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, sig_structure, thumbprint, verify_row_statement, Verdict};
use std::collections::BTreeMap;

const PREFIX: &str = "urn:ietf:params:oauth:ckt:sha-256:";

async fn held_key(dir: &dyn FederationDirectory, key_id: &str) -> CompositePublicKey {
    let h = ciris_server::held_key::held(dir, key_id)
        .await
        .expect("read key:record")
        .unwrap_or_else(|| panic!("no key:record held for {key_id}"));
    CompositePublicKey::from_halves(&h.ml_dsa_65, &h.ed25519).expect("composite key")
}

/// The CWT `sub` (label 2 inside header 15) of a statement.
fn cwt_sub(st: &[u8]) -> String {
    let Value::Tag(18, inner) = cde::decode(st).expect("CDE") else { panic!("not COSE_Sign1") };
    let Value::Array(a) = *inner else { panic!() };
    let Value::Bytes(p) = &a[0] else { panic!() };
    let Value::Map(h) = cde::decode(p).expect("protected") else { panic!() };
    let cwt = h
        .iter()
        .find(|(k, _)| matches!(k, Value::Uint(15)))
        .map(|(_, v)| v.clone())
        .expect("CWT claims");
    let Value::Map(c) = cwt else { panic!() };
    match c.iter().find(|(k, _)| matches!(k, Value::Uint(2))).map(|(_, v)| v) {
        Some(Value::Text(s)) => s.clone(),
        other => panic!("no sub: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_id_is_derived_from_its_key_and_a_claimed_one_is_refused() {
    let a = rooms_support::node("ids", 0x7c, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let dir = a.engine.federation_directory();
    let dir: &dyn FederationDirectory = dir.as_ref();

    // 1. Derived, for the node and the person, and every key:record's sub.
    let node_signer = a.engine.composite_signer("identity-derived").expect("node signer");
    let node_pk = composite_public_key(node_signer).await.expect("node key");
    let node_kid = thumbprint(&node_pk);
    assert!(a.node_key.starts_with(PREFIX), "{}", a.node_key);
    assert_eq!(a.node_key, identity_ref(&node_kid), "the node's id is its key's thumbprint");
    assert_eq!(a.engine.local_derived_key_id().await.unwrap(), a.node_key);
    let person_pk = held_key(dir, &a.person).await;
    let person_kid = thumbprint(&person_pk);
    assert!(a.person.starts_with(PREFIX), "{}", a.person);
    assert_eq!(a.person, identity_ref(&person_kid), "the minted person id is its key's thumbprint");
    for key in [&a.node_key, &a.person] {
        for st in dir.edition2_statements_about("key:record", key).await.unwrap() {
            let carried = held_key(dir, key).await;
            assert_eq!(cwt_sub(&st), identity_ref(&thumbprint(&carried)), "a key:record names its own key");
        }
    }
    println!("node {} and person {} are derived", a.node_key, a.person);

    // 2. A real node row (the agent's deferral request) as the payload.
    let req = ciris_server::agent_deferral::emit_deferral_request(&a.engine, "ids-1", &"22".repeat(32), None)
        .await
        .expect("request");
    let rid = RowId(hex::decode(&req).unwrap().try_into().unwrap());
    let real = dir.edition2_voices(&rid).await.unwrap().remove(0);
    let mut node_keys = BTreeMap::new();
    node_keys.insert(node_kid, node_pk.clone());
    let Verdict::Valid(v) = verify_row_statement(&real, &node_keys) else {
        panic!("the real row reads Valid")
    };
    assert_eq!(v.iss, a.node_key);
    // A new instant, so each forgery is a row of its own.
    let mut payload = v.payload.clone();
    if let Value::Map(m) = &mut payload {
        for (k, x) in m.iter_mut() {
            if matches!(k, Value::Text(t) if t == "asserted_at") {
                if let Value::Uint(n) = x {
                    *n += 7;
                }
            }
        }
    }
    let sign_with_node = |kid: [u8; 32], iss: String| {
        let payload = payload.clone();
        let sub = v.sub.clone();
        let row_type = v.row_type.clone();
        let family = v.family.clone();
        async move {
            let protected = row_protected(&kid, &iss, &sub, &row_type, &family, &payload).expect("protected");
            let body = cde::encode(&payload);
            let sig = node_signer
                .sign_composite(&sig_structure(&protected, &body))
                .await
                .expect("sign");
            ciris_persist::federation::edition2::produce::assemble(protected, body, sig)
        }
    };

    // The control: the honest kid and iss read Valid.
    let honest = sign_with_node(node_kid, a.node_key.clone()).await;
    assert!(
        matches!(verify_row_statement(&honest, &node_keys), Verdict::Valid(_)),
        "the construction itself is sound"
    );

    let mut both = node_keys.clone();
    both.insert(person_kid, person_pk.clone());
    // (a) iss claims the person, kid is the node's.
    let forged_iss = sign_with_node(node_kid, a.person.clone()).await;
    let va = verify_row_statement(&forged_iss, &both);
    println!("(a) iss claims the person, kid the node's: {va:?}");
    assert!(matches!(va, Verdict::Invalid(_)), "a claimed iss must read Invalid: {va:?}");
    // (b) kid and iss claim the person, the node's key signs.
    let forged_kid = sign_with_node(person_kid, a.person.clone()).await;
    let vb = verify_row_statement(&forged_kid, &both);
    println!("(b) kid and iss claim the person, the node signs: {vb:?}");
    assert!(matches!(vb, Verdict::Invalid(_)), "a claimed kid must read Invalid: {vb:?}");
    // Persist's door: refused, or kept and never concluded. On persist 62.0.2
    // a claimed `iss` is HELD (`Pending`, row_state `Held` with reason
    // `key_not_yet_of_iss`): the person's roster could still make the node's key
    // one of theirs, so the door waits rather than refuses. It never concludes.
    // A claimed `kid` is refused (`bad_signature`).
    for (what, bad) in [("claimed iss", &forged_iss), ("claimed kid", &forged_kid)] {
        match ciris_persist::federation::edition2::ingest::put_statement(dir, bad, None, "local").await {
            Err(e) => println!("{what}: refused by persist's door: {e}"),
            Ok(o) => {
                let id = RowId::of_statement(bad).expect("row id");
                let state = ciris_persist::federation::edition2::verdict::row_state(dir, &id)
                    .await
                    .expect("row_state");
                println!("{what}: persist's door kept it ({o:?}); row_state {state:?}");
                assert!(!state.is_concluded(), "{what}: a claimed key id must never conclude: {state:?}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&a.home);
}

