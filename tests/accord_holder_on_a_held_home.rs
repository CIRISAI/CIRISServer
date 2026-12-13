//! **The agent's A1 gate answers on a fresh, HELD home** (persist 62.0.3).
//!
//! Agent 3.0 checks its accord manifest right after its engine opens, before
//! the node has accepted any root: `ciris_server.verify_accord_holder_signature`
//! over `Engine::verify_accord_holder_signature`. A fresh home holds only the
//! baked genesis (imported at open, not accepted), so with no acceptance edge
//! the root lane reads at the baked anchor. If that answered "not judged",
//! no fresh 3.0 node could ever start. This file witnesses it does not:
//!
//! - the holders in force are the three the 11-21 genesis seats (A1, B1, C1,
//!   by identity reference, as CIRISConstitution
//!   `genesis/humanity-accord-v1/package/key_material.json` publishes them);
//! - a composite by another key, presented as A1's, is a MISMATCH (the
//!   wrapper's `False`), not "not judged";
//! - a signer that is not a holder is refused by name
//!   (`accord_signer_not_holder`, the wrapper's `PermissionError`);
//! - a lone Ed25519 half is malformed (the wrapper's `ValueError`).
//!
//! A real A1 signature needs the holder's token; that half is witnessed when
//! the manifest is re-signed.

use std::sync::Arc;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::accord_root::HolderSignatureError as H;
use ciris_persist::federation::edition2::composite_verify::CompositeVerifyError as C;
use ciris_persist::prelude::{Engine, LocalSigner};
use ed25519_dalek::SigningKey;

const A1: &str = "urn:ietf:params:oauth:ckt:sha-256:mkABfy3E4WaNxm51g02c43ZODhR3EAxaPxpnZGSpMt0";
const B1: &str = "urn:ietf:params:oauth:ckt:sha-256:t22YNA-ICKYKWyyYJ8clnnufqynYg1KFoW0IVsTruAo";
const C1: &str = "urn:ietf:params:oauth:ckt:sha-256:lu4E9zfCraWxZAUp6akry3PzMJjGSAX9xvv-iktfqjk";

async fn fresh_home() -> Engine {
    let alias = "held-home-a1-gate";
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0x5A; 32], format!("{alias}-pqc")).expect("node ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x5B; 32]),
        alias.to_string(),
        Some(pqc),
        Some(format!("{alias}-pqc")),
    ));
    Engine::with_signer(signer, "sqlite::memory:").await.expect("a fresh in-memory home")
}

#[tokio::test]
async fn the_a1_gate_answers_on_a_fresh_held_home() {
    let engine = fresh_home().await;

    // The holders in force, read at the baked anchor (no acceptance edge).
    let holders = engine.accord_holders().await.expect("the root lane answers on a held home");
    let mut refs: Vec<&str> = holders.iter().map(|h| h.identity_ref.as_str()).collect();
    refs.sort_unstable();
    let mut want = vec![A1, B1, C1];
    want.sort_unstable();
    assert_eq!(refs, want, "the three holders the 11-21 genesis seats");

    // A 32-byte message, as the agent's manifest check passes.
    let msg = [0x42u8; 32];
    let other = CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
    let sig = other.sign(&msg).expect("composite");

    // Another key's composite, presented as A1's: a mismatch (False).
    match engine.verify_accord_holder_signature(&msg, A1, &sig).await {
        Err(H::Composite(C::Invalid(_))) => {}
        other => panic!("A1 with another key's composite must be a mismatch, got {other:?}"),
    }

    // That key's own identity: not a holder (PermissionError).
    let not_holder = ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(other.public_key()));
    match engine.verify_accord_holder_signature(&msg, &not_holder, &sig).await {
        Err(H::NotHolder(_)) => {}
        other => panic!("a non-holder must be refused by name, got {other:?}"),
    }

    // A lone Ed25519 half: malformed (ValueError).
    match engine.verify_accord_holder_signature(&msg, A1, &sig[sig.len() - 64..]).await {
        Err(H::Composite(C::ComponentSignature { .. })) => {}
        other => panic!("a lone component signature must be malformed, got {other:?}"),
    }
}
