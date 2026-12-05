//! **A holder's invocation, drafted and signed as the halt route does**
//! (0.6, `POST /v1/accord/halt` / `/drill`; Eric 12-04).
//!
//! The route opens a holder's hardware; this test stands a software composite
//! key in its place, so it proves the half that needs no token: the draft the
//! route builds is one persist's door reads, and a key that is not a holder in
//! force is refused by name with nothing latched.

use std::sync::Arc;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::edition2::halt::{self, InvokeKind};
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::accord_halt_status::ACCORD_FAMILY_KEY_ID;
use ciris_server::accord_invoke::draft_for;
use ed25519_dalek::SigningKey;

async fn fresh_home() -> Engine {
    let alias = "accord-invoke";
    let pqc = Arc::new(MlDsa65SoftwareSigner::from_seed_bytes(&[0x6A; 32], format!("{alias}-pqc")).expect("seed"));
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x6B; 32]),
        alias.to_string(),
        Some(pqc),
        Some(format!("{alias}-pqc")),
    ));
    Engine::with_signer(signer, "sqlite::memory:").await.expect("a fresh in-memory home")
}

#[tokio::test]
async fn a_key_that_is_not_a_holder_is_refused_by_name_and_nothing_latches() {
    let engine = fresh_home().await;
    let dir = engine.federation_directory();
    let now = chrono::Utc::now();
    let now_ms = u64::try_from(now.timestamp_millis()).unwrap();
    let key = CompositeSigningKey::from_seeds(&[3; 32], &[4; 32]);
    let own = ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(key.public_key()));

    for kind in [InvokeKind::Constitutional, InvokeKind::Drill] {
        let d = draft_for(kind, &key.public_key().as_bytes()[..], now_ms).expect("a draft");
        assert_eq!(d.holder, own, "the invocation names the key that signs it");
        assert!(d.invocation_id.starts_with("inv-"));
        let sig = key.sign(&d.draft.sig_structure).expect("composite");
        let statement = d.draft.assemble(sig);
        let e = halt::put_accord_row(dir.as_ref(), &statement).await.expect_err("not a holder");
        println!("{kind:?} by a non-holder: {e}");
        let said = e.to_string();
        assert!(
            said.contains("holder") || said.contains("roster") || said.contains("accord"),
            "the refusal names why: {said}"
        );
    }
    let standing = halt::halt_in_force(dir.as_ref(), ACCORD_FAMILY_KEY_ID, now).await.expect("read");
    assert!(standing.is_none(), "nothing latched");

    // Two drafts never share an id or a nonce.
    let a = draft_for(InvokeKind::Drill, &key.public_key().as_bytes()[..], now_ms).unwrap();
    let b = draft_for(InvokeKind::Drill, &key.public_key().as_bytes()[..], now_ms).unwrap();
    assert_ne!(a.invocation_id, b.invocation_id);
    assert_ne!(a.draft.payload, b.draft.payload);
}
