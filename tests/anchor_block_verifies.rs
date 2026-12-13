//! **The test-anchor block in `harness/native/test_anchor_env.yml` must root under THIS repo's
//! pins** — checked in about a second, not fifteen minutes into a mesh run.
//!
//! The six `CIRIS_TEST_TRUST_ROOT*` values are one synthetic trust root: anchor
//! pubkeys, and a self-scrub signature pair over the terminus row's
//! `registration_envelope`. persist BUILDS that envelope
//! (`genesis::test_anchor_registration_envelope`) and pastes the env-supplied
//! scrub onto the row it seeds; verify then checks the scrub over the STORED
//! bytes. So the scrub only verifies under the persist/verify pair it was
//! minted against — bump a pin that changes the envelope and every node in the
//! harness roots `Advisory`, the Attestation plane goes dark, and the trace
//! ladder reads `arrive=0` with nothing in the logs but a token.
//!
//! That happened. The block was byte-identical to what our generator printed —
//! and the generator was WRONG, signing a two-key literal that never matched
//! persist's subject-bound terminus. This test, run in a worktree at the last
//! green commit (persist v38.7.0 / verify v14.0.0), fails with the identical
//! text: the block had never rooted. The ladder was green because edge < v20
//! did not make `Rooted` load-bearing for Attestation carriage; edge v20 does
//! (f5194e5, c2b1e4c), and the trace plane went dark the day we adopted it.
//! CIRISEdge hit the mirror image two days earlier by transcribing OUR block
//! (edge 82d8650). Three copies of one minter; ours was wrong from the start.
//!
//! This is not a generator. It runs persist's real `root_binding` — the walk the
//! canonical runs when the agent announces — against a directory seeded exactly
//! as a harness node seeds one, and asserts the terminus CONFIRMS. When it fails
//! it prints persist's `detail`, which names the link and quotes verify.
//!
//! The block itself is minted by PERSIST (v47.4.0+, CIRISPersist#805;
//! CIRISServer#637): from a CIRISPersist checkout at the tag Cargo.lock pins,
//!
//! ```text
//! cargo run --example mint_test_anchor --features test-anchor
//! ```
//!
//! prints all six values for the shared harness seed plus a
//! `CIRIS_TEST_TRUST_ROOT_MINTED_BY` line naming the pair; paste all seven.
//! CIRISEdge's old `tests/anchor_block_generate.rs` is deleted. Ed25519 is
//! deterministic, so compare `SCRUB` to know whether a block is this pair's.
#![cfg(feature = "test-anchor")]

use std::collections::BTreeMap;

fn compose_block() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/harness/native/test_anchor_env.yml"
    ))
    .expect("read harness/native/test_anchor_env.yml");
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some((k, v)) = t.split_once(": \"") {
            if k.starts_with("CIRIS_TEST") && v.ends_with('"') {
                out.insert(k.to_owned(), v.trim_end_matches('"').to_owned());
            }
        }
    }
    out
}

#[tokio::test]
async fn the_compose_anchor_block_roots_under_this_repos_pins() {
    use ciris_persist::federation::rooting::{root_binding, RootingVerdict};

    let block = compose_block();
    for k in [
        "CIRIS_TESTING_MODE",
        "CIRIS_TEST_TRUST_ROOT",
        "CIRIS_TEST_TRUST_ROOT_PQC",
        "CIRIS_TEST_TRUST_ROOT_SCRUB",
        "CIRIS_TEST_TRUST_ROOT_SCRUB_PQC",
        "CIRIS_TEST_TRUST_ROOT_SEED",
    ] {
        let v = block
            .get(k)
            .unwrap_or_else(|| panic!("{k} missing from the compose block — all six are required"));
        // An override from the caller wins, so the mutation check below can hand
        // in a stale scrub without editing the file.
        if std::env::var(k).is_err() {
            std::env::set_var(k, v);
        }
    }

    // Open the engine the way a harness node does: migrations run, and the
    // genesis accord holders are seeded from `effective_accord_holder_records`,
    // which resolves to persist's SYNTHETIC test-anchor rows while the block is
    // armed — carrying the env-supplied scrub. Nothing is hand-seeded here, so
    // this is the row the canonical actually holds.
    let pqc = std::sync::Arc::new(
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(
            &[0x51; 32],
            "pin-node-pqc".to_string(),
        )
        .expect("ML-DSA-65 seed"),
    );
    let signer = std::sync::Arc::new(ciris_persist::prelude::LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x50; 32]),
        "pin-node".to_string(),
        Some(pqc),
        Some("pin-node-pqc".to_string()),
    ));
    let engine = ciris_persist::prelude::Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("in-memory engine");
    let dir = engine.federation_directory();
    let terminus = dir
        .lookup_public_key("test-accord-holder-0")
        .await
        .expect("lookup terminus")
        .expect("the engine seeds test-accord-holder-0 while the block is armed");

    // The walk the canonical runs when a peer announces.
    match root_binding(&*dir, &terminus.key_id, &terminus.pubkey_ed25519_base64).await {
        RootingVerdict::Confirmed { .. } => {}
        RootingVerdict::Rejected { rejection } => panic!(
            "the compose anchor block does NOT root under this repo's pins: {} — {rejection:?}\n\
             The scrub in harness/native/test_anchor_env.yml was minted against a \
             different persist/verify pair. Re-mint it against the pins in Cargo.lock \
             (from a CIRISPersist checkout at the pinned tag: `cargo run --example \
             mint_test_anchor --features test-anchor`) and paste all seven lines; the \
             anchor pubkeys and SEED will not change, the two SCRUB values will.",
            rejection.kind()
        ),
    }
}
