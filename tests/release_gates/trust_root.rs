//! **The trust-root rungs** — the genesis is baked, and the kill switch seats 2-of-3.
//!
//! Direct gates: they open a fresh store and read back the genesis the pinned
//! substrate carries. Software keys throughout, so the whole rung runs in CI with
//! no YubiKey and no operator.
//!
//! 0.7.2 (persist 63): `federation::hardware_attestation`, the 0.5 policy that
//! judged a holder admitted at runtime, is gone. No door of this node admits one
//! now: the holders are the ones the genesis in force places, so the custody rung
//! reads what that genesis placed.

use ciris_persist::federation::edition2::genesis::GenesisInForce;

use crate::ladder::{assert_proven, TRUST_ROOT};

/// The genesis a fresh store holds after open.
async fn genesis_of_a_fresh_store(name: &str) -> GenesisInForce {
    use ciris_persist::prelude::{Engine, LocalSigner};

    let home = std::env::temp_dir().join(format!("release-gate-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("temp home");
    let pqc = std::sync::Arc::new(
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x47; 32], "gate-pqc".to_owned())
            .expect("pqc seed"),
    );
    let signer = std::sync::Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x46; 32]),
        "gate-node".to_owned(),
        Some(pqc),
        Some("gate-pqc".to_owned()),
    ));
    // `CIRIS_TEST_DSN` asks the other backend (scripts/with_test_postgres.sh):
    // a genesis that imports on sqlite alone has shipped before (CIRISServer#381).
    let dsn = std::env::var("CIRIS_TEST_DSN")
        .unwrap_or_else(|_| format!("sqlite:///{}", home.join("gate.db").display()));
    let engine = Engine::with_signer(signer, &dsn).await.expect("engine open");
    let f = ciris_persist::federation::edition2::genesis::genesis_in_force(
        engine.federation_directory().as_ref(),
    )
    .await
    .expect("genesis read back");
    let _ = std::fs::remove_dir_all(&home);
    f
}

/// The kill-switch roster is 2-of-3: three seats, quorum two, and the seats are
/// the three ceremony holders. One seat cannot act alone, and losing one seat
/// cannot lock everyone out. A build with no baked genesis places no holder, and
/// fails here: its kill switch would have no roster the operator can't edit.
///
/// Persist 63 reads the roster from the genesis in force (Verify 24 deleted the
/// 0.5 `accord_genesis` document and its roster).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_kill_switch_roster_is_2_of_3() {
    use base64::Engine as _;

    let f = genesis_of_a_fresh_store("roster").await;
    let seated: std::collections::BTreeSet<String> = f
        .holders()
        .iter()
        .map(|h| base64::engine::general_purpose::STANDARD.encode(h.key.ed25519_half()))
        .collect();
    let ceremony: std::collections::BTreeSet<String> =
        ciris_server::accord_provision::GENESIS_HOLDER_ED25519
            .iter()
            .map(|(_, k)| (*k).to_owned())
            .collect();
    assert_eq!(
        seated, ceremony,
        "\n\
         🚫 RELEASE GATE [trust-root-baked] — DO NOT TAG.\n\
         \n\
         Unsafe to ship: the holders the baked genesis places are not the three holders\n\
         of the ceremony. Whoever holds the other keys holds this build's kill switch.\n"
    );
    let quorum = ciris_persist::federation::admission::strict_majority(seated.len());
    assert_eq!(
        (seated.len(), quorum),
        (3, 2),
        "\n\
         🚫 RELEASE GATE [trust-root-baked] — DO NOT TAG.\n\
         \n\
         Unsafe to ship: the HUMANITY_ACCORD roster is not 2-of-3. At quorum 1 a single\n\
         seat can halt the whole mesh unilaterally; a 2-of-2 roster has no redundancy, so\n\
         one lost key leaves the mesh with no kill switch for the rest of its life.\n"
    );
}

/// **The custody floor still has teeth.** Every holder the genesis places holds
/// the classical half in hardware and the ML-DSA-65 half offline on removable
/// media. A software-held seat makes the kill switch forgeable by whoever can
/// read that machine's disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_every_kill_switch_seat_is_held_in_hardware() {
    let f = genesis_of_a_fresh_store("custody").await;
    assert!(!f.holders().is_empty(), "no holder is placed");
    for h in f.holders() {
        assert!(
            h.hardware_class.starts_with("YubiKey") && h.pq_custody.as_str() == "removable_offline",
            "\n\
             🚫 RELEASE GATE [trust-root-baked] — DO NOT TAG.\n\
             \n\
             Unsafe to ship: kill-switch holder {} is held as {} / {}, not in a hardware\n\
             token with its post-quantum half offline.\n",
            h.identity_ref,
            h.hardware_class,
            h.pq_custody.as_str(),
        );
    }
}

/// The baked genesis must be a real ceremony BUNDLE: a node opening a fresh
/// store imports it at the import door, and what it then holds names the accord
/// family, at least three holders (the 2-of-3) and the serve seats.
///
/// 0.6 (persist 62): the `ceg-genesis-bundle/1` JSON seed
/// (`canonical_genesis_bundle()`) is deleted; the only genesis is the baked
/// `ceg-genesis-bundle/2` (`edition2::genesis::BAKED_BUNDLES`) read back through
/// `genesis_in_force`. The bundle-1 delegation plane (`attestations[]`) has no
/// counterpart in 62 and is not asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_canonical_seed_is_a_ceremony_bundle() {
    use ciris_persist::federation::edition2::genesis::BAKED_BUNDLES;

    assert!(!BAKED_BUNDLES.is_empty(), "no genesis bundle is baked into this build");
    let f = genesis_of_a_fresh_store("genesis").await;
    let mut missing: Vec<String> = Vec::new();
    if !f.is_held() {
        missing.push(format!("a fresh store holds no valid genesis after open ({} held)", f.held));
    }
    if f.seats().is_empty() {
        missing.push("no serve seat — no canonical to anchor".into());
    }
    if f.holders().len() < 3 {
        missing.push(format!(
            "{} holder(s) — the 2-of-3 is what makes this a ceremony output rather than a \
             file someone wrote",
            f.holders().len()
        ));
    }
    if f.family_key_id().map_or(true, str::is_empty) {
        missing.push("the bundle names no accord family".into());
    }
    assert!(
        missing.is_empty(),
        "\n\
         🚫 RELEASE GATE [trust-root-baked] — DO NOT TAG.\n\
         \n\
         Unsafe to ship: the baked genesis is not a complete ceremony bundle. A\n\
         node booting from it comes up UNROOTED, and an unrooted node's serve gate\n\
         refuses every peer — which presents as 'the mesh is quiet', not as an error.\n\
         That is CIRISPersist#480, and it is indistinguishable from a healthy idle node\n\
         from the outside.\n\
         \n\
         {}\n",
        missing.join("\n"),
    );
}

/// The bake and the first-run claim are proven end to end elsewhere; this rung
/// keeps those instruments installed.
#[test]
fn gate_trust_root_bootstrap_stays_proven() {
    assert_proven(&TRUST_ROOT);
}
