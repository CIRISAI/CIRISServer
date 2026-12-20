//! TRUE end-to-end QA gate for the genesis-mesh SEED via the KEY PLANE
//! (deploy-with-confidence). Complements `mesh_seed_e2e.rs` (which covers the
//! relay/trace Attestation path); this proves the admit-node → rooting loop for
//! **key records** across TWO independent engines, driving the REAL edge
//! replication bridge (no mocks of our own logic):
//!
//!   1. **Seed** — the baked HUMANITY_ACCORD anchor (A1) is present on BOTH nodes
//!      (persist v12.0.2 first-boot seed, simulated here by registering A1).
//!   2. **Producer** (CIRISServer#150 / CIRISPersist#351) — node A holds its
//!      boot-time SELF-signed own row, then `Engine::adopt_scrub_upgrade` upgrades
//!      it IN PLACE to the A1-scrubbed (anchored) record.
//!   3. **Publish-own** (CIRISEdge#257 / edge v8.6.x) — A's replication bridge with
//!      the Key-plane `key_selector` = A's own key_id advertises A's OWN anchored
//!      record over `EnvelopeKind::Key` (`list_envelope_refs` + `fetch_envelope_bytes`).
//!   4. **Receive** — node B applies those exact wire bytes via the bridge
//!      (`apply_envelope_bytes`) — the receive side of anti-entropy.
//!   5. **Root** — B now ROOTS A at the accord anchor (`root_binding_anchored`),
//!      which it could NOT do before receiving A's record.
//!
//! The Reticulum transport hop + the scheduler cadence are edge's own tested
//! concerns; this gate proves OUR composition (producer + publish-set selection +
//! apply + root) end-to-end and deterministically, with software keys.

use std::sync::Arc;

use base64::Engine as _;

use ciris_edge::replication::{
    BridgeConfig, CohortProvider, EnvelopeKind, FederationDirectoryReplicationBridge,
    ReplicationDirectory,
};
use ciris_persist::federation::rooting::{root_binding_anchored, RootingVerdict};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::federation::SignedKeyRecord as PersistSignedKeyRecord;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_persist::store::sqlite::SqliteBackend;

use ciris_verify_core::federation_self_record::{
    produce_scrubbed_key_record, produce_self_key_record, ScrubTarget, SignedKeyRecord,
};
use ciris_verify_core::self_at_login::HybridSigningIdentity;

use ciris_keyring::MlDsa65SoftwareSigner;
use ed25519_dalek::SigningKey;

/// A fresh in-memory sqlite Engine with a distinct signer seed.
async fn engine(seed: u8, alias: &str) -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&[seed; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0xFF; 32], format!("{alias}-pqc"))
            .expect("ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        alias.to_string(),
        Some(pqc),
        Some(format!("{alias}-pqc")),
    ));
    Arc::new(
        Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("Engine::with_signer (sqlite::memory:)"),
    )
}

/// A fresh software hybrid identity named `<label>-<fp>` of its own Ed25519 key —
/// persist v59 (CIRISPersist#1103) refuses any other key_id at registration, so
/// `HybridSigningIdentity::generate(label)` (which names it `label`) no longer admits.
fn generate(label: &str) -> HybridSigningIdentity {
    let ed = ciris_crypto::Ed25519Signer::random().expect("ed25519 signer");
    let key_id = ciris_persist::federation::key_id::derive_key_id(label, ed.verifying_key().as_bytes());
    let mldsa = ciris_crypto::MlDsa65Signer::new().expect("ML-DSA-65 signer");
    HybridSigningIdentity::new(key_id, ed, mldsa)
}

fn to_persist(v: &SignedKeyRecord) -> PersistSignedKeyRecord {
    serde_json::from_value(serde_json::to_value(v).expect("serialize verify record"))
        .expect("deserialize into persist record")
}

fn ed32(b64: &str) -> [u8; 32] {
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .expect("b64 ed25519")
        .try_into()
        .expect("32-byte ed25519")
}

async fn roots(backend: &SqliteBackend, key_id: &str, ed_b64: &str, anchor: &[[u8; 32]]) -> bool {
    matches!(
        root_binding_anchored(backend, key_id, ed_b64, anchor).await,
        RootingVerdict::Confirmed { .. }
    )
}

#[tokio::test]
async fn admit_node_seed_replicates_and_peer_roots_end_to_end() {
    let node_a_key = "canonical-node-a-test";
    let node_b_key = "canonical-node-b-test";

    let engine_a = engine(0xA0, node_a_key).await;
    let engine_b = engine(0xB0, node_b_key).await;
    let now = chrono::Utc::now().to_rfc3339();

    // (1) SEED — A1, the baked HUMANITY_ACCORD anchor, present on BOTH nodes.
    let a1 = generate("humanity-accord-a1-test");
    let a1_anchor = produce_self_key_record(&a1, "steward,accord_holder", &now, None, &[])
        .await
        .expect("A1 anchor");
    let a1_ed = ed32(&a1_anchor.record.pubkey_ed25519_base64);
    for e in [&engine_a, &engine_b] {
        e.register_federation_key({
            let mut r = to_persist(&a1_anchor);
            r.record.attestation_evidence = Some(accord_test_evidence());
            r
        })
        .await
        .expect("seed A1 anchor");
    }

    // Node A's identity + its BOOT-time SELF-signed own row (what register_self_key
    // writes) in A's directory.
    let node_a = generate(node_a_key);
    // A's registered id (the engine alias stays the bare label).
    let node_a_id = node_a.key_id().to_string();
    let a_self = produce_self_key_record(&node_a, "node", &now, None, &[])
        .await
        .expect("A self record");
    let a_ed_b64 = a_self.record.pubkey_ed25519_base64.clone();
    let a_mldsa_b64 = a_self
        .record
        .pubkey_ml_dsa_65_base64
        .clone()
        .expect("A ml_dsa");
    engine_a
        .register_federation_key(to_persist(&a_self))
        .await
        .expect("A self-signed own row");

    let anchor_set = [a1_ed];

    // Precondition: B cannot root A (it has never seen A's record).
    assert!(
        !roots(
            engine_b.sqlite_backend().unwrap().as_ref(),
            &node_a_id,
            &a_ed_b64,
            &anchor_set
        )
        .await,
        "precondition: B must NOT root A before receiving A's record"
    );

    // (2) PRODUCER — A1 scrub-signs A; A adopts the upgrade onto its OWN row.
    let a_scrubbed = produce_scrubbed_key_record(
        &a1,
        ScrubTarget {
            key_id: node_a_id.clone(),
            pubkey_ed25519_base64: a_ed_b64.clone(),
            pubkey_ml_dsa_65_base64: a_mldsa_b64,
            identity_type: "node".to_string(),
            roles: Vec::new(),
        },
        &now,
        None,
        &[],
    )
    .await
    .expect("A1 scrub-signs A");
    engine_a
        .adopt_scrub_upgrade(to_persist(&a_scrubbed))
        .await
        .expect("A adopts the scrub upgrade onto its own row");

    // A's own row roots LOCALLY now — the producer worked.
    assert!(
        roots(
            engine_a.sqlite_backend().unwrap().as_ref(),
            &node_a_id,
            &a_ed_b64,
            &anchor_set
        )
        .await,
        "A's own row must root locally after adopt"
    );

    // (3) PUBLISH-OWN — A's bridge with the Key-plane selector = A's own key_id.
    let a_dir: Arc<dyn FederationDirectory> = engine_a.federation_directory();
    let cohort_a: CohortProvider = Arc::new(move || vec![node_b_key.to_string()]);
    let key_sel: CohortProvider = {
        let id = node_a_id.clone();
        Arc::new(move || vec![id.clone()])
    };
    let a_bridge =
        FederationDirectoryReplicationBridge::with_config(a_dir, cohort_a, BridgeConfig::default())
            .with_self_provider(Some(key_sel));

    let refs = a_bridge.list_envelope_refs(EnvelopeKind::Key).await;
    assert_eq!(
        refs.len(),
        1,
        "A publishes exactly its OWN record on the Key plane (selector-scoped), got {refs:?}"
    );
    // CIRISPersist#547 — RESOLVED in persist v24.1.0. `adopt_scrub_upgrade` used
    // to mutate `federation_keys` in place without maintaining
    // `signed_wire_index`, so A advertised a Key ref it could not serve until its
    // next restart. A characterization pin lived here asserting that MISS, plus a
    // post-rebuild success proving the diagnosis was index staleness rather than a
    // serialization skew.
    //
    // The pin did its job the way a good one does: it started FAILING the moment
    // persist fixed the mutators, which is the signal to delete it. Restored to
    // the direct expectation — A serves its own record bytes, no rebuild needed.
    let bytes = a_bridge
        .fetch_envelope_bytes(EnvelopeKind::Key, &refs[0].envelope_hash)
        .await
        .expect("A serves its own record bytes");

    // (4) RECEIVE — B applies the exact wire bytes via its bridge (anti-entropy RX).
    let b_dir: Arc<dyn FederationDirectory> = engine_b.federation_directory();
    let b_bridge = FederationDirectoryReplicationBridge::with_config(
        b_dir,
        {
            let id = node_a_id.clone();
            Arc::new(move || vec![id.clone()])
        },
        BridgeConfig::default(),
    );
    // CIRISEdge#425 — `ApplyOutcome`, not a bool: a refusal now carries WHY, so a
    // failure here names the gate instead of asserting `false`. CIRISEdge#426 —
    // `source_peer`; `None` because this drives the bridge directly with no
    // authenticated transport peer.
    let admitted = b_bridge
        .apply_envelope_bytes(EnvelopeKind::Key, &bytes, None)
        .await;
    assert!(
        admitted.is_admitted(),
        "B must admit A's anchored record (validates against seeded A1) — got {admitted:?}"
    );

    // (5) ROOT — B now roots A at the accord anchor. THE SEED CLOSED.
    assert!(
        roots(
            engine_b.sqlite_backend().unwrap().as_ref(),
            &node_a_id,
            &a_ed_b64,
            &anchor_set
        )
        .await,
        "after receiving A's anchored record, B MUST root A — the mesh seed is complete"
    );

    // Negative: B still won't root A under a WRONG anchor set (the gate bites).
    assert!(
        !roots(
            engine_b.sqlite_backend().unwrap().as_ref(),
            &node_a_id,
            &a_ed_b64,
            &[[0x11u8; 32]]
        )
        .await,
        "B must NOT root A when A1 is not the pinned anchor"
    );
}

/// CIRISPersist#443/v17 made accord-holder `attestation_evidence` MANDATORY at
/// registration (was lenient in v16). This software fixture supplies the minimal
/// structurally-valid evidence the persist gate checks for presence; real chain
/// validation is the consumer's job (CC 4.2.2.1), not this admission gate.
fn accord_test_evidence() -> serde_json::Value {
    serde_json::json!({
        "platform_attestation": {
            "ExternalSecureElement": {
                "hardware_class": "YubiKey_5_FIPS",
                "attestation_cert_der": [1u8, 2, 3],
                "attestation_chain_der": [[4u8, 5, 6]],
                "firmware": "5.7.4",
                "serial": 12_345_678u64,
                "fips_certified": true,
                "touch_always": true,
            }
        },
        "nonce_captured_at": chrono::Utc::now().to_rfc3339(),
    })
}
