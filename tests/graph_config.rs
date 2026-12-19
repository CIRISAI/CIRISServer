//! Config-as-CEG (Server 0.5 Phase 1) — the signed GraphConfig store over the
//! CEG. Drives [`ciris_server::graph_config`] directly against an in-memory
//! hybrid-signed Engine (the SAME setup `tests/peer_replication.rs` uses), proving
//! the round-trip, version-chaining, latest-wins, prefix-listing, and
//! revoke-reads-as-absent behaviors.

use ciris_server::attestation_reads::AllAttestations as _;
use std::sync::Arc;

use ed25519_dalek::SigningKey;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::types::{attestation_type, identity_type};
use ciris_persist::prelude::{Engine, LocalSigner};

use ciris_server::graph_config;
use ciris_server::{ConfigScope, ConfigValue};

const NODE_KEY_ID: &str = "ciris-server";

/// Stand up the node: in-memory substrate keyed by a HYBRID node-identity signer
/// (Ed25519 + ML-DSA-65 software seed) so `sign_hybrid` (the config write) works.
/// Mirrors `tests/peer_replication.rs::node_a`.
async fn node() -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&[0xA1; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xA2; 32], format!("{NODE_KEY_ID}-pqc"))
            .expect("node ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        NODE_KEY_ID.to_string(),
        Some(pqc),
        Some(format!("{NODE_KEY_ID}-pqc")),
    ));
    let engine = Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("Engine::with_signer (sqlite::memory:) must succeed");
    Arc::new(engine)
}

/// Register the node's own steward key (the `put_attestation` attesting-key FK
/// precondition for any self-attested write). Mirrors
/// `tests/peer_replication.rs::register_self`.
/// The node's #247 DERIVED federation key_id — what `set_config` /
/// `emit_attestation_self` use in prod (`cfg.key_id`); the `NODE_KEY_ID` const
/// is the keystore ALIAS, not the wire key_id.
async fn node_key_id(engine: &Engine) -> String {
    engine
        .local_derived_key_id()
        .await
        .expect("derive node federation key_id")
}

async fn register_self(engine: &Engine) {
    let key_id = node_key_id(engine).await;
    // Through the ONE door (CIRISServer#402): the registration envelope now BINDS
    // ITS SUBJECT. The hand-rolled `{"key_id": …}` shape named neither the
    // identity type nor either pubkey, and persist v31 refuses it — an envelope
    // that does not name its subject stands for any record it is pasted onto
    // (CIRISPersist#659).
    // 0.6: the node's own key:record through persist 62's door.
    let registered = engine
        .register_self_federation_key("node", None, None)
        .await
        .expect("register the node key (key:record)");
    assert_eq!(registered, key_id);
}

/// Each `ConfigValue` variant round-trips through set_config → get_config.
#[tokio::test]
async fn each_value_variant_round_trips() {
    let engine = node().await;
    register_self(&engine).await;

    let cases: Vec<(&str, ConfigValue)> = vec![
        ("k.str", ConfigValue::Str("hello".to_string())),
        ("k.i64", ConfigValue::I64(-42)),
        ("k.f64", ConfigValue::F64(1.5)),
        ("k.bool", ConfigValue::Bool(true)),
        (
            "k.list",
            ConfigValue::List(vec![
                serde_json::json!(1),
                serde_json::json!("two"),
                serde_json::json!(true),
            ]),
        ),
        ("k.dict", {
            let mut m = serde_json::Map::new();
            m.insert("a".to_string(), serde_json::json!(1));
            m.insert("b".to_string(), serde_json::json!("x"));
            ConfigValue::Dict(m)
        }),
    ];

    for (key, value) in &cases {
        let written = graph_config::set_config(
            &engine,
            key,
            value.clone(),
            "owner-user",
            ConfigScope::Local,
        )
        .await
        .expect("set_config");
        assert_eq!(written.version, 1, "first write is version 1");
        assert_eq!(
            written.previous_version, None,
            "first write has no previous"
        );

        let read = graph_config::get_config(&engine, key)
            .await
            .expect("get_config")
            .expect("key present after write");
        assert_eq!(
            &read.value, value,
            "value for {key} must round-trip exactly"
        );
        assert_eq!(read.updated_by, "owner-user");
        assert_eq!(read.scope, ConfigScope::Local);
    }

    // Typed accessors.
    assert_eq!(
        graph_config::get_str(&engine, "k.str").await.unwrap(),
        Some("hello".to_string())
    );
    assert_eq!(
        graph_config::get_i64(&engine, "k.i64").await.unwrap(),
        Some(-42)
    );
    assert_eq!(
        graph_config::get_f64(&engine, "k.f64").await.unwrap(),
        Some(1.5)
    );
    assert_eq!(
        graph_config::get_bool(&engine, "k.bool").await.unwrap(),
        Some(true)
    );
}

/// set_config twice on the same key → version increments, previous_version
/// chains, get_config returns the latest.
#[tokio::test]
async fn set_twice_increments_version_and_chains_previous() {
    let engine = node().await;
    register_self(&engine).await;

    let v1 = graph_config::set_config(
        &engine,
        "tunable.x",
        ConfigValue::I64(1),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("first set");
    assert_eq!(v1.version, 1);
    assert_eq!(v1.previous_version, None);

    let v2 = graph_config::set_config(
        &engine,
        "tunable.x",
        ConfigValue::I64(2),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("second set");
    assert_eq!(v2.version, 2, "second write increments the version");
    assert!(
        v2.previous_version.is_some(),
        "second write chains previous_version to the prior row id"
    );

    let latest = graph_config::get_config(&engine, "tunable.x")
        .await
        .expect("get_config")
        .expect("key present");
    assert_eq!(latest.version, 2, "get returns the highest version");
    assert_eq!(
        latest.value,
        ConfigValue::I64(2),
        "get returns the latest value (latest-wins)"
    );
    assert_eq!(latest.previous_version, v2.previous_version);
}

/// list_configs(prefix) returns the latest-per-key filtered by prefix.
#[tokio::test]
async fn list_configs_returns_latest_per_key_filtered_by_prefix() {
    let engine = node().await;
    register_self(&engine).await;

    // Two keys under "replication.", one outside.
    graph_config::set_config(
        &engine,
        "replication.reconcile_secs",
        ConfigValue::I64(30),
        "owner",
        ConfigScope::Local,
    )
    .await
    .unwrap();
    // Overwrite the first key — list must show the latest.
    graph_config::set_config(
        &engine,
        "replication.reconcile_secs",
        ConfigValue::I64(60),
        "owner",
        ConfigScope::Local,
    )
    .await
    .unwrap();
    graph_config::set_config(
        &engine,
        "replication.max_peers",
        ConfigValue::I64(8),
        "owner",
        ConfigScope::Local,
    )
    .await
    .unwrap();
    graph_config::set_config(
        &engine,
        "safety.age_gate",
        ConfigValue::Bool(true),
        "owner",
        ConfigScope::Identity,
    )
    .await
    .unwrap();

    let filtered = graph_config::list_configs(&engine, Some("replication."))
        .await
        .expect("list_configs(prefix)");
    assert_eq!(
        filtered.len(),
        2,
        "exactly the two replication.* keys (latest-per-key)"
    );
    assert_eq!(
        filtered.get("replication.reconcile_secs").unwrap().value,
        ConfigValue::I64(60),
        "list shows the LATEST value for an overwritten key"
    );
    assert_eq!(
        filtered.get("replication.reconcile_secs").unwrap().version,
        2
    );
    assert!(filtered.contains_key("replication.max_peers"));
    assert!(
        !filtered.contains_key("safety.age_gate"),
        "prefix filter excludes non-matching keys"
    );

    // No prefix → all three distinct keys.
    let all = graph_config::list_configs(&engine, None)
        .await
        .expect("list_configs(None)");
    assert_eq!(all.len(), 3, "all distinct keys, latest-per-key");
}

/// A recanted (RECANTS) config row reads as absent (revocation honored).
#[ignore = "0.5 row shape (scores/supersedes/recants attestations, config:v1 legacy rows); 0.6 writes config_set statements, covered by tests/config_set_v62.rs"]
#[tokio::test]
async fn recanted_key_reads_as_absent() {
    let engine = node().await;
    register_self(&engine).await;

    let written = graph_config::set_config(
        &engine,
        "ephemeral.flag",
        ConfigValue::Bool(true),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("set_config");

    // Present before recant.
    assert!(
        graph_config::get_config(&engine, "ephemeral.flag")
            .await
            .unwrap()
            .is_some(),
        "key present before recant"
    );

    // Emit a RECANTS by the node targeting the config row's attestation_id.
    recant_row(&engine, &written_row_id(&engine, "ephemeral.flag").await).await;
    // (written.version sanity)
    assert_eq!(written.version, 1);

    let after = graph_config::get_config(&engine, "ephemeral.flag")
        .await
        .expect("get_config after recant");
    assert!(after.is_none(), "a recanted key MUST read as absent");

    // And it drops out of the listing too.
    let listed = graph_config::list_configs(&engine, None).await.unwrap();
    assert!(
        !listed.contains_key("ephemeral.flag"),
        "recanted key is excluded from list_configs"
    );
}

/// Find the substrate `attestation_id` of the latest config row for a key (by
/// reading the raw directory rows the store wrote).
async fn written_row_id(engine: &Arc<Engine>, key: &str) -> String {
    let nk = node_key_id(engine).await;
    let rows = engine
        .federation_directory()
        .attestations_by_all(&nk)
        .await
        .expect("list attestations by node");
    rows.into_iter()
        .filter(|a| {
            // The first write of a key is a `scores` row, every renewal a
            // `supersedes` on the key's OWN leaf (persist v42, CC 3.4.5.1).
            (a.attestation_type == attestation_type::SCORES
                || a.attestation_type == attestation_type::SUPERSEDES)
                && a.attestation_envelope
                    .get("dimension")
                    .and_then(|d| d.as_str())
                    == Some(graph_config::config_dimension(key).as_str())
                && a.attestation_envelope.get("key").and_then(|k| k.as_str()) == Some(key)
        })
        .max_by_key(|a| {
            a.attestation_envelope
                .get("version")
                .and_then(|v| v.as_u64())
        })
        .map(|a| a.attestation_id)
        .expect("config row for key present")
}

/// Emit a node-authored RECANTS attestation targeting `target_attestation_id`
/// (subject_key_ids carries the row id) — the revocation shape `config_key_revoked`
/// recognizes.
async fn recant_row(engine: &Arc<Engine>, target_attestation_id: &str) {
    // Through the ONE door (CIRISServer#402). The hand-rolled version set both the
    // signed `asserted_at` AND the column from one `Utc::now()` — which looks
    // correct and is not: the instant carried nanoseconds postgres cannot store,
    // so persist v31 refused the row (CIRISPersist#598). The stamp truncates.
    let nk = node_key_id(engine).await;
    let mut spec = ciris_server::attest::Spec::new(
        attestation_type::RECANTS,
        ciris_persist::federation::types::cohort_scope::FEDERATION,
        serde_json::json!({
            "dimension": "config:v1",
            "attesting_key_id": nk,
            "recants": target_attestation_id,
        }),
    );
    spec.attested_key_id = Some(nk.clone());
    // A recant's SUBJECT is the ROW it kills, not a key — the shape
    // `config_key_revoked` recognizes. So the two are set separately here rather
    // than through `Spec::about`, which sets them to the same value.
    spec.subject_key_ids = vec![target_attestation_id.to_string()];
    ciris_server::attest::emit(
        engine,
        ciris_server::attest::KeySigner::Engine(engine),
        spec,
    )
    .await
    .expect("put recant attestation");
}

/// CIRISServer#557: fifty keyed reads are ONE scan, a write invalidates, and
/// the snapshot handle and the per-key getters agree.
#[tokio::test]
async fn fifty_reads_are_one_scan_and_a_write_invalidates() {
    let engine = node().await;
    register_self(&engine).await;
    for (k, v) in [("a.one", 1), ("a.two", 2), ("b.three", 3)] {
        graph_config::set_config(&engine, k, ConfigValue::I64(v), "owner", ConfigScope::Local)
            .await
            .expect("set_config");
    }
    graph_config::invalidate_engine(&engine);
    // THIS engine's snapshot ordinal — not the process counter. `SCANS` counts
    // every engine in the binary, and the sibling tests here run their own
    // engines on parallel threads; each engine now has its own cache slot, so
    // a neighbour's read or write cannot evict ours (Codex on #570), and what
    // this test asserts is that ITS reads were served by ONE snapshot.
    let first = graph_config::snapshot(&engine).await.expect("snapshot");
    let before = first.scan;
    let t0 = std::time::Instant::now();
    for _ in 0..50 {
        assert_eq!(
            graph_config::get_i64(&engine, "a.one").await.unwrap(),
            Some(1)
        );
        assert_eq!(
            graph_config::get_i64(&engine, "b.three").await.unwrap(),
            Some(3)
        );
        assert!(graph_config::get_str(&engine, "nope")
            .await
            .unwrap()
            .is_none());
    }
    let listed = graph_config::list_configs(&engine, Some("a."))
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);
    let after = graph_config::snapshot(&engine)
        .await
        .expect("snapshot")
        .scan;
    // The SAME snapshot served everything — plus one rescan per snapshot TTL
    // the loop itself outlived. On a cold macOS or Windows runner 150 awaits
    // took longer than the 2 s TTL and the snapshot legitimately expired
    // mid-loop (main 55b8c7a, both lanes); that is the cache working, not a
    // scan per read. The budget is derived from the measured elapsed time.
    let elapsed = t0.elapsed();
    let budget = (elapsed.as_millis() / graph_config::CONFIG_SNAPSHOT_TTL.as_millis()) as u64;
    let rescans = after - before;
    assert!(
        rescans <= budget,
        "150 keyed reads + one list must be served by ONE snapshot (plus one rescan per TTL \
         elapsed — {elapsed:?}, budget {budget}); this engine rescanned {rescans} time(s)"
    );

    let snap = graph_config::snapshot(&engine).await.unwrap();
    assert_eq!(snap.i64("a.two"), Some(2));
    assert_eq!(snap.list(None).len(), 3);
    assert_eq!(snap.rows(), 3);
    // THIS engine's ordinal again, for the reason stated above: `SCANS` counts
    // every engine in the binary and the sibling tests run their own on
    // parallel threads, so comparing the process counter to an engine ordinal
    // asserts something about the neighbours. It held only while none of them
    // happened to scan in this window, and on a Windows runner one did (PR
    // #576). Same TTL budget as the read loop: an expiry between the two reads
    // is the cache working.
    let budget = (t0.elapsed().as_millis() / graph_config::CONFIG_SNAPSHOT_TTL.as_millis()) as u64;
    assert!(
        snap.scan - before <= budget,
        "the handle reused the cache: this engine scanned {} time(s) over the whole test,          budget {budget}",
        snap.scan - before
    );

    graph_config::set_config(
        &engine,
        "a.one",
        ConfigValue::I64(11),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("set_config");
    assert_eq!(
        graph_config::get_i64(&engine, "a.one").await.unwrap(),
        Some(11)
    );
    // Engine-scoped for the same reason: a neighbour's scan must not be able to
    // satisfy this, and its absence must not be able to fail it.
    let after_write = graph_config::snapshot(&engine)
        .await
        .expect("snapshot")
        .scan;
    assert!(
        after_write > after,
        "a write must make the next read scan (this engine: {after} -> {after_write})"
    );
    assert_eq!(
        snap.i64("a.one"),
        Some(1),
        "a snapshot is a snapshot: the old handle still says what it saw"
    );
}

/// The TTL is the bound on writes this process cannot see; it must stay short
/// enough that a burst is one scan and an external write is live promptly.
#[tokio::test]
async fn an_expired_snapshot_rescans() {
    use std::sync::atomic::Ordering;
    let engine = node().await;
    register_self(&engine).await;
    graph_config::set_config(
        &engine,
        "ttl.key",
        ConfigValue::Bool(true),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("set_config");
    let first = graph_config::snapshot(&engine).await.unwrap();
    let n = graph_config::SCANS.load(Ordering::Relaxed);
    assert!(
        graph_config::CONFIG_SNAPSHOT_TTL.as_secs() <= 5,
        "the staleness bound must stay small"
    );
    tokio::time::sleep(graph_config::CONFIG_SNAPSHOT_TTL + std::time::Duration::from_millis(200))
        .await;
    let second = graph_config::snapshot(&engine).await.unwrap();
    assert!(
        second.scan > first.scan && graph_config::SCANS.load(Ordering::Relaxed) > n,
        "an expired snapshot rescans"
    );
}

/// Every row this node wrote for `key` on the key's OWN leaf, oldest version
/// first — the raw substrate view of the renewal chain.
async fn config_rows(
    engine: &Arc<Engine>,
    key: &str,
) -> Vec<ciris_persist::federation::types::Attestation> {
    let nk = node_key_id(engine).await;
    let leaf = graph_config::config_dimension(key);
    let mut rows: Vec<_> = engine
        .federation_directory()
        .attestations_by_all(&nk)
        .await
        .expect("list attestations by node")
        .into_iter()
        .filter(|a| {
            a.attestation_envelope
                .get("dimension")
                .and_then(|d| d.as_str())
                == Some(leaf.as_str())
        })
        .collect();
    rows.sort_by_key(|a| {
        a.attestation_envelope
            .get("version")
            .and_then(|v| v.as_u64())
    });
    rows
}

fn references(a: &ciris_persist::federation::types::Attestation) -> Option<&str> {
    a.attestation_envelope
        .get(ciris_persist::federation::envelope::paths::REFERENCES_ATTESTATION_ID)
        .and_then(|v| v.as_str())
}

/// persist v42 (CIRISPersist#814 part 3, CC 3.4.5.1): the config live set is
/// per `(subject, scope, leaf)`, so each key is its own leaf, the first write
/// is a `scores` row, and every write after it is a `supersedes` naming the
/// row it replaces. Two keys are two leaves, never two live rows on one.
#[ignore = "0.5 row shape (scores/supersedes/recants attestations, config:v1 legacy rows); 0.6 writes config_set statements, covered by tests/config_set_v62.rs"]
#[tokio::test]
async fn a_renewal_supersedes_the_row_it_replaces_on_the_keys_own_leaf() {
    let engine = node().await;
    register_self(&engine).await;
    for v in 1..=3 {
        graph_config::set_config(
            &engine,
            "renew.me",
            ConfigValue::I64(v),
            "owner",
            ConfigScope::Local,
        )
        .await
        .unwrap_or_else(|e| panic!("write {v} of renew.me: {e}"));
    }
    // A second key beside it is a second LEAF — admitted as a plain first row.
    graph_config::set_config(
        &engine,
        "renew.other",
        ConfigValue::I64(9),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("a second key is its own leaf");

    let rows = config_rows(&engine, "renew.me").await;
    assert_eq!(rows.len(), 3, "three versions, three rows on one leaf");
    assert_eq!(rows[0].attestation_type, attestation_type::SCORES);
    assert_eq!(references(&rows[0]), None, "the first row renews nothing");
    assert_eq!(rows[1].attestation_type, attestation_type::SUPERSEDES);
    assert_eq!(
        references(&rows[1]),
        Some(rows[0].attestation_id.as_str()),
        "the second write supersedes the first row"
    );
    assert_eq!(rows[2].attestation_type, attestation_type::SUPERSEDES);
    assert_eq!(
        references(&rows[2]),
        Some(rows[1].attestation_id.as_str()),
        "the third write supersedes the SECOND (the chain head), not the root"
    );
    for a in &rows {
        assert_eq!(
            a.attestation_envelope
                .get("dimension")
                .and_then(|d| d.as_str()),
            Some("config:renew.me:v1"),
            "the leaf is the key"
        );
        assert_eq!(a.cohort_scope, "self");
    }
    let read = graph_config::get_config(&engine, "renew.me")
        .await
        .expect("get")
        .expect("present");
    assert_eq!(read.value, ConfigValue::I64(3));
    assert_eq!(read.version, 3);
    assert_eq!(
        read.previous_version.as_deref(),
        Some(rows[1].attestation_id.as_str()),
        "previous_version is the row this one supersedes"
    );
    assert_eq!(config_rows(&engine, "renew.other").await.len(), 1);
}

/// A recanted key can be written again. persist's renewal check does not
/// fold a recant out of the live set, so a plain `scores` after a recant is
/// refused ("already has a live row"); the write must supersede the dead
/// head instead — and the fold still reads the new value.
#[ignore = "0.5 row shape (scores/supersedes/recants attestations, config:v1 legacy rows); 0.6 writes config_set statements, covered by tests/config_set_v62.rs"]
#[tokio::test]
async fn a_recanted_key_can_be_written_again() {
    let engine = node().await;
    register_self(&engine).await;
    graph_config::set_config(
        &engine,
        "again.flag",
        ConfigValue::I64(1),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("first write");
    let dead = written_row_id(&engine, "again.flag").await;
    recant_row(&engine, &dead).await;
    assert!(
        graph_config::get_config(&engine, "again.flag")
            .await
            .expect("get")
            .is_none(),
        "recanted key reads as absent"
    );
    let entry = graph_config::set_config(
        &engine,
        "again.flag",
        ConfigValue::I64(2),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("a write after a recant must be admitted (as a supersedes of the dead head)");
    assert_eq!(
        entry.version, 2,
        "the version chain continues past the recanted row"
    );
    let rows = config_rows(&engine, "again.flag").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].attestation_type, attestation_type::SUPERSEDES);
    assert_eq!(references(&rows[1]), Some(dead.as_str()));
    assert_eq!(
        graph_config::get_config(&engine, "again.flag")
            .await
            .expect("get")
            .map(|e| e.value),
        Some(ConfigValue::I64(2))
    );
}

/// A corpus written before 0.5.201 carries every key on the ONE legacy leaf
/// `config:v1`. Such a row still reads; the first write of that key after the
/// move opens the key's own leaf with a `scores` row (a renewal cannot cross
/// leaves) at `version = legacy + 1`, and the fold prefers it by version.
#[ignore = "0.5 row shape (scores/supersedes/recants attestations, config:v1 legacy rows); 0.6 writes config_set statements, covered by tests/config_set_v62.rs"]
#[tokio::test]
async fn a_legacy_single_leaf_row_still_reads_and_is_shadowed_by_the_next_write() {
    let engine = node().await;
    register_self(&engine).await;
    let nk = node_key_id(&engine).await;
    // The exact pre-0.5.201 shape, through the same door the node wrote it.
    let mut spec = ciris_server::attest::Spec::new(
        attestation_type::SCORES,
        ciris_persist::federation::types::cohort_scope::SELF,
        serde_json::json!({
            "dimension": graph_config::LEGACY_CONFIG_DIMENSION,
            "attesting_key_id": nk,
            "score": 1.0,
            "cohort_scope": "self",
            "witness_relation": "self",
            "key": "legacy.knob",
            "value": 7,
            "version": 1,
            "updated_by": "old",
            "scope": "local",
        }),
    );
    spec.attested_key_id = Some(nk.clone());
    spec.subject_key_ids = vec![nk.clone()];
    spec.weight = Some(1.0);
    let legacy_id = ciris_server::attest::emit(
        &engine,
        ciris_server::attest::KeySigner::Engine(&engine),
        spec,
    )
    .await
    .expect("a legacy config:v1 row is still admitted (first row on that leaf)");
    graph_config::invalidate();

    let read = graph_config::get_config(&engine, "legacy.knob")
        .await
        .expect("get")
        .expect("a legacy row reads");
    assert_eq!(read.value, ConfigValue::I64(7));
    assert_eq!(read.version, 1);

    let entry = graph_config::set_config(
        &engine,
        "legacy.knob",
        ConfigValue::I64(8),
        "owner",
        ConfigScope::Local,
    )
    .await
    .expect("the first write after the move opens the key's own leaf");
    assert_eq!(
        entry.version, 2,
        "the version continues from the legacy row"
    );
    assert_eq!(
        entry.previous_version.as_deref(),
        Some(legacy_id.as_str()),
        "previous_version still points at the legacy row"
    );
    let rows = config_rows(&engine, "legacy.knob").await;
    assert_eq!(rows.len(), 1, "one row on the key's own leaf");
    assert_eq!(
        rows[0].attestation_type,
        attestation_type::SCORES,
        "a leaf opens with a scores row; a supersedes cannot cross leaves"
    );
    assert_eq!(references(&rows[0]), None);
    assert_eq!(
        graph_config::get_config(&engine, "legacy.knob")
            .await
            .expect("get")
            .map(|e| e.value),
        Some(ConfigValue::I64(8)),
        "the new leaf shadows the legacy row by version"
    );
}

/// A key that cannot name a leaf is refused here, with the reason, before
/// persist refuses the malformed segment at the door (CIRISPersist#815).
#[tokio::test]
async fn a_key_that_cannot_name_a_leaf_is_refused_with_the_reason() {
    let engine = node().await;
    register_self(&engine).await;
    for bad in ["Upper.case", "has:colon", "has space", ".leading-dot", ""] {
        let err = graph_config::set_config(
            &engine,
            bad,
            ConfigValue::I64(1),
            "owner",
            ConfigScope::Local,
        )
        .await
        .expect_err(bad);
        assert!(
            err.to_string().contains("cannot name a leaf"),
            "{bad:?}: {err}"
        );
    }
    for good in [
        "net.radio.tx_power_dbm",
        "federation.peer_sideband.ciris-server-omff5xbiyl",
        "9lives",
    ] {
        graph_config::set_config(
            &engine,
            good,
            ConfigValue::I64(1),
            "owner",
            ConfigScope::Local,
        )
        .await
        .unwrap_or_else(|e| panic!("{good}: {e}"));
    }
}
