//! **RATCHET's real 4.0.0 traces through the 0.6 batch door** (CIRISServer#931).
//!
//! A check, run by hand against a Market 4 harness run's lens batches
//! (`CIRIS_M4_BATCH_DIR=<…/m4-traces-<case>/default>`), read in place and
//! never written. Each batch's inline `trace` is sealed by a TEST agent key on
//! a second node (naming its owner binding) and admitted.
//!
//! What it proves: persist's schema admits the agent's real traces as
//! written; the summary reads the schema-4 members off them; and, the harness
//! run kind not being a production one, every trace is in `rows_excluded`,
//! `sample_size` is 0 and no row is authored (spec rule 12).
//! What it does not prove: anything about the agent's own seal or signature.

mod rooms_support;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::prelude::{CallerScope, TraceFilter, TraceSummary};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_server::scorer::{self, ScorerConfig};
use ciris_server::traces::{seal, store};
use ed25519_dalek::SigningKey;

struct Person {
    engine: Engine,
    signer: Arc<LocalSigner>,
    pen: Pen,
    record: Vec<u8>,
}

/// A key of identity type `ty`, with an engine of its own to sign with.
async fn person(seed: u8, ty: &str) -> Person {
    let seed = [seed; 32];
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "scorer-evidence").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("scorer-evidence-{}", hex::encode(&seed[..2])),
        Some(Arc::new(mldsa)),
        Some("scorer-evidence".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person { engine, signer, pen: Pen { kid, iss }, record }
}

async fn put(store: &Engine, what: &str, st: &[u8]) -> RowId {
    store
        .put_edition2_statement(st, None)
        .await
        .unwrap_or_else(|e| panic!("{what} held: {e:?}"));
    RowId::of_statement(st).expect("row id")
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "by hand: CIRIS_M4_BATCH_DIR names a harness run's lens-batch directory"]
async fn real_harness_traces_are_admitted_and_all_excluded() {
    let dir = std::env::var("CIRIS_M4_BATCH_DIR").expect("CIRIS_M4_BATCH_DIR");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("the batch directory")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("lens-batch-")))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no lens-batch-*.json in {dir}");

    let a = rooms_support::node("scorerm4", 0x75, None).await;
    let node = &*a.engine;
    let me = a.engine.local_derived_key_id().await.expect("this node's key id");
    let now = Utc::now();
    let ms = |t: DateTime<Utc>| u64::try_from(t.timestamp_millis()).unwrap();

    let k = person(0xA3, "agent").await;
    let w = person(0xB4, "user").await;
    put(node, "K's record", &k.record).await;
    put(node, "W's record", &w.record).await;
    // Bound before the run's traces completed.
    let bd = owner_binding(
        &w.pen,
        &k.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        ms(now - chrono::Duration::days(30)),
    )
    .expect("binding");
    let by_w = w.engine.sign_draft(&bd).await.expect("W signs");
    let by_k = k.engine.sign_draft(&further_voice(&by_w, &k.pen).expect("voice")).await.expect("K signs");
    put(node, "the owner binding", &by_w).await;
    put(node, "K's voice on the binding", &by_k).await;
    let heads = node.trace_owner_heads(&k.pen.iss).await.expect("K's owner heads");

    let (mut traces, mut events) = (0usize, 0usize);
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let mut oldest: Option<DateTime<Utc>> = None;
    for f in &files {
        let batch: serde_json::Value = serde_json::from_slice(&std::fs::read(f).expect("read")).expect("json");
        let consent_ts = batch["consent_timestamp"].as_str().expect("consent_timestamp").to_owned();
        for ev in batch["events"].as_array().expect("events") {
            let trace = &ev["trace"];
            let level = trace["trace_level"].as_str().expect("trace_level");
            let stamp_v = trace["trace_schema_version"].as_str().expect("trace_schema_version");
            *seen.entry(format!("{stamp_v} {level}")).or_default() += 1;
            if let Some(t) = trace["completed_at"].as_str().and_then(|s| s.parse::<DateTime<Utc>>().ok()) {
                oldest = Some(oldest.map_or(t, |o| o.min(t)));
            }
            let sealed = seal::seal_naming_owner(&k.signer, trace, level, &heads)
                .await
                .unwrap_or_else(|e| panic!("seal {}: {e}", f.display()));
            let bytes = seal::batch_bytes(&sealed, level, &consent_ts, stamp_v, &stamp(Utc::now()));
            let stored = store::persist_batch(&a.engine, &bytes)
                .await
                .unwrap_or_else(|e| panic!("the batch door takes {}: {e}", f.display()));
            traces += 1;
            events += usize::try_from(stored.trace_events_inserted).unwrap_or(0);
        }
    }
    let oldest = oldest.expect("a completion time");
    eprintln!("M4 CHECK admitted traces={traces} events={events} by stamp and level={seen:?} oldest={oldest}");

    // A window that holds the whole run, whenever it was made.
    let span = (now - oldest).to_std().unwrap_or_default() + Duration::from_secs(3600);
    let page = ciris_server::backend::list_trace_summaries(
        &a.engine,
        TraceFilter::default(),
        None,
        500,
        CallerScope::Unauthenticated,
    )
    .await
    .expect("the summaries");
    let s = &page.items;
    let count = |f: &dyn Fn(&TraceSummary) -> bool| s.iter().filter(|t| f(t)).count();
    let kinds: std::collections::BTreeSet<_> = s.iter().map(|t| format!("{:?}/{:?}", t.run_kind, t.requester_kind)).collect();
    eprintln!(
        "M4 CHECK summaries={} named K={} idma_rule_decline={} pdma_plausibility={} run_kind/requester_kind={kinds:?}",
        s.len(),
        count(&|t| t.agent_identity_ref.as_deref() == Some(k.pen.iss.as_str())),
        count(&|t| t.idma_rule_decline.is_some()),
        count(&|t| t.pdma_plausibility_score.is_some()),
    );
    assert_eq!(s.len(), traces, "one summary per admitted trace");
    assert!(count(&|t| t.idma_rule_decline.is_some()) > 0, "the schema-4 members are read off real traces");

    let cfg = ScorerConfig { crc_v1e_window: Some(span), active_lookback_days: 3650, ..ScorerConfig::default() };
    let emitted = scorer::run_pass(&a.engine, &me, &cfg).await.expect("the pass");
    let rows = ciris_persist::ask::scoring::capacity_rows_about(node.federation_directory().as_ref(), &k.pen.iss)
        .await
        .expect("the rows about K");
    eprintln!("M4 CHECK emitted={emitted} rows_about_K={}", rows.len());
    assert_eq!(emitted, 0, "a harness run kind is not production: nothing is selected, no row");
    assert!(rows.is_empty(), "{rows:?}");
    let _ = std::fs::remove_dir_all(&a.home);
}
