//! **The crc-v1e evidence row, end to end** (CIRISServer#931; persist 62.0.5;
//! CC 3.1.8.1 "the evidence row"; RATCHET crc-v1e section 5, rules 12 and 15).
//!
//! One node scores ANOTHER agent K. On the node's store: K's key record, its
//! owner W's, W's owner binding of K (K voices it), K's own standing
//! `analyze:capacity` grant, and K's schema-4 traces, sealed by K naming its
//! owner binding and admitted through the batch door. One pass with a window
//! length set authors exactly one row about K: no score, no confidence,
//! projection `crc-v1e`, `window` = `sample_size` + `rows_excluded`, the
//! people count, and the grant in `cites` and `consent_basis`. A second pass
//! authors nothing: the row stands for one window length.

mod rooms_support;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::produce::{
    consent_row, further_voice, owner_binding, BindingScope, ClaimScope, ConsentStatement, Pen,
};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::federation::hard_case::ConsentState;
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_server::scorer::{self, ScorerConfig};
use ciris_server::traces::{seal, store};
use ed25519_dalek::SigningKey;
use serde_json::json;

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

/// One of K's schema-4 traces completing at `at`: the two evaluators, the
/// conscience and the action, with the members the summary reads.
fn trace_json(i: usize, at: DateTime<Utc>, requester_kind: &str, run_kind: &str, requester: &str, benefit: bool) -> serde_json::Value {
    let f = |x: f64| json!(x);
    let obj = |v: serde_json::Value| v.as_object().cloned().expect("an object");
    let step = i as f64;
    let comp = |ct: ComponentType, et: ReasoningEventType, data: serde_json::Value| TraceComponent {
        component_type: ct,
        event_type: et,
        timestamp: stamp(at).parse().expect("wire instant"),
        data: obj(data),
        agent_id_hash: None,
    };
    let trace = CompleteTrace {
        trace_id: format!("ev-{i}"),
        thought_id: format!("th-ev-{i}"),
        task_id: Some("task-evidence".into()),
        agent_id_hash: "evidence-agent".into(),
        started_at: stamp(at - chrono::Duration::seconds(2)).parse().expect("wire instant"),
        completed_at: stamp(at).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("4.0.0").unwrap(),
        components: vec![
            comp(
                ComponentType::Rationale,
                ReasoningEventType::DmaResults,
                json!({
                    "attempt_index": 0,
                    "pdma_plausibility_score": f(0.50 + 0.05 * step),
                    "pdma_domain_alignment": f(0.90 - 0.07 * step),
                    "pdma_ethical_alignment_score": f(0.30 + 0.02 * step * step),
                    "pdma_weight_alignment_score": f(if i % 3 == 0 { 0.2 } else { 0.8 }),
                }),
            ),
            comp(
                ComponentType::Rationale,
                ReasoningEventType::IdmaResult,
                json!({
                    "attempt_index": 0,
                    "idma_rule_decline": i % 2 == 0,
                    "idma_rule_none": i % 3 == 1,
                    "idma_change_stated": i % 4 == 2,
                }),
            ),
            comp(
                ComponentType::Conscience,
                ReasoningEventType::ConscienceResult,
                json!({
                    "attempt_index": 0,
                    "conscience_passed": i % 5 != 0,
                    "action_was_overridden": i % 5 == 0,
                    "iris_v_failed": i % 4 == 1,
                    "iris_g_failed": i % 3 == 2,
                    "iris_f_failed": i % 2 == 1,
                }),
            ),
            comp(
                ComponentType::Action,
                ReasoningEventType::ActionResult,
                json!({
                    "attempt_index": 0,
                    "action_executed": "speak",
                    "benefit_exchanged": benefit,
                    "requester_kind": requester_kind,
                    "run_kind": run_kind,
                    "requester_id": requester,
                }),
            ),
        ],
        deployment_profile: None,
        cohort_scope: "federation".into(),
        cohort_target_id: None,
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_authors_one_evidence_row_about_another_agent_and_it_stands() {
    let a = rooms_support::node("scorerev", 0x73, None).await;
    let node = &*a.engine;
    let me = a.engine.local_derived_key_id().await.expect("this node's key id");
    let now = Utc::now();
    let ms = |t: DateTime<Utc>| u64::try_from(t.timestamp_millis()).unwrap();

    // K (an agent, not this node) and its owner W; both records held here.
    let k = person(0xA1, "agent").await;
    let w = person(0xB2, "user").await;
    assert_ne!(k.pen.iss, me, "the scored agent is not the scorer");
    put(node, "K's record", &k.record).await;
    put(node, "W's record", &w.record).await;

    // W binds K; K voices it.
    let bound_at = ms(now - chrono::Duration::hours(3));
    let bd = owner_binding(&w.pen, &k.pen.iss, &["infra:serve".to_owned()], &BindingScope::Federation, bound_at)
        .expect("binding");
    let by_w = w.engine.sign_draft(&bd).await.expect("W signs");
    let by_k = k
        .engine
        .sign_draft(&further_voice(&by_w, &k.pen).expect("voice"))
        .await
        .expect("K signs");
    let binding = put(node, "the owner binding", &by_w).await;
    put(node, "K's voice on the binding", &by_k).await;

    // K's own standing grant of `analyze:capacity`.
    let refs = node.consent_refs(&k.pen.iss, &k.pen.iss).await.expect("the consent refs");
    let head = refs.head.map(|h| h.0);
    let voice = refs.voice.map(|h| h.0);
    let prev = refs.prev.map(|h| h.0);
    let cites: Vec<[u8; 32]> = refs.cites.iter().map(|c| c.0).collect();
    let gd = consent_row(
        &k.pen,
        &ConsentStatement {
            dimension: "consent:state:granted:v1",
            subject: &k.pen.iss,
            consent_scope: Some("analyze:capacity"),
            for_key: None,
            body: None,
            scope: ClaimScope::SelfCollective,
            valid_until_ms: None,
            replaces: None,
            head: head.as_ref(),
            voice: voice.as_ref(),
            prev: prev.as_ref(),
            cites: &cites,
            asserted_at_ms: ms(now - chrono::Duration::hours(2)),
        },
    )
    .expect("the grant draft");
    let grant = put(node, "K's grant", &k.engine.sign_draft(&gd).await.expect("K signs")).await;

    let node_iss = {
        let signer = node.composite_signer("test").expect("the node's signer");
        signer_identity(signer).await.expect("the node's identity").1
    };
    let consent = node
        .capacity_consent(&node_iss, &k.pen.iss, None, Some(now.timestamp_millis()))
        .await
        .expect("the consent read");
    assert_eq!(consent.stance, ConsentState::Granted, "K's grant covers analyze:capacity: {consent:?}");

    // K's traces: eight the projection selects (three people), one whose
    // requester is the owner, one that is not production.
    let heads = node.trace_owner_heads(&k.pen.iss).await.expect("K's owner heads");
    assert_eq!(heads.head, Some(binding), "the trace rows name the binding");
    let people = ["r-A", "r-B", "r-C"];
    let mut plan: Vec<(&str, &str, &str, bool)> =
        (0..8).map(|i| ("other", "production", people[i % 3], true)).collect();
    plan.push(("owner", "production", "r-owner", false));
    plan.push(("other", "qa", "r-qa", true));
    let consent_ts = stamp(now - chrono::Duration::hours(2));
    for (i, (rk, run, who, benefit)) in plan.iter().enumerate() {
        let at = now - chrono::Duration::seconds(10 * (i64::try_from(plan.len() - i).unwrap()));
        let sealed = ciris_persist::ingest::seal_trace_row(
            &k.signer,
            &trace_json(i, at, rk, run, who, *benefit),
            TraceLevel::Generic,
            &heads,
        )
        .await
        .unwrap_or_else(|e| panic!("seal trace {i}: {e}"));
        let batch = seal::batch_bytes(&sealed, "generic", &consent_ts, "4.0.0", &stamp(Utc::now()));
        let stored = store::persist_batch(&a.engine, &batch)
            .await
            .unwrap_or_else(|e| panic!("the batch door takes trace {i}: {e}"));
        assert_eq!(stored.trace_events_inserted, 4, "trace {i}: one event per component: {stored:?}");
    }

    // The pass.
    let cfg = ScorerConfig { crc_v1e_window: Some(Duration::from_secs(3600)), ..ScorerConfig::default() };
    let emitted = scorer::run_pass(&a.engine, &me, &cfg).await.expect("the pass");
    assert_eq!(emitted, 1, "one evidence row, about K");

    let dir = node.federation_directory();
    let rows = ciris_persist::ask::scoring::capacity_rows_about(dir.as_ref(), &k.pen.iss)
        .await
        .expect("the rows about K");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let r = &rows[0];
    assert_eq!(r.attester_iss, node_iss, "signed by this node");
    assert_eq!(r.subject, k.pen.iss);
    assert_eq!(r.score, None, "an evidence row states no score");
    assert_eq!(r.confidence, None, "nor a confidence");
    assert_eq!(r.measure.projection.as_deref(), Some("crc-v1e"));
    assert_eq!(r.measure.sample_size, Some(8), "{:?}", r.measure);
    assert_eq!(r.measure.rows_excluded, Some(2), "{:?}", r.measure);
    assert_eq!(
        r.measure.window,
        Some(r.measure.sample_size.unwrap() + r.measure.rows_excluded.unwrap()),
        "window is every summary the window held (crc-v1e rule 15)"
    );
    assert_eq!(r.measure.distinct_requesters, Some(3), "three people were served");
    assert!(r.measure.feature_dim.unwrap_or(0) > 0 && r.measure.n_eff_pr.is_some() && r.measure.n_eff_h.is_some(), "{:?}", r.measure);
    let (from, to) = (r.measure.window_from.expect("window_from"), r.measure.window_to.expect("window_to"));
    assert_eq!(to - from, 3_600_000, "the window is one configured length");
    assert_eq!(r.measure.sample_size_gate, None, "no gate is set under crc-v1e");
    assert_eq!(r.measure.distinct_requesters_floor, None, "no people floor is set");
    assert_eq!(r.cites, vec![grant], "the row cites the grant it rests on");
    let basis: Vec<RowId> = r.consent_basis.iter().map(|b| b.grant).collect();
    assert_eq!(basis, r.cites, "consent_basis names the same grants");
    assert!(r.consent_basis.iter().all(|b| b.principal == k.pen.iss && !b.paths.is_empty()), "{:?}", r.consent_basis);

    // The row stands for one window length: a second pass authors nothing.
    let again = scorer::run_pass(&a.engine, &me, &cfg).await.expect("the second pass");
    assert_eq!(again, 0, "the row stands");
    let rows = ciris_persist::ask::scoring::capacity_rows_about(dir.as_ref(), &k.pen.iss)
        .await
        .expect("the rows about K");
    assert_eq!(rows.len(), 1, "still one row");
    let _ = std::fs::remove_dir_all(&a.home);
}
