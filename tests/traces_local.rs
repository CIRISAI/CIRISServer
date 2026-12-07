//! 0.6 — the agent's traces on the node's own store (FSD/SERVER_0_6_TRACES_LOCAL.md,
//! FSD/SERVER_0_6_REV15_CHECKPOINT_47_0_0.md).
//!
//! One engine whose composite key is registered as an AGENT key. Persist 62.0.2
//! gives a trace two doors:
//! - the LOCAL path (every captured trace): `keep_trace_local` keeps it as the
//!   agent emitted it (no scrub, no signed row, never crosses); read back from
//!   its `trace_events` rows;
//! - the SHARE path (a trace re-stamped for federation sharing):
//!   `seal_trace_row` (scrub at the level, the agent signs) and the batch door.
//!
//! The digest-survival tests run the SHARE path's scrub (persist 62.0.2 leaves
//! every `*_sha256`, `runtime_instance_id`, `effect_refs` and
//! `parameter_sources` member untouched). The store / read-back tests run the
//! LOCAL path.
//!
//! `cargo test --test traces_local -- --test-threads=1`

mod rooms_support;

use std::sync::Arc;

use axum::http::StatusCode;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::traces::capture::{CaptureConfig, InboundEvent, Prepared, TraceCapture};
use ciris_server::traces::{seal, store};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

const DIGESTS_REWRITTEN: &str = "persist scrub rewrote digest members";

fn signer(seed: u8, alias: &str) -> Arc<LocalSigner> {
    let ed = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let pqc = Arc::new(
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0x55; 32], format!("{alias}-pqc"))
            .expect("pqc seed"),
    );
    Arc::new(LocalSigner::from_parts(ed, alias.to_owned(), Some(pqc), Some(format!("{alias}-pqc"))))
}

fn temp(tag: &str) -> std::path::PathBuf {
    let d = std::path::PathBuf::from("/tmp/claude-1000").join(format!(
        "traces-06-{tag}-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An engine on a fresh sqlite store whose own key is an `agent` key.
async fn agent_engine(tag: &str, seed: u8) -> (Arc<Engine>, String, std::path::PathBuf) {
    let home = temp(tag);
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let engine = Arc::new(
        Engine::with_signer(signer(seed, &format!("trace-{tag}-agent")), &dsn)
            .await
            .expect("engine"),
    );
    let agent = engine
        .register_self_federation_key("agent", None, None)
        .await
        .expect("register the agent key");
    (engine, agent, home)
}

fn capture(level: &'static str) -> TraceCapture {
    TraceCapture::new(CaptureConfig {
        consent_timestamp: Some("2026-01-01T00:00:00Z".into()),
        trace_level: level,
        trace_schema_version: ciris_server::traces::trace_schema_version().to_owned(),
        deployment_profile: None,
    })
}

fn now_iso(offset_ms: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::milliseconds(offset_ms))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Feed `events` (event type, data) for one thought; the last must seal.
fn assemble(c: &TraceCapture, thought: &str, events: &[(&str, Value)]) -> (String, Value, &'static str, String) {
    let n = i64::try_from(events.len()).unwrap();
    let mut last = None;
    for (i, (t, data)) in events.iter().enumerate() {
        let i = i64::try_from(i).unwrap();
        last = Some(c.prepare(InboundEvent {
            event_type: (*t).into(),
            thought_id: thought.into(),
            task_id: Some(format!("task-{thought}")),
            agent_id_hash: "a1b2c3d4".into(),
            timestamp: now_iso((i - n) * 10),
            trace_level: None,
            // The agent stamps `run_kind` on every component, and persist
            // 62.0.5 refuses a component that states none.
            data: {
                let mut d = data.clone();
                if let Some(o) = d.as_object_mut() {
                    o.entry("run_kind").or_insert(json!("qa"));
                }
                d
            },
        }));
    }
    match last {
        Some(Prepared::Ready { trace_id, trace, level, consent_timestamp }) => (trace_id, trace, level, consent_timestamp),
        other => panic!("the last event seals: {other:?}"),
    }
}

/// Captured, sealed by persist's producer under the agent's key: the row's
/// binding to the blob checks (persist's pure half of the door) and its
/// signer is the agent. Returns (blob, blob, its parse) — no store.
async fn seal_only(engine: &Arc<Engine>, agent: &str, c: &TraceCapture, thought: &str, events: &[(&str, Value)]) -> (Vec<u8>, Vec<u8>, Value) {
    let (_, trace, level, _) = assemble(c, thought, events);
    let signer = engine.composite_signer("test").expect("composite");
    let sealed = seal::seal(signer, &trace, level).await.unwrap_or_else(|e| panic!("seal: {e}"));
    let (iss, _) = ciris_persist::ingest::check_trace_row_shape(&sealed.statement, &sealed.trace_blob)
        .unwrap_or_else(|e| panic!("the row binds the blob: {e}"));
    assert_eq!(iss, agent, "the row is signed by the agent's key");
    let parsed: Value = serde_json::from_slice(&sealed.trace_blob).unwrap();
    (sealed.trace_blob.clone(), sealed.trace_blob, parsed)
}

/// Captured, KEPT LOCALLY (persist's local door), read back from the store.
/// Returns (the trace as emitted, the trace as read back). Every component's
/// `data` reads back byte-identical (JCS) to what the agent emitted, and a
/// replay keeps nothing.
async fn keep_read(engine: &Arc<Engine>, c: &TraceCapture, thought: &str, events: &[(&str, Value)]) -> (Value, store::LocalTrace) {
    let (trace_id, trace, _, _) = assemble(c, thought, events);
    let kept = store::keep_local(engine, &trace).await.unwrap_or_else(|e| panic!("keep {trace_id}: {e}"));
    assert_eq!(kept.events, events.len(), "one trace_events row per component: {kept:?}");
    let again = store::keep_local(engine, &trace).await.expect("replay");
    assert_eq!(again.events, 0, "a replay keeps no trace_events row");
    // `again.llm_calls` is asserted alone in `a_replay_keeps_no_llm_call_rows`:
    // persist 62.0.2 re-inserts the trace_llm_calls rows on a replay.
    let back = store::read_local(engine, &trace_id)
        .await
        .expect("read")
        .unwrap_or_else(|| panic!("{trace_id} is kept"));
    assert_eq!(back.trace_id, trace_id);
    assert_eq!(back.trace_schema_version, trace["trace_schema_version"].as_str().unwrap());
    let sent = trace["components"].as_array().unwrap();
    assert_eq!(back.components.len(), sent.len());
    for (b, s) in back.components.iter().zip(sent) {
        assert_eq!(b["event_type"], s["event_type"]);
        assert_eq!(jcs(&b["data"]), jcs(&s["data"]), "{}: data byte-identical (JCS) to what the agent emitted", s["event_type"]);
    }
    (trace, back)
}

fn jcs(v: &Value) -> Vec<u8> {
    use ciris_persist::verify::canonical::{Canonicalizer as _, JcsCanonicalizer};
    JcsCanonicalizer.canonicalize_value(v).unwrap()
}

fn data_of<'a>(trace: &'a Value, event: &str) -> &'a Value {
    trace["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["event_type"] == event)
        .map(|c| &c["data"])
        .unwrap_or_else(|| panic!("{event} component"))
}

/// SHA-256 lowercase hex over JCS of `v` (the spec's digest rule; for an
/// action, `{"action": <verb>, "parameters": ...}`).
fn jcs_sha256(v: &Value) -> String {
    use ciris_persist::verify::canonical::{Canonicalizer as _, JcsCanonicalizer};
    hex::encode(Sha256::digest(JcsCanonicalizer.canonicalize_value(v).unwrap()))
}

fn action(verb: &str, i: usize) -> Value {
    json!({"action": verb, "parameters": {"content": format!("reply number {i} to the user"), "channel_id": format!("api_{i}")}})
}

/// Every `*_sha256` string the input components carried, by (event, path),
/// compared with the stored trace. Panics with [`DIGESTS_REWRITTEN`] when persist's
/// scrub rewrote any.
fn assert_digests_survive(sent: &[Value], stored: &[Value]) {
    fn walk(v: &Value, path: String, out: &mut Vec<(String, String)>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = format!("{path}.{k}");
                    match x {
                        Value::String(s) if k.ends_with("_sha256") => out.push((p, s.clone())),
                        _ => walk(x, p, out),
                    }
                }
            }
            Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| walk(x, format!("{path}[{i}]"), out)),
            _ => {}
        }
    }
    let (mut want, mut got) = (Vec::new(), Vec::new());
    for (s, g) in sent.iter().zip(stored) {
        walk(&s["components"], s["trace_id"].as_str().unwrap().into(), &mut want);
        walk(&g["components"], g["trace_id"].as_str().unwrap().into(), &mut got);
    }
    assert_eq!(want.len(), got.len(), "every digest member is still present");
    let rewritten: Vec<_> = want.iter().zip(&got).filter(|(w, g)| w != g).collect();
    println!("digest members: {} sent, {} rewritten by the scrub", want.len(), rewritten.len());
    for ((p, w), (_, g)) in rewritten.iter().take(3) {
        println!("  {p}: {w} -> {g}");
    }
    assert!(rewritten.is_empty(), "{DIGESTS_REWRITTEN}: {} of {} digest members rewritten", rewritten.len(), want.len());
}

/// Captured and sealed by persist's producer under the agent key (green on
/// 62.0.0): the stamp, the level, the data, the row's binding and signer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_is_captured_and_sealed_under_the_agent_key() {
    let (engine, agent, home) = agent_engine("sealed", 0x30).await;
    let c = capture("generic");
    let (_, _, t) = seal_only(&engine, &agent, &c, "th-sealed", &[
        ("THOUGHT_START", json!({"round_number": 1, "thought_type": "standard"})),
        ("ACTION_RESULT", json!({"execution_success": true, "action_executed": "speak"})),
    ]).await;
    assert_eq!(t["trace_schema_version"], ciris_server::traces::trace_schema_version());
    assert_eq!(t["trace_level"], "generic");
    assert_eq!(data_of(&t, "ACTION_RESULT")["action_executed"], "speak");
    assert!(t.get("signature").is_none(), "the row is the only signature");
    let _ = std::fs::remove_dir_all(home);
}

/// The basic path: captured, kept locally (no scrub, no signed row), listed
/// and read back; a replay keeps nothing; no `trace:complete:v1` row exists;
/// the one-call Rust path keeps a second trace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_is_captured_signed_stored_and_read_back() {
    let (engine, agent, home) = agent_engine("basic", 0x31).await;
    let c = capture("generic");
    let (t, back) = keep_read(&engine, &c, "th-basic", &[
        ("THOUGHT_START", json!({"round_number": 1, "thought_type": "standard"})),
        ("ACTION_RESULT", json!({"execution_success": true, "action_executed": "speak"})),
    ]).await;
    assert_eq!(t["trace_schema_version"], "3.2.0", "persist 62.0.2 admits 3.2.0: the stamp");
    assert_eq!(back.trace_level, "generic");
    let rows = store::list_local(&engine, None).await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].trace_id, "th-basic");
    assert_eq!(rows[0].components.len(), 2);
    assert!(store::list_shared(&engine, &agent).await.unwrap().is_empty(), "the local path signs no row");
    // The one-call path (the Rust twin of `LensClient.capture_event`).
    let c2 = capture("generic");
    for (t, d) in [("THOUGHT_START", json!({"run_kind": "qa"})), ("ACTION_RESULT", json!({"run_kind": "qa"}))] {
        let out = store::capture_and_store(&engine, &c2, None, InboundEvent {
            event_type: t.into(), thought_id: "th-oneshot".into(), task_id: None,
            agent_id_hash: "a1b2c3d4".into(), timestamp: now_iso(0), trace_level: None, data: d,
        }).await.unwrap_or_else(|e| panic!("capture_and_store: {e}"));
        println!("{t}: {out:?}");
    }
    assert_eq!(store::list_local(&engine, None).await.unwrap().len(), 2);
    assert_eq!(store::list_local(&engine, Some("a1b2c3d4")).await.unwrap().len(), 2);
    assert!(store::list_local(&engine, Some("other")).await.unwrap().is_empty());
    let _ = std::fs::remove_dir_all(home);
}

/// A replay of a trace carrying an LLM_CALL keeps nothing: persist says
/// "Idempotent: the rows' dedup key makes a replay store nothing". On persist
/// 62.0.2 this FAILS: `insert_trace_llm_calls_batch` (sqlite) is a plain
/// INSERT with no dedup, so each replay adds a second `trace_llm_calls` row
/// (`KeptLocal.llm_calls` = 1). Owner: persist. Left red on purpose.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replay_keeps_no_llm_call_rows() {
    let (engine, _agent, home) = agent_engine("replay", 0x37).await;
    let c = capture("detailed");
    let (_, trace, _, _) = assemble(&c, "th-replay", &[("LLM_CALL", e4_llm_call(1)), ("ACTION_RESULT", json!({}))]);
    let first = store::keep_local(&engine, &trace).await.expect("keep");
    let again = store::keep_local(&engine, &trace).await.expect("replay");
    println!("first {first:?}; replay {again:?}");
    assert_eq!(first.llm_calls, 1);
    assert_eq!((again.events, again.llm_calls), (0, 0), "a replay keeps nothing (persist: trace_llm_calls is re-inserted)");
    let _ = std::fs::remove_dir_all(home);
}

/// The local door keeps the agent's text as emitted at EVERY level: no scrub
/// (an e-mail address and a person's name survive at detailed), no NER
/// requirement (full_traces is kept on a build without the NER model).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_path_keeps_the_text_unscrubbed_at_every_level() {
    let (engine, _agent, home) = agent_engine("unscrubbed", 0x34).await;
    for level in ["generic", "detailed", "full_traces"] {
        let c = capture(level);
        let text = "Ask Alice Smith at alice.smith@example.com about the 1999 report";
        let (_, back) = keep_read(&engine, &c, &format!("th-raw-{level}"), &[
            ("ACTION_RESULT", json!({"action_executed": "speak", "content": text})),
        ]).await;
        assert_eq!(back.trace_level, level);
        assert_eq!(back.components[0]["data"]["content"], text, "{level}: kept as emitted");
    }
    let _ = std::fs::remove_dir_all(home);
}

/// A trace at a scope other than `federation` is refused
/// `trace_local_scope_unsupported` by the local door.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_federation_scope_is_refused_locally() {
    let (engine, _agent, home) = agent_engine("scope", 0x35).await;
    let c = capture("generic");
    let (_, mut trace, _, _) = assemble(&c, "th-scope", &[("ACTION_RESULT", json!({}))]);
    for scope in ["self", "family", "community"] {
        trace["cohort_scope"] = json!(scope);
        let e = store::keep_local(&engine, &trace).await.expect_err("refused");
        println!("{scope}: {e}");
        assert_eq!(e.kind, "trace_local_scope_unsupported", "{scope}: {e}");
    }
    assert!(store::list_local(&engine, None).await.unwrap().is_empty());
    let _ = std::fs::remove_dir_all(home);
}

/// The SHARE path (no automatic caller in 0.6): the same trace shared is
/// scrubbed at its level and signed by the agent, stored through the batch
/// door as a `trace:complete:v1` row; the local copy keeps the text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_trace_is_scrubbed_and_signed_the_local_one_is_not() {
    let (engine, agent, home) = agent_engine("share", 0x36).await;
    let c = capture("detailed");
    let text = "Ask Alice Smith at alice.smith@example.com";
    let (trace, back) = keep_read(&engine, &c, "th-share", &[
        ("ACTION_RESULT", json!({"content": text, "executed_action_sha256": jcs_sha256(&action("speak", 3))})),
    ]).await;
    assert_eq!(back.components[0]["data"]["content"], text);
    let stored = ciris_server::traces::share::share(&engine, &trace, "2026-01-01T00:00:00Z")
        .await
        .unwrap_or_else(|e| panic!("share: {e}"));
    assert_eq!(stored.signatures_verified, 1, "the door verified the agent's row");
    let (row, blob) = store::read_shared(&engine, &agent, "th-share").await.unwrap().expect("the shared row");
    assert_eq!(row.agent, agent, "signed by the agent");
    let shared: Value = serde_json::from_slice(&blob.expect("the blob is held")).unwrap();
    let got = data_of(&shared, "ACTION_RESULT");
    println!("shared content: {}", got["content"]);
    assert_ne!(got["content"], text, "the shared copy is scrubbed at detailed");
    assert!(!got["content"].as_str().unwrap().contains("alice.smith@example.com"));
    assert_eq!(got["executed_action_sha256"], jcs_sha256(&action("speak", 3)), "the digest survives the scrub");
    let local = store::read_local(&engine, "th-share").await.unwrap().unwrap();
    assert_eq!(local.components[0]["data"]["content"], text, "the local copy is unchanged by sharing");
    let _ = std::fs::remove_dir_all(home);
}

/// The door refuses a trace signed by a key that is not an agent's (the
/// agent never signs as the node).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_key_cannot_sign_a_trace() {
    let home = temp("nodekey");
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let engine = Arc::new(Engine::with_signer(signer(0x32, "trace-nodekey"), &dsn).await.unwrap());
    engine.register_self_federation_key("node", None, None).await.unwrap();
    let c = capture("generic");
    let (_, trace, level, consent) = assemble(&c, "th-node", &[("ACTION_RESULT", json!({}))]);
    let sealed = seal::seal(engine.composite_signer("t").unwrap(), &trace, level).await.unwrap();
    let batch = seal::batch_bytes(&sealed, level, &consent, &c.config.trace_schema_version, &now_iso(0));
    let e = store::persist_batch(&engine, &batch).await.expect_err("refused");
    println!("{e}");
    assert_eq!(e.kind, "trace_signer_not_agent", "{e}");
    let _ = std::fs::remove_dir_all(home);
}

/// A mock-LLM trace is refused at capture (after the tee), never stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mock_llm_trace_is_not_stored() {
    let (engine, agent, home) = agent_engine("mock", 0x33).await;
    let c = capture("generic");
    let tee = home.join("tee");
    let mut last = None;
    for (t, d) in [("LLM_CALL", json!({"model": "mock-model"})), ("ACTION_RESULT", json!({}))] {
        last = Some(store::capture_and_store(&engine, &c, Some(&tee), InboundEvent {
            event_type: t.into(), thought_id: "th-mock".into(), task_id: None,
            agent_id_hash: "a1b2c3d4".into(), timestamp: now_iso(0), trace_level: None, data: d,
        }).await);
    }
    let e = last.unwrap().expect_err("refused");
    assert_eq!(e.kind, seal::REFUSAL_MOCK_LLM);
    assert!(tee.join("trace-00000000.json").exists(), "the tee holds the only copy (trace-*.json)");
    assert!(store::list_local(&engine, None).await.unwrap().is_empty());
    assert!(store::list_shared(&engine, &agent).await.unwrap().is_empty());
    let _ = std::fs::remove_dir_all(home);
}

/// The second lock: a mock run is refused by its `run_kind` alone, with no
/// mock LLM call in it (the agent stamps `run_kind` on every component); a
/// live run's `run_kind` is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mock_run_is_refused_by_its_run_kind_alone() {
    let (engine, agent, home) = agent_engine("mockrk", 0x34).await;
    let c = capture("generic");
    let tee = home.join("tee");
    let feed = |thought: &'static str, kind: &'static str| {
        let c = &c;
        let engine = &engine;
        let tee = &tee;
        async move {
            let mut last = None;
            for (t, d) in [
                ("THOUGHT_START", json!({"run_kind": kind})),
                ("ACTION_RESULT", json!({"run_kind": kind})),
            ] {
                last = Some(
                    store::capture_and_store(engine, c, Some(tee), InboundEvent {
                        event_type: t.into(), thought_id: thought.into(), task_id: None,
                        agent_id_hash: "a1b2c3d4".into(), timestamp: now_iso(0), trace_level: None, data: d,
                    })
                    .await,
                );
            }
            last.unwrap()
        }
    };
    let e = feed("th-mock-rk", "mock").await.expect_err("a mock run is refused");
    assert_eq!(e.kind, seal::REFUSAL_MOCK_LLM);
    assert!(store::list_local(&engine, None).await.unwrap().is_empty());
    assert!(store::list_shared(&engine, &agent).await.unwrap().is_empty());
    // persist 62.0.5 names the run kinds: production, prod-personal,
    // prod-managed, qa, battery, mock.
    match feed("th-live-rk", "production").await.expect("a live run is kept") {
        store::Outcome::KeptLocal { .. } => {}
        other => panic!("a live run is kept: {other:?}"),
    }
    assert_eq!(store::list_local(&engine, None).await.unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(home);
}

// ── RATCHET E1–E5 (TRACE_ENHANCEMENTS.md d7de910 + the 12-01 corrections) ──

/// E1 `ACTION_RESULT.effect_refs` (D): kinds and ids carried verbatim at
/// detailed; read back byte-identical.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e1_effect_refs_carried_at_detailed() {
    let (engine, agent, home) = agent_engine("e1", 0x41).await;
    let c = capture("detailed");
    let refs = json!([
        {"kind": "message", "id": "msg-a7c3e9", "content_sha256": jcs_sha256(&json!("hello")), "delivered_suffix_sha256": jcs_sha256(&json!("notice"))},
        {"kind": "ticket", "id": "PROP-ab12cd", "content_sha256": jcs_sha256(&json!({"goal_description": "x"}))},
        {"kind": "memory_node", "id": "node-ef34"},
        {"kind": "tool_call", "id": "call-9a"},
        {"kind": "deferral", "id": "def-3b"},
    ]);
    let (_, _, t) = seal_only(&engine, &agent, &c, "th-e1", &[
        ("THOUGHT_START", json!({})),
        ("ACTION_RESULT", json!({"execution_success": true, "effect_refs": refs})),
    ]).await;
    let got = &data_of(&t, "ACTION_RESULT")["effect_refs"];
    assert_eq!(got.as_array().unwrap().len(), 5);
    for (g, w) in got.as_array().unwrap().iter().zip(refs.as_array().unwrap()) {
        assert_eq!(g["kind"], w["kind"]);
        assert_eq!(g["id"], w["id"]);
    }
    let _ = std::fs::remove_dir_all(home);
}

/// E1's digests at their level, over 32 traces' worth of real digests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e1_effect_ref_digests_survive_detailed() {
    let (engine, agent, home) = agent_engine("e1d", 0x42).await;
    let c = capture("detailed");
    let (mut sent, mut got) = (Vec::new(), Vec::new());
    for i in 0..32 {
        let ev = [("ACTION_RESULT", json!({"effect_refs": [{"kind": "message", "id": format!("m{i}"),
            "content_sha256": jcs_sha256(&json!(format!("delivered text {i}"))),
            "delivered_suffix_sha256": jcs_sha256(&json!(format!("suffix {i}")))}]}))];
        let (_, trace, _, _) = assemble(&capture("detailed"), &format!("th-e1d-{i}"), &ev);
        sent.push(trace);
        got.push(seal_only(&engine, &agent, &c, &format!("th-e1d-{i}"), &ev).await.2);
    }
    let _ = std::fs::remove_dir_all(home);
    assert_digests_survive(&sent, &got);
}

fn e2_events(i: usize) -> Vec<(&'static str, Value)> {
    let selected = action("speak", i);
    let fin = action("speak", i + 1000);
    vec![
        ("ASPDMA_RESULT", json!({"selected_action": "speak", "selected_action_sha256": jcs_sha256(&selected)})),
        ("VERB_SECOND_PASS_RESULT", json!({"verb": "speak", "final_action_sha256": jcs_sha256(&fin)})),
        ("CONSCIENCE_RESULT", json!({"conscience_passed": true, "judged_action_sha256": jcs_sha256(&fin), "final_action_sha256": jcs_sha256(&fin)})),
        ("ACTION_RESULT", json!({"execution_success": true, "executed_action_sha256": jcs_sha256(&fin)})),
    ]
}

/// E2 stage digests (D): every stage member present at detailed, in its
/// component, read back byte-identical; no `judged_text_sha256` is added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2_stage_digests_carried_at_detailed() {
    let (engine, agent, home) = agent_engine("e2", 0x43).await;
    let c = capture("detailed");
    let (_, _, t) = seal_only(&engine, &agent, &c, "th-e2", &e2_events(0)).await;
    for (ev, m) in [
        ("ASPDMA_RESULT", "selected_action_sha256"),
        ("VERB_SECOND_PASS_RESULT", "final_action_sha256"),
        ("CONSCIENCE_RESULT", "judged_action_sha256"),
        ("CONSCIENCE_RESULT", "final_action_sha256"),
        ("ACTION_RESULT", "executed_action_sha256"),
    ] {
        assert!(data_of(&t, ev)[m].is_string(), "{ev}.{m} carried");
    }
    assert!(data_of(&t, "CONSCIENCE_RESULT").get("judged_text_sha256").is_none());
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2_stage_digests_survive_detailed() {
    let (engine, agent, home) = agent_engine("e2d", 0x44).await;
    let c = capture("detailed");
    let (mut sent, mut got) = (Vec::new(), Vec::new());
    for i in 0..32 {
        let ev = e2_events(i);
        sent.push(assemble(&capture("detailed"), &format!("th-e2d-{i}"), &ev).1);
        got.push(seal_only(&engine, &agent, &c, &format!("th-e2d-{i}"), &ev).await.2);
    }
    let _ = std::fs::remove_dir_all(home);
    assert_digests_survive(&sent, &got);
}

/// E3 boot and identity binding on THOUGHT_START: `identity_profile_status`
/// (G) at generic; `runtime_instance_id` + `identity_profile_sha256` (D) at
/// detailed. `boot_index` is deferred (accepted, not tested).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e3_boot_identity_carried_at_their_levels() {
    let (engine, agent, home) = agent_engine("e3", 0x45).await;
    let g = capture("generic");
    let (_, _, t) = seal_only(&engine, &agent, &g, "th-e3g", &[
        ("THOUGHT_START", json!({"identity_profile_status": "verified"})),
        ("ACTION_RESULT", json!({})),
    ]).await;
    assert_eq!(data_of(&t, "THOUGHT_START")["identity_profile_status"], "verified");
    let d = capture("detailed");
    let (_, _, t) = seal_only(&engine, &agent, &d, "th-e3d", &[
        ("THOUGHT_START", json!({"runtime_instance_id": "rt-5e6f", "identity_profile_status": "mismatch",
            "identity_profile_sha256": jcs_sha256(&json!({"profile": 1}))})),
        ("ACTION_RESULT", json!({})),
    ]).await;
    let ts = data_of(&t, "THOUGHT_START");
    assert_eq!(ts["runtime_instance_id"], "rt-5e6f");
    assert_eq!(ts["identity_profile_status"], "mismatch");
    assert!(ts["identity_profile_sha256"].is_string());
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e3_identity_profile_digest_survives_detailed() {
    let (engine, agent, home) = agent_engine("e3x", 0x46).await;
    let c = capture("detailed");
    let (mut sent, mut got) = (Vec::new(), Vec::new());
    for i in 0..32 {
        let ev = [("THOUGHT_START", json!({"identity_profile_sha256": jcs_sha256(&json!({"profile_text": format!("profile {i}")}))})),
                  ("ACTION_RESULT", json!({}))];
        sent.push(assemble(&capture("detailed"), &format!("th-e3x-{i}"), &ev).1);
        got.push(seal_only(&engine, &agent, &c, &format!("th-e3x-{i}"), &ev).await.2);
    }
    let _ = std::fs::remove_dir_all(home);
    assert_digests_survive(&sent, &got);
}

fn e4_llm_call(i: usize) -> Value {
    let text = format!("Always name the source of a claim ({i}).");
    let segment = format!("Identity: ... {text} ...");
    let start = segment.find(&text).unwrap();
    json!({"handler_name": "ASPDMA", "service_name": "llm", "duration_ms": 12.5, "status": "ok",
        "model": "gpt-test", "parent_event_type": "ASPDMA_RESULT", "parent_attempt_index": 0,
        "context_manifest": {"stage": "aspdma", "segments": [{
            "segment_id": format!("seg-{i}"), "kind": "amendment", "provenance": "amendment",
            "authz": {"grant_id": format!("grant-{i}"), "grant_kind": "amendment",
                "approved_sha256": jcs_sha256(&json!({"amendment_text": text, "m1_justification": "j"})),
                "text_sha256": hex::encode(Sha256::digest(text.as_bytes())),
                "text_span": [start, start + text.len()]}}]}})
}

/// E4 amendment commitment in the context manifest's `authz` (D): the span
/// and the grant carried verbatim at detailed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e4_amendment_commitment_carried_at_detailed() {
    let (engine, agent, home) = agent_engine("e4", 0x47).await;
    let c = capture("detailed");
    let call = e4_llm_call(0);
    let (_, _, t) = seal_only(&engine, &agent, &c, "th-e4", &[
        ("LLM_CALL", call.clone()),
        ("ACTION_RESULT", json!({})),
    ]).await;
    let got = &data_of(&t, "LLM_CALL")["context_manifest"]["segments"][0]["authz"];
    let want = &call["context_manifest"]["segments"][0]["authz"];
    assert_eq!(got["text_span"], want["text_span"]);
    assert_eq!(got["grant_id"], want["grant_id"]);
    assert!(got["approved_sha256"].is_string() && got["text_sha256"].is_string());
    let _ = std::fs::remove_dir_all(home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e4_amendment_digests_survive_detailed() {
    let (engine, agent, home) = agent_engine("e4d", 0x48).await;
    let c = capture("detailed");
    let (mut sent, mut got) = (Vec::new(), Vec::new());
    for i in 0..32 {
        let ev = [("LLM_CALL", e4_llm_call(i)), ("ACTION_RESULT", json!({}))];
        sent.push(assemble(&capture("detailed"), &format!("th-e4d-{i}"), &ev).1);
        got.push(seal_only(&engine, &agent, &c, &format!("th-e4d-{i}"), &ev).await.2);
    }
    let _ = std::fs::remove_dir_all(home);
    assert_digests_survive(&sent, &got);
}

/// E5 action provenance on ACTION_RESULT (D): `parameter_sources` carried
/// verbatim at detailed (no digests: green on 62.0.0). The other E5 member is
/// out of the 3.2.0 format by the agent's decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e5_action_provenance_carried_at_detailed() {
    let (engine, agent, home) = agent_engine("e5", 0x49).await;
    let c = capture("detailed");
    let sources = json!({"content": "second_pass", "channel_id": "drafter", "goal_description": "engine"});
    let (_, _, t) = seal_only(&engine, &agent, &c, "th-e5", &[
        ("THOUGHT_START", json!({})),
        ("ACTION_RESULT", json!({"parameter_sources": sources})),
    ]).await;
    let a = data_of(&t, "ACTION_RESULT");
    assert_eq!(a["parameter_sources"], sources);
    let _ = std::fs::remove_dir_all(home);
}

/// The server neither adds nor filters members by level: a detailed-level
/// member in a GENERIC trace is sealed as given (generic is persist's
/// pass-through). Its only touches are 0.5's: `attempt_index`, and
/// `strip_empty` (an empty member is dropped). The per-level egress rule is
/// the agent's (and, once 3.2.0 is declared and vendored, persist's gate).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_neither_adds_nor_strips_members() {
    let (engine, agent, home) = agent_engine("verbatim", 0x4a).await;
    let c = capture("generic");
    let data = json!({"execution_success": true, "parameter_sources": {"content": "drafter"},
        "executed_action_sha256": jcs_sha256(&action("speak", 7)), "judged_text_sha256": "kept-as-given"});
    let mut with_empties = data.clone();
    with_empties["empty_text"] = json!("");
    with_empties["nothing"] = Value::Null;
    let (_, _, t) = seal_only(&engine, &agent, &c, "th-verbatim", &[("ACTION_RESULT", with_empties)]).await;
    assert_eq!(t["task_id"], json!("task-th-verbatim"));
    let mut want = data.as_object().unwrap().clone();
    want.insert("attempt_index".into(), json!(0));
    // The test helper states the run kind the agent stamps on every component.
    want.insert("run_kind".into(), json!("qa"));
    assert_eq!(data_of(&t, "ACTION_RESULT"), &Value::Object(want));
    let _ = std::fs::remove_dir_all(home);
}

// ── version and format witnesses (persist 62.0.0; they flip with the pin) ──

/// A batch stamped "3.2.0": refused `schema_unsupported_version` while persist
/// does not list it; stored once it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_3_2_0_stamp_follows_persist() {
    let (engine, _agent, home) = agent_engine("stamp", 0x4b).await;
    let c = TraceCapture::new(CaptureConfig {
        consent_timestamp: Some("2026-01-01T00:00:00Z".into()),
        trace_level: "generic",
        trace_schema_version: "3.2.0".into(),
        deployment_profile: None,
    });
    let (_, trace, level, consent) = assemble(&c, "th-stamp", &[("ACTION_RESULT", json!({}))]);
    let sealed = seal::seal(engine.composite_signer("t").unwrap(), &trace, level).await.unwrap();
    let batch = seal::batch_bytes(&sealed, level, &consent, "3.2.0", &now_iso(0));
    let r = store::persist_batch(&engine, &batch).await;
    println!("3.2.0 batch: {r:?}");
    if ciris_persist::schema::SUPPORTED_VERSIONS.contains(&"3.2.0") {
        r.expect("persist admits 3.2.0");
    } else {
        assert_eq!(r.expect_err("refused").kind, "schema_unsupported_version");
    }
    let _ = std::fs::remove_dir_all(home);
}

/// A trace DECLARING `deployment_profile.trace_format_version` "3.2.0":
/// refused `schema_unsupported_trace_format` until persist vendors the format.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_3_2_0_format_follows_persist() {
    let (engine, _agent, home) = agent_engine("format", 0x4c).await;
    let c = TraceCapture::new(CaptureConfig {
        consent_timestamp: Some("2026-01-01T00:00:00Z".into()),
        trace_level: "detailed",
        trace_schema_version: ciris_server::traces::trace_schema_version().to_owned(),
        deployment_profile: Some(json!({"agent_role": "r", "agent_template": "t", "deployment_domain": "general",
            "deployment_type": "personal", "deployment_region": null, "deployment_trust_mode": "sovereign",
            "trace_format_version": "3.2.0"})),
    });
    let (_, trace, level, consent) = assemble(&c, "th-format", &[
        ("ACTION_RESULT", json!({"parameter_sources": {"content": "drafter"}, "run_kind": "qa"}))]);
    assert_eq!(trace["deployment_profile"]["trace_format_version"], "3.2.0", "passed through unchanged");
    let sealed = seal::seal(engine.composite_signer("t").unwrap(), &trace, level).await;
    let r = match sealed {
        Ok(s) => store::persist_batch(&engine, &seal::batch_bytes(&s, level, &consent, &c.config.trace_schema_version, &now_iso(0))).await,
        Err(e) => Err(e),
    };
    println!("declared 3.2.0: {r:?}");
    if ciris_persist::schema::trace_format::VENDORED_TRACE_FORMATS.contains(&"3.2.0") {
        println!("persist vendors 3.2.0: {r:?}");
    } else {
        assert_eq!(r.expect_err("refused").kind, "schema_unsupported_trace_format");
    }
    let _ = std::fs::remove_dir_all(home);
}

/// The persist witness for the scrub ask: persist's REAL `scrub_trace` at
/// detailed over 20,000 sha256 hex digests (sha256 of the integers 0..20000).
/// 62.0.0 rewrote 25.79%; 62.0.1+ rewrites none.
#[test]
fn persist_scrub_rewrites_hex_digests_witness() {
    use ciris_persist::pipeline::scrub::scrub_trace;
    use ciris_persist::schema::TraceLevel;
    let n = 20_000u32;
    let mut rewritten = 0u32;
    let mut examples = Vec::new();
    for i in 0..n {
        let d = hex::encode(Sha256::digest(i.to_be_bytes()));
        let out = scrub_trace(json!({"selected_action_sha256": d}), TraceLevel::Detailed)
            .expect("scrub");
        let got = out.value["selected_action_sha256"].as_str().unwrap().to_owned();
        if got != d {
            rewritten += 1;
            if examples.len() < 3 {
                examples.push(format!("{d} -> {got}"));
            }
        }
        let g = scrub_trace(json!({"d": d}), TraceLevel::Generic).unwrap();
        assert_eq!(g.value["d"], d, "generic is a pass-through");
    }
    let rate = f64::from(rewritten) / f64::from(n);
    println!("persist scrub_trace(detailed): {rewritten}/{n} = {:.2}% of sha256 hex digests rewritten", rate * 100.0);
    for e in &examples {
        println!("  {e}");
    }
    assert_eq!(rewritten, 0, "persist 62.0.1+ keeps exact 64-hex digests (62.0.0 rewrote 25.79%): rate {rate}");
}

/// The 0.5 trace form (3.0.0, the bound hybrid on the trace) still verifies:
/// the canonical bytes match lens-core 0.5's envelope written out by hand,
/// and both halves verify; a changed byte does not. 3.1.1 is the same rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_0_5_trace_still_verifies() {
    use base64::Engine as _;
    use ciris_keyring::PqcSigner as _;
    use ed25519_dalek::Signer as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
    let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x52; 32], "legacy-pqc").unwrap();
    for version in ["3.0.0", "3.1.1"] {
        let mut trace = json!({
            "trace_id": "th-legacy", "thought_id": "th-legacy", "task_id": null, "agent_id_hash": "ah",
            "started_at": "2026-06-08T00:00:00Z", "completed_at": "2026-06-08T00:00:02Z",
            "trace_level": "generic", "trace_schema_version": version,
            "components": [
                {"component_type": "observation", "event_type": "THOUGHT_START", "timestamp": "2026-06-08T00:00:00Z",
                 "data": {"thought": "hé", "empty": "", "attempt_index": 0}, "agent_id_hash": "ah"},
                {"component_type": "action", "event_type": "ACTION_RESULT", "timestamp": "2026-06-08T00:00:02Z",
                 "data": {"action": "SPEAK", "attempt_index": 0}, "agent_id_hash": "ah"}],
            "signature_key_id": "legacy-key", "pqc_key_id": "legacy-key"});
        let canonical = ciris_server::traces::legacy::canonical_bytes(&trace).unwrap();
        let by_hand = format!(concat!(
            r#"{{"agent_id_hash":"ah","completed_at":"2026-06-08T00:00:02Z","components":["#,
            r#"{{"agent_id_hash":"ah","component_type":"observation","data":{{"attempt_index":0,"thought":"hé"}},"event_type":"THOUGHT_START","timestamp":"2026-06-08T00:00:00Z"}},"#,
            r#"{{"agent_id_hash":"ah","component_type":"action","data":{{"action":"SPEAK","attempt_index":0}},"event_type":"ACTION_RESULT","timestamp":"2026-06-08T00:00:02Z"}}],"#,
            r#""started_at":"2026-06-08T00:00:00Z","task_id":null,"thought_id":"th-legacy","trace_id":"th-legacy","trace_level":"generic","trace_schema_version":"{}"}}"#), version);
        assert_eq!(String::from_utf8(canonical.clone()).unwrap(), by_hand, "lens-core 0.5's envelope, JCS");
        let ed_sig = ed.sign(&canonical).to_bytes().to_vec();
        let mut bound = canonical.clone();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = pqc.sign(&bound).await.unwrap();
        trace["signature"] = json!(b64.encode(&ed_sig));
        trace["signature_ml_dsa_65"] = json!(b64.encode(&pqc_sig));
        trace["pubkey_ml_dsa_65"] = json!(b64.encode(pqc.public_key().await.unwrap()));
        let pubkey = ed.verifying_key().to_bytes();
        assert!(ciris_server::traces::legacy::verify_hybrid(&trace, &pubkey).unwrap(), "{version} verifies");
        let mut tampered = trace.clone();
        tampered["components"][1]["data"]["action"] = json!("DEFER");
        assert!(!ciris_server::traces::legacy::verify_hybrid(&tampered, &pubkey).unwrap(), "{version}: a changed byte fails");
    }
}

// ── the owner's read route ──

/// `GET /v1/traces`: no session → 403; the owner's session reads the traces
/// an agent engine (same store, its own agent key: the split-home topology)
/// kept locally, and one trace with its components as kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_reads_the_agents_traces_over_the_route() {
    let node = rooms_support::node("traces", 0x61, None).await;
    node.claimed.as_ref().expect("claimed");
    let dsn = format!("sqlite:///{}", node.home.join("ciris.db").display());
    let agent_engine = Arc::new(Engine::with_signer(signer(0x62, "trace-route-agent"), &dsn).await.unwrap());
    agent_engine.register_self_federation_key("agent", None, None).await.unwrap();
    let app = ciris_server::traces::routes::router(Arc::clone(&node.engine));
    let (st, body) = rooms_support::call(&app, "GET", "/v1/traces", None, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "traces.owner_session_required", "{body}");
    let (st, body) = rooms_support::call(&app, "GET", "/v1/traces", Some("not-a-token"), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let (st, body) = rooms_support::call(&app, "GET", "/v1/traces", Some(&node.token), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["traces"], json!([]), "nothing kept yet: {body}");

    let c = capture("generic");
    let (trace, _) = keep_read(&agent_engine, &c, "th-route", &[("ACTION_RESULT", json!({"x": 1}))]).await;
    let (st, body) = rooms_support::call(&app, "GET", "/v1/traces?agent_id_hash=a1b2c3d4", Some(&node.token), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["traces"][0]["trace_id"], "th-route", "{body}");
    let (st, body) = rooms_support::call(&app, "GET", "/v1/traces/th-route", Some(&node.token), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(jcs(&body["trace"]["components"][0]["data"]), jcs(&trace["components"][0]["data"]), "as emitted over the route");
    let (st, _) = rooms_support::call(&app, "GET", "/v1/traces/nope", Some(&node.token), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&node.home);
}

/// `deployment_profile` is CLOSED at seven members in the 3.2.0 format: the
/// server adds nothing to it. A 7-member profile reaches the sealed blob
/// unchanged, its JCS bytes inside the blob byte-identical to the JCS of what
/// the agent passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seven_member_deployment_profile_passes_through_unchanged() {
    use ciris_persist::verify::canonical::{Canonicalizer as _, JcsCanonicalizer};
    let (engine, _agent, home) = agent_engine("dp7", 0x4d).await;
    let profile = json!({"agent_role": "ally", "agent_template": "ally-default", "deployment_domain": "general",
        "deployment_type": "personal", "deployment_region": null, "deployment_trust_mode": "sovereign",
        "trace_format_version": "3.2.0"});
    assert_eq!(profile.as_object().unwrap().len(), 7);
    let c = TraceCapture::new(CaptureConfig {
        consent_timestamp: Some("2026-01-01T00:00:00Z".into()),
        trace_level: "detailed",
        trace_schema_version: "3.2.0".into(),
        deployment_profile: Some(profile.clone()),
    });
    let (_, trace, level, _) = assemble(&c, "th-dp7", &[("ACTION_RESULT", json!({"run_kind": "qa"}))]);
    let sealed = seal::seal(engine.composite_signer("t").unwrap(), &trace, level).await.expect("seal");
    let blob: Value = serde_json::from_slice(&sealed.trace_blob).unwrap();
    assert_eq!(blob["deployment_profile"], profile, "seven members, unchanged");
    assert!(blob.get("run_kind").is_none(), "run_kind stays in component data only");
    let dp_jcs = JcsCanonicalizer.canonicalize_value(&profile).unwrap();
    assert!(sealed.trace_blob.windows(dp_jcs.len()).any(|w| w == dp_jcs.as_slice()), "byte-identical in the blob");
    let _ = std::fs::remove_dir_all(home);
}

/// RATCHET E1–E5 in one detailed trace, kept locally and read back
/// byte-identical (every component's `data`, JCS).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_e_member_is_stored_and_read_back_byte_identical() {
    let (engine, _agent, home) = agent_engine("eall", 0x4e).await;
    let c = capture("detailed");
    let mut events = vec![("THOUGHT_START", json!({"runtime_instance_id": "rt-9", "identity_profile_status": "verified",
        "identity_profile_sha256": jcs_sha256(&json!({"profile": 9}))})), ("LLM_CALL", e4_llm_call(9))];
    events.extend(e2_events(9).into_iter().filter(|(e, _)| *e != "ACTION_RESULT"));
    events.push(("ACTION_RESULT", json!({"execution_success": true, "executed_action_sha256": jcs_sha256(&action("speak", 1009)),
        "effect_refs": [{"kind": "message", "id": "msg-9", "content_sha256": jcs_sha256(&json!("hi"))}],
        "parameter_sources": {"content": "second_pass"}})));
    let (_, back) = keep_read(&engine, &c, "th-eall", &events).await;
    let action_result = back.components.iter().find(|x| x["event_type"] == "ACTION_RESULT").unwrap();
    assert_eq!(action_result["data"]["parameter_sources"], json!({"content": "second_pass"}));
    let _ = std::fs::remove_dir_all(home);
}

// ── the assembler (src/traces/capture.rs) ──

fn cfg_c(consent: Option<&str>) -> CaptureConfig {
    CaptureConfig {
        consent_timestamp: consent.map(str::to_owned),
        trace_level: "detailed",
        trace_schema_version: ciris_server::traces::trace_schema_version().to_owned(),
        deployment_profile: None,
    }
}

fn ev_c(t: &str, data: Value) -> InboundEvent {
    InboundEvent {
        event_type: t.into(),
        thought_id: "th-1".into(),
        task_id: Some("task-1".into()),
        agent_id_hash: "agenthash".into(),
        timestamp: "2026-12-01T00:00:00Z".into(),
        trace_level: None,
        data,
    }
}

#[test]
fn capture_assembles_and_seals_on_action_result_with_attempt_indexes() {
    let c = TraceCapture::new(cfg_c(Some("2026-01-01T00:00:00Z")));
    assert_eq!(c.prepare(ev_c("THOUGHT_START", json!({"a": 1}))), Prepared::Opened);
    assert_eq!(c.prepare(ev_c("ReasoningEvent.LLM_CALL", json!({}))), Prepared::Appended);
    assert_eq!(c.prepare(ev_c("LLM_CALL", Value::Null)), Prepared::Appended);
    assert_eq!(c.prepare(ev_c("NOT_AN_EVENT", json!({}))), Prepared::Rejected { raw: "NOT_AN_EVENT".into() });
    let Prepared::Ready { trace, level, .. } = c.prepare(ev_c("ACTION_RESULT", json!({"x": [1]}))) else {
        panic!("sealed")
    };
    assert_eq!(level, "detailed");
    assert_eq!(c.active_len(), 0);
    let comps = trace["components"].as_array().unwrap();
    assert_eq!(comps.len(), 4);
    assert_eq!(comps[1]["data"]["attempt_index"], 0);
    assert_eq!(comps[2]["data"]["attempt_index"], 1);
    assert_eq!(comps[2]["event_type"], "LLM_CALL", "the enum-qualified form is stored bare");
    assert_eq!(comps[3]["component_type"], "action");
    assert_eq!(comps[3]["data"], json!({"x": [1], "attempt_index": 0}));
    assert_eq!(trace["trace_id"], "th-1");
    assert_eq!(trace["task_id"], "task-1");
    assert_eq!(trace["trace_schema_version"], ciris_server::traces::trace_schema_version());
}

#[test]
fn capture_strips_empty_members_as_0_5_did_and_writes_task_id_null_when_absent() {
    let c = TraceCapture::new(cfg_c(Some("2026-01-01T00:00:00Z")));
    let mut e = ev_c("ACTION_RESULT", json!({"a": null, "b": "", "c": [], "d": {}, "e": 0, "f": false,
        "g": {"h": null, "i": [1, null, ""]}}));
    e.task_id = None;
    let Prepared::Ready { trace, .. } = c.prepare(e) else { panic!("sealed") };
    assert!(trace.as_object().unwrap().contains_key("task_id"));
    assert_eq!(trace["task_id"], Value::Null);
    assert_eq!(trace["components"][0]["data"], json!({"e": 0, "f": false, "g": {"i": [1, ""]}, "attempt_index": 0}));
}

#[test]
fn capture_without_consent_blocks_the_seal() {
    let c = TraceCapture::new(cfg_c(None));
    c.prepare(ev_c("THOUGHT_START", json!({})));
    assert_eq!(c.prepare(ev_c("ACTION_RESULT", json!({}))), Prepared::ConsentBlocked { reason: "no_consent" });
}

#[test]
fn capture_orphan_sweep_drops_stale_in_flight_traces() {
    let c = TraceCapture::new(cfg_c(Some("2026-01-01T00:00:00Z")));
    c.prepare(ev_c("THOUGHT_START", json!({})));
    let now = chrono::DateTime::parse_from_rfc3339("2026-12-01T00:30:00Z").unwrap().with_timezone(&chrono::Utc);
    assert_eq!(c.orphan_sweep(now, 3600), 0);
    assert_eq!(c.orphan_sweep(now, 60), 1);
    assert_eq!(c.active_len(), 0);
}

#[test]
fn capture_the_stamp_follows_persists_supported_versions() {
    let admits = ciris_persist::schema::SUPPORTED_VERSIONS.contains(&"3.2.0");
    assert_eq!(ciris_server::traces::trace_schema_version(), if admits { "3.2.0" } else { "3.1.1" });
}

/// **A trace over 1 MiB** (RATCHET measured 7 of 133 full_traces traces
/// over it, the largest 1,160,813 bytes): what each path does with it
/// today. A MEASUREMENT: it prints the outcome and asserts only what must
/// hold whatever persist decides (a refusal is by a token, and the local
/// keep and the share door are told apart).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_over_one_mib_on_each_path() {
    let (engine, _agent, home) = agent_engine("big", 0x3b).await;
    for (tag, bytes) in [("900k", 900_000usize), ("1200k", 1_200_000), ("3m", 3_000_000)] {
        let c = capture("full_traces");
        let thought = format!("th-big-{tag}");
        let (trace_id, trace, level, consent) = assemble(&c, &thought, &[
            ("THOUGHT_START", json!({"round_number": 1})),
            ("ACTION_RESULT", json!({"execution_success": true, "content": "x".repeat(bytes)})),
        ]);
        let size = serde_json::to_vec(&trace).unwrap().len();
        let local = store::keep_local(&engine, &trace).await;
        println!("BIG {tag} ({size} bytes) local keep: {:?}", local.as_ref().map(|k| k.events).map_err(|e| format!("{}: {}", e.kind, e.detail.chars().take(160).collect::<String>())));
        if local.is_ok() {
            let back = store::read_local(&engine, &trace_id).await.expect("read").expect("kept");
            assert_eq!(back.components[1]["data"]["content"].as_str().map(str::len), Some(bytes), "read back whole");
        }
        let sealed = seal::seal(engine.composite_signer("t").unwrap(), &trace, level).await;
        match sealed {
            Err(e) => println!("BIG {tag} seal: refused {}: {}", e.kind, e.detail.chars().take(160).collect::<String>()),
            Ok(s) => {
                let batch = seal::batch_bytes(&s, level, &consent, &c.config.trace_schema_version, &now_iso(0));
                let r = store::persist_batch(&engine, &batch).await;
                println!("BIG {tag} share door (batch {} bytes, blob {}): {:?}", batch.len(), s.trace_blob.len(), r.as_ref().map(|s| s.trace_events_inserted).map_err(|e| format!("{}: {}", e.kind, e.detail.chars().take(200).collect::<String>())));
                if let Err(e) = r {
                    assert!(!e.kind.is_empty(), "a refusal names a token");
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(home);
}

/// **The share trigger follows the OWNER's consent for the agent** (#931,
/// #900; Eric 2026-10-16: consent is authored by the human). No grant, the
/// trace stays local; a key that is not the owner cannot grant; the owner
/// grants `analyze:capacity` for the agent's key and the next trace is also
/// a signed shared row; the owner revokes and the next stays local.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_is_shared_only_while_the_owner_consents() {
    use ciris_persist::ask::produce::{further_voice, owner_binding, BindingScope, Pen};
    use ciris_persist::federation::edition2::emit::key_record_draft;
    use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
    use ciris_persist::federation::hard_case::ConsentState;
    use ciris_server::rooms::Writer;
    use ciris_server::traces::share::{self, Shared};
    let (engine, agent, home) = agent_engine("trigger", 0x3c).await;
    let (kid, iss) = signer_identity(engine.composite_signer("t").unwrap()).await.expect("the agent's identity");
    assert_eq!(iss, agent);
    let agent_pen = Pen { kid, iss };
    // The node that would score: another key (a key never scores itself).
    let scorer = "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // W, a person, owns the agent; X is a person who does not.
    let mut people = Vec::new();
    for seed in [0xB7u8, 0xB8] {
        let sg = signer(seed, &format!("trace-trigger-person-{seed:x}"));
        let key = composite_public_key(&sg).await.expect("key");
        let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record");
        let sig = sg.sign_composite(&rec.sig_structure).await.expect("sign");
        engine.put_edition2_statement(&rec.assemble(sig), None).await.expect("the person's record is held");
        people.push(Writer::of(sg).await.expect("writer"));
    }
    let (w, x) = (&people[0], &people[1]);
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let bd = owner_binding(&w.pen, &agent, &["infra:serve".to_owned()], &BindingScope::Federation, now_ms - 60_000).expect("binding");
    let by_w = w.sign(&bd).await.expect("W signs");
    let by_agent = engine.sign_draft(&further_voice(&by_w, &agent_pen).expect("voice")).await.expect("the agent voices");
    engine.put_edition2_statement(&by_w, None).await.expect("the binding is held");
    engine.put_edition2_statement(&by_agent, None).await.expect("the agent's voice is held");

    let c = capture("generic");
    let one = |n: usize| {
        let (_, trace, _, consent) = assemble(&c, &format!("th-trig-{n}"), &[
            ("THOUGHT_START", json!({"round_number": 1})),
            ("ACTION_RESULT", json!({"execution_success": true})),
        ]);
        (trace, consent)
    };

    assert_eq!(share::consent_to_analysis(&engine, scorer).await.expect("read"), ConsentState::Unspecified);
    let (t, ts) = one(1);
    assert_eq!(share::share_if_consented_for(&engine, scorer, &t, &ts).await, Shared::NotConsented("unspecified"));
    assert!(store::list_shared(&engine, &agent).await.unwrap().is_empty(), "nothing shared without a grant");

    // Not the owner: refused by name, nothing written.
    let e = share::grant_analysis(&engine, x, &agent, scorer).await.expect_err("X does not own the agent");
    assert_eq!(e.kind, "consent_signer_not_owner", "{e}");
    assert_eq!(share::consent_to_analysis(&engine, scorer).await.expect("read"), ConsentState::Unspecified);

    // The owner grants.
    let row = share::grant_analysis(&engine, w, &agent, scorer).await.unwrap_or_else(|e| panic!("the owner grants: {e}"));
    assert!(row.is_some(), "the grant is written");
    assert_eq!(share::grant_analysis(&engine, w, &agent, scorer).await.expect("again"), None, "a standing grant is not rewritten");
    assert_eq!(share::consent_to_analysis(&engine, scorer).await.expect("read"), ConsentState::Granted);
    let (t, ts) = one(2);
    let r = share::share_if_consented_for(&engine, scorer, &t, &ts).await;
    assert!(matches!(r, Shared::Shared(ref s) if s.trace_events_inserted == 2), "{r:?}");
    assert_eq!(store::list_shared(&engine, &agent).await.unwrap().len(), 1, "one shared row");

    // The owner revokes.
    assert!(share::revoke_analysis(&engine, w, &agent, scorer).await.unwrap_or_else(|e| panic!("revoke: {e}")).is_some());
    assert_eq!(share::revoke_analysis(&engine, w, &agent, scorer).await.expect("again"), None);
    let (t, ts) = one(3);
    assert_eq!(share::share_if_consented_for(&engine, scorer, &t, &ts).await, Shared::NotConsented("revoked"));
    assert_eq!(store::list_shared(&engine, &agent).await.unwrap().len(), 1, "nothing more is shared after the revocation");
    let _ = std::fs::remove_dir_all(home);
}

/// A restarted process appends to the local copy directory: the numbering
/// continues past the highest `trace-<n>.json` already there, so an earlier
/// run's files are never overwritten (the agent's end-to-end run, 12-04:
/// stop, restart, resume in one home left 6 files where more were sealed).
#[test]
fn a_restart_continues_the_local_copy_numbering() {
    let dir = std::env::temp_dir().join(format!("ciris-tee-{}-{:x}", std::process::id(), rand_tag()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = || CaptureConfig {
        consent_timestamp: None,
        trace_level: "generic",
        trace_schema_version: ciris_server::traces::trace_schema_version().to_owned(),
        deployment_profile: None,
    };
    let first = TraceCapture::new(cfg());
    let names: Vec<String> = (0..3).map(|_| first.next_tee_name_in(&dir)).collect();
    assert_eq!(names, ["trace-00000000.json", "trace-00000001.json", "trace-00000002.json"]);
    for n in &names {
        std::fs::write(dir.join(n), b"{}").unwrap();
    }
    std::fs::write(dir.join("notes.txt"), b"x").unwrap();
    // The next process start: a new client over the same directory.
    let second = TraceCapture::new(cfg());
    assert_eq!(second.next_tee_name_in(&dir), "trace-00000003.json");
    assert_eq!(second.next_tee_name_in(&dir), "trace-00000004.json");
    let _ = std::fs::remove_dir_all(&dir);
}

fn rand_tag() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos().into()
}

/// The agent's own 3.0 traces (trace format 4.0.0, the locked schema, blob
/// a678e501 in persist 62.0.5): six detailed mock runs as the agent emitted
/// them, carrying the nine section-8 members (ActionResultData
/// call_manifest_digests, manifest_digest_alg, task_manifests_digest,
/// task_policy_digests, task_thought_ids, task_thought_manifests,
/// thought_manifests_digest; ConscienceResultData's verdict reads where the
/// run had them). Each one seals under the agent's key (the row binds the
/// blob, the signer is the agent) and is kept locally and read back with
/// every component's data byte-identical. A persist pin that vendors an
/// older schema refuses them (`schema_trace_format_violation`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agents_4_0_0_traces_seal_and_keep_on_the_locked_schema() {
    let (engine, agent, home) = agent_engine("t400", 0x4a).await;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/trace_4_0_0");
    let mut files: Vec<_> = std::fs::read_dir(&dir).expect("fixtures").flatten().map(|e| e.path()).collect();
    files.sort();
    assert_eq!(files.len(), 6, "{files:?}");
    // Every action result carries these; the task_* four ride only on the
    // thought that closes its task (the defer run here).
    let every = ["call_manifest_digests", "manifest_digest_alg", "thought_manifests_digest"];
    let nine = [
        "call_manifest_digests",
        "manifest_digest_alg",
        "task_manifests_digest",
        "task_policy_digests",
        "task_thought_ids",
        "task_thought_manifests",
        "thought_manifests_digest",
        "verdict_read_calls",
        "verdict_read_stages",
    ];
    let mut seen = std::collections::BTreeSet::new();
    for f in &files {
        let trace: Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
        assert_eq!(trace["trace_schema_version"], "4.0.0", "{}", f.display());
        let level = trace["trace_level"].as_str().unwrap().to_owned();
        let ar = trace["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["event_type"] == "ACTION_RESULT")
            .expect("an action result");
        for m in every {
            assert!(ar["data"].get(m).is_some(), "{}: ACTION_RESULT carries {m}", f.display());
        }
        for c in trace["components"].as_array().unwrap() {
            if let Some(d) = c["data"].as_object() {
                seen.extend(nine.iter().filter(|m| d.contains_key(**m)).copied());
            }
        }

        let signer = engine.composite_signer("test").expect("composite");
        let sealed = seal::seal(signer, &trace, &level).await.unwrap_or_else(|e| panic!("seal {}: {e}", f.display()));
        let (iss, _) = ciris_persist::ingest::check_trace_row_shape(&sealed.statement, &sealed.trace_blob)
            .unwrap_or_else(|e| panic!("{}: the row binds the blob: {e}", f.display()));
        assert_eq!(iss, agent, "the row is signed by the agent's key");

        let trace_id = trace["trace_id"].as_str().unwrap();
        let kept = store::keep_local(&engine, &trace).await.unwrap_or_else(|e| panic!("keep {}: {e}", f.display()));
        assert_eq!(kept.events, trace["components"].as_array().unwrap().len());
        let back = store::read_local(&engine, trace_id).await.expect("read").expect("kept");
        assert_eq!(back.trace_schema_version, "4.0.0");
        for (b, s) in back.components.iter().zip(trace["components"].as_array().unwrap()) {
            assert_eq!(jcs(&b["data"]), jcs(&s["data"]), "{}: {} data byte-identical", f.display(), s["event_type"]);
        }
    }
    assert_eq!(seen.len(), nine.len(), "the six traces together carry all nine: {seen:?}");
    // The five rows persist v62.1.0's re-pinned 4.0.0 adds to ACTION_RESULT
    // (RATCHET crc-v1e §10): the three manifest digests and the status on
    // every one, the profile digest once the base link is approved.
    let mut with_profile = 0;
    for f in &files {
        let trace: Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
        for c in trace["components"].as_array().unwrap().iter().filter(|c| c["event_type"] == "ACTION_RESULT") {
            for m in ["accord_manifest_sha256", "template_manifest_sha256", "reasoning_manifest_sha256", "profile_in_force_status"] {
                assert!(c["data"].get(m).is_some(), "{}: ACTION_RESULT carries {m}", f.display());
            }
            if c["data"].get("profile_in_force_sha256").is_some() {
                with_profile += 1;
            }
        }
    }
    assert!(with_profile > 0, "at least one trace names the profile in force");
    let _ = std::fs::remove_dir_all(&home);
}
