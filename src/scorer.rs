//! Capacity scorer — the score→emit pipeline (CIRISServer federation Round 1,
//! deliverable 2).
//!
//! A **periodic task** (spawned from [`crate::compose::serve`], NEVER in the
//! ingest hot path) that, per agent with ingested traces in the local corpus:
//!
//!   1. enumerates the agent's trace summaries over a window (the lens feature
//!      matrix — `ReadEngine::list_trace_summaries`, the same surface the read
//!      API serves);
//!   2. builds the per-trace feature matrix (rows = traces, cols = the lens
//!      constraint dims), standardizes columns to Z, computes the covariance
//!      eigenspectrum, and derives **N_eff** — a faithful port of CIRISLens
//!      `scripts/measure_n_eff.py:141-186` (see [`n_eff`]);
//!   3. assesses `n_eff` with [`scoring::assess_capacity`] (row gate, feature
//!      coverage, band above a rank floor; Indeterminate emits nothing) for the
//!      `sustained_coherence` factor (the CEG §5.5.4 S factor — "long-window
//!      N_eff + manifold-conformity stability", the one factor N_eff *is*);
//!   4. assembles a FEDERATION-tier `capacity:*` `scores` [`Attestation`]
//!      (attesting = Node A's key, attested = the agent's key — anti-Goodhart
//!      enforced by [`CapacityAttestation::new`]), hybrid-signs it, and
//!      `put_attestation`s it to Node A's OWN corpus.
//!
//! The emit recipe is modeled line-for-line on CIRISStatus `src/ceg.rs:182`
//! (`emit_liveness`): JCS-canonicalize the envelope → `hex(SHA-256)` →
//! `Engine::sign_hybrid` → assemble the federation-tier row → `put_attestation`.
//!
//! ## Gate semantics (CIRISServer#757, Eric 2026-10-09)
//!
//! [`scoring::assess_capacity`] gates on ROWS and on feature coverage, then
//! bands `n_eff_pr` above a rank floor. Below either gate the window is
//! **Indeterminate and the scorer emits NOTHING** (LC-AV-18: "insufficient
//! sample → Indeterminate, never numeric").
//!
//! This reverses an earlier documented choice to emit a signed 0.0 below the
//! gate as "observed but cannot vouch" telemetry. That choice met a units bug:
//! the 20-ROW gate was compared against `n_eff`, an effective rank bounded by
//! 11, so every one of the 6,465 scores the canonical issued from 2026-08-01 to
//! 2026-10-09 was a signed, replicated 0.0, and 5,757 of them came from fewer
//! than 20 rows. A missing row now means "no number yet"; the pass line counts
//! those agents as `indeterminate_agents`. Thresholds are RATCHET's
//! (`config:scorer.*`). An agent with zero ingested traces is skipped entirely.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::watch;

use anti_goodhart::CapacityAttestation;
use assess as scoring;
/// The four stances persist's ONE canonical scoped-consent fold can return.
/// Named here rather than path-qualified at the match arm so the gate reads as
/// the four-way question it is — and so a fifth stance CC might add would fail
/// to compile at the arm rather than fold silently into "declined".
use ciris_persist::federation::hard_case::ConsentState;
use ciris_persist::prelude::{CallerScope, Engine, TimeWindow, TraceFilter, TraceSummary};

use crate::key_standing;

pub mod anti_goodhart;
pub mod assess;
pub mod n_eff;

/// CEG `scores` attestation type — the shared constant, not a local copy.

/// The capacity leaf this scorer emits. **Versioned** (`:v1`) to satisfy
/// persist's `DimensionAdmissionPolicy { require_version_segment: true }`. We
/// emit `sustained_coherence` — the CEG §5.5.4 **S** factor — because that is
/// the single capacity factor N_eff directly measures ("long-window N_eff +
/// manifold-conformity stability"). The other four factors (C / I_int / R /
/// I_inc) need signals this scorer does not yet derive; emitting only S is the
/// honest scope (the composite product would otherwise be fabricated).
pub const CAPACITY_DIMENSION: &str = "capacity:sustained_coherence:v1";

/// The `capacity:` FAMILY prefix, derived from [`CAPACITY_DIMENSION`] rather
/// than written a second time — a hand-mirrored literal compiles and skews the
/// wire (`envelope_vocabulary_single_source`). The read route
/// (`GET /v1/my-data/capacity`, CIRISServer#580) filters on this, so the
/// emitter and the reader cannot disagree about what "capacity" means.
#[must_use]
pub fn capacity_family_prefix() -> String {
    CAPACITY_DIMENSION
        .split_once(':')
        .map(|(family, _)| format!("{family}:"))
        .unwrap_or_else(|| CAPACITY_DIMENSION.to_owned())
}

/// Periodic-scorer configuration. Cadence + window + gates are sourced from the
/// resolved `config:*` snapshot ([`crate::config_reconcile::ResolvedConfig`]) —
/// HOT: the scorer re-reads the live snapshot each cycle, so a `POST /v1/config`
/// retunes the next pass with no restart. See [`ScorerConfig::from_resolved`].
#[derive(Debug, Clone)]
pub struct ScorerConfig {
    /// How often the scorer runs.
    pub cadence: Duration,
    /// Max trace summaries pulled per agent per pass (the N_eff window cap —
    /// the `--n` cap in measure_n_eff.py).
    pub window: i64,
    /// LC-AV-18 sample-size gate, in surviving feature ROWS. Below it the
    /// window is Indeterminate and nothing is emitted (CIRISServer#757).
    pub sample_size_gate: u32,
    /// Saturation point — `n_eff >= target_n_eff` → capacity 1.0. A RATCHET
    /// calibration parameter.
    pub target_n_eff: f64,
    /// Fewest features a scored window must cover (`n_eff` cannot exceed it).
    pub min_feature_dim: u32,
    /// The rank floor the band starts from.
    pub n_eff_floor: f64,
    /// An agent with a trace admitted within this many days is ACTIVE and is
    /// scored this pass, on its own window (CIRISServer#758).
    pub active_lookback_days: i64,
    /// The crc-v1e window's length (CIRISServer#931, spec rules 7 and 14).
    /// `None` until RATCHET pre-registers one: no number is fixed, and without
    /// one a schema-4 window is not computed.
    pub crc_v1e_window: Option<Duration>,
}

/// The scoring knobs as one comparable value: when it changes, the next tick
/// must run even though the corpus has not moved (Codex on #758 — the
/// watermark short-circuit otherwise holds a threshold change until a trace
/// arrives or the hourly refresh).
#[must_use]
pub fn scoring_knobs(cfg: &ScorerConfig) -> (i64, u32, u64, u32, u64, i64) {
    (
        cfg.window,
        cfg.sample_size_gate,
        cfg.target_n_eff.to_bits(),
        cfg.min_feature_dim,
        cfg.n_eff_floor.to_bits(),
        cfg.active_lookback_days,
    )
}

impl ScorerConfig {
    /// The thresholds [`scoring::assess_capacity`] applies.
    #[must_use]
    pub fn gates(&self) -> scoring::CapacityGates {
        scoring::CapacityGates {
            sample_gate_rows: self.sample_size_gate,
            min_feature_dim: self.min_feature_dim,
            n_eff_floor: self.n_eff_floor,
            target_n_eff: self.target_n_eff,
        }
    }
}

impl Default for ScorerConfig {
    fn default() -> Self {
        ScorerConfig {
            // ONE source for this number. This used to be a second literal
            // (3600) beside `config_reconcile::DEFAULT_SCORER_CADENCE_SECS` —
            // two copies of one default, maintained separately, which is the
            // class that shipped ["capacity:"] against a harness passing
            // ["trace:","capacity:"] and cost a week. Reference it.
            cadence: Duration::from_secs(crate::config_reconcile::DEFAULT_SCORER_CADENCE_SECS),
            // ONE source for each threshold, as for the cadence above: the
            // baked `config:scorer.*` defaults (RATCHET's values, #757).
            window: crate::config_reconcile::DEFAULT_SCORER_WINDOW,
            sample_size_gate: crate::config_reconcile::DEFAULT_SCORER_SAMPLE_GATE,
            target_n_eff: crate::config_reconcile::DEFAULT_SCORER_TARGET_N_EFF,
            min_feature_dim: crate::config_reconcile::DEFAULT_SCORER_MIN_FEATURE_DIM,
            n_eff_floor: crate::config_reconcile::DEFAULT_SCORER_N_EFF_FLOOR,
            active_lookback_days: crate::config_reconcile::DEFAULT_SCORER_ACTIVE_LOOKBACK_DAYS,
            crc_v1e_window: None,
        }
    }
}

impl ScorerConfig {
    /// Project the resolved `config:*` snapshot onto a [`ScorerConfig`] — the
    /// Server 0.5 Phase 2 source of the scorer knobs (the `CIRIS_SERVER_SCORER_*`
    /// env reads are deleted). The snapshot already validated each value against
    /// its baked default during [`crate::config_reconcile::resolve`].
    pub fn from_resolved(r: &crate::config_reconcile::ResolvedConfig) -> Self {
        let mut cfg = ScorerConfig {
            cadence: r.scorer_cadence(),
            window: r.scorer_window,
            sample_size_gate: r.scorer_sample_gate,
            target_n_eff: r.scorer_target_n_eff,
            min_feature_dim: r.scorer_min_feature_dim,
            n_eff_floor: r.scorer_n_eff_floor,
            active_lookback_days: r.scorer_active_lookback_days,
            crc_v1e_window: r.scorer_crc_v1e_window_secs.map(Duration::from_secs),
        };
        // TEST-ANCHOR-FENCED knob overrides (mesh-repro traceflow E2E,
        // CIRISServer#315 / CIRISAgent#924): a harness canonical has no owner
        // session to PUT config knobs, and the E2E must not wait out the
        // 3600s production cadence. Honored ONLY under CIRIS_TESTING_MODE —
        // the same fence as the announce-cadence override in compose.rs; a
        // production node never reads these.
        if std::env::var("CIRIS_TESTING_MODE").as_deref() == Ok("true") {
            if let Some(secs) = std::env::var("CIRIS_TEST_SCORER_CADENCE_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
            {
                cfg.cadence = std::time::Duration::from_secs(secs.max(1));
            }
            if let Some(gate) = std::env::var("CIRIS_TEST_SCORER_SAMPLE_GATE")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
            {
                cfg.sample_size_gate = gate;
            }
        }
        cfg
    }
}

/// Spawn the periodic capacity scorer onto the current Tokio runtime. Returns
/// the join handle; the task runs until the runtime drops it (the node's
/// lifetime). The first pass runs after one `cadence` tick (lets the corpus
/// accumulate traces post-boot).
///
/// **HOT config (Server 0.5 Phase 2):** `config_rx` is the live resolved-config
/// snapshot. Each cycle reads `*config_rx.borrow()` for the current
/// [`ScorerConfig`], so a `POST /v1/config` that retunes `scorer.*` applies on the
/// next pass with NO restart. The sleep period itself tracks the live
/// `scorer.cadence_secs`: we recompute the interval whenever the cadence changes.
/// How long an UNCHANGED corpus may keep the scorer from running a pass.
///
/// On the canonical a pass took 30–43 s of wall time every 60 s while authoring
/// nothing — the corpus had not moved, and the node spent most of a vCPU
/// re-deriving scores that already stood (CIRISServer#553: 64% of two cores
/// busy on an idle node). A pass whose inputs have not changed since the last
/// one produces the same answer; the tick now reads the corpus watermark
/// (`MAX(trace_events.ts)` + `COUNT(*)`, one cheap aggregate) and skips the
/// pass while it is unchanged. Not forever: a standing score is re-emitted
/// before its coalescing bucket ages out (see `bucket_width`), so an idle node
/// still runs a full pass at least this often. One hour against a 24 h bucket
/// floor leaves a wide margin.
pub const IDLE_REFRESH: std::time::Duration = std::time::Duration::from_secs(3600);

/// Bound on the active-agent enumeration (phase 1 of [`run_pass`]): pages of
/// `scorer.window` rows walked by cursor over the lookback. 200 × 500 = 100,000
/// traces; the canonical's whole corpus is ~9,000. Hitting it is WARNed.
const MAX_ENUMERATION_PAGES: usize = 200;

/// The corpus watermark a tick compares against the previous pass's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusWatermark {
    pub last_admitted_at: Option<chrono::DateTime<chrono::Utc>>,
    pub rows: u64,
}

/// Why a tick ran, or did not run, the pass. Named so the log line and a test
/// can say which — an idle node that never scores and a node whose scorer
/// died look identical from outside otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickDecision {
    /// First pass, or the watermark could not be read: run.
    RunNoBaseline,
    /// The corpus moved since the last pass: run.
    RunCorpusChanged,
    /// Unchanged, but the last pass is older than [`IDLE_REFRESH`]: run, so
    /// standing scores are refreshed before they age out.
    RunIdleRefresh,
    /// Unchanged and recently scored: skip.
    Skip,
}

/// Pure: decide from the previous watermark, the current one, and the time
/// since the last pass. `None` for `current` means the watermark read failed —
/// never a reason to skip.
#[must_use]
pub fn tick_decision(
    previous: Option<CorpusWatermark>,
    current: Option<CorpusWatermark>,
    since_last_pass: std::time::Duration,
) -> TickDecision {
    match (previous, current) {
        (None, _) | (_, None) => TickDecision::RunNoBaseline,
        (Some(p), Some(c)) if p != c => TickDecision::RunCorpusChanged,
        _ if since_last_pass >= IDLE_REFRESH => TickDecision::RunIdleRefresh,
        _ => TickDecision::Skip,
    }
}

/// Read the watermark through the same aggregate the trace-plane watch and the
/// operator surface read, so "did the corpus move" has one definition.
async fn corpus_watermark(engine: &Engine) -> Option<CorpusWatermark> {
    engine.storage_summary().await.ok().map(|s| CorpusWatermark {
        last_admitted_at: s.trace_events.newest_admitted_at,
        rows: s.trace_events.rows,
    })
}

pub fn spawn(
    engine: Arc<Engine>,
    mut config_rx: watch::Receiver<crate::config_reconcile::ResolvedConfig>,
) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("scorer", async move {
        // ONE identity (#312/#315): the producer named INSIDE the capacity
        // envelope must be the same identity `emit_attestation_self` stamps as
        // the attester — the ENGINE signer's derived key, never a config alias
        // (in the embedded fold they differ, and an alias here would make the
        // envelope's producer disagree with the row's own attester).
        let node_key_id = match engine.local_derived_key_id().await {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "capacity scorer: cannot resolve the node identity — scorer NOT running"
                );
                return;
            }
        };
        // ── RUNTIME-TOPOLOGY PROBE (#315 field diagnosis) ────────────────────
        // On-device the tick loop never fired while the config-watch branch
        // stayed alive — the signature of a task whose TIMER wakeups are dead
        // (future deadlines need a driven time driver; watch wakeups and
        // already-elapsed deadlines do not). Make the topology and timer
        // health OBVIOUS in one glance: name the thread + runtime flavor this
        // task actually landed on, then prove (or disprove) its timer with a
        // 2s heartbeat BEFORE entering the loop. If the spawn line appears but
        // the heartbeat never does, this task's runtime cannot deliver future
        // timer deadlines — case closed, no theorizing.
        let flavor = format!("{:?}", tokio::runtime::Handle::current().runtime_flavor());
        tracing::info!(
            thread = %std::thread::current().name().unwrap_or("<unnamed>"),
            thread_id = ?std::thread::current().id(),
            runtime_flavor = %flavor,
            "capacity scorer task STARTED — timer heartbeat (2s) next; if no \
             heartbeat line follows, THIS runtime's time driver is not delivering"
        );
        let hb = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        tracing::info!(
            elapsed_ms = hb.elapsed().as_millis() as u64,
            "capacity scorer timer heartbeat OK — time driver delivers on this \
             runtime; tick loop is live"
        );
        // Track the cadence so we can rebuild the interval when it changes HOT.
        let mut cadence = ScorerConfig::from_resolved(&config_rx.borrow()).cadence;
        // Phased (see `loop_cadence`, CIRISServer#575): every periodic loop used
        // to start on the same instant at boot and re-collide at every common
        // multiple, and a collision stalls the node's own read API.
        let mut schedule = crate::loop_cadence::Cadence::new("scorer", cadence);
        // The first immediate tick fires at once; skip it so we don't score an
        // empty just-booted corpus — then push the next deadline a full cadence
        // out, because consuming the immediate tick is not by itself a delay on
        // a grid schedule (see the same note in `retention_loop`; Codex,
        // PR #576).
        schedule.tick().await;
        schedule.reset();
        // The idle short-circuit's memory: the watermark the last pass ran
        // against, and when it ran (CIRISServer#553).
        let mut last_watermark: Option<CorpusWatermark> = None;
        let mut last_pass_at = std::time::Instant::now();
        let mut knobs = scoring_knobs(&ScorerConfig::from_resolved(&config_rx.borrow()));
        loop {
            // CIRISServer#315 ask 2: select on the CONFIG WATCH as well as the
            // tick, so a hot knob write re-arms the timer IMMEDIATELY instead of
            // waiting out an in-flight full-cadence sleep (under the 3600s
            // default, a mobile session ended long before a knob change was even
            // noticed).
            tokio::select! {
                _ = schedule.tick() => {
                    if crate::disk_watch::level() >= crate::disk_watch::Level::Low {
                        tracing::info!("capacity scorer pass SKIPPED — storage space is low");
                        continue;
                    }
                    // Every tick is AUDIBLE (#315: never a silent zero) — this
                    // line firing at the configured cadence is the proof the
                    // timer path works end-to-end on this deployment.
                    tracing::info!(
                        cadence_secs = cadence.as_secs(),
                        "capacity scorer TICK — running pass"
                    );
                    // Read the LIVE snapshot per cycle — cadence/window/gate/target.
                    let cfg = ScorerConfig::from_resolved(&config_rx.borrow());
                    if cfg.cadence != cadence {
                        cadence = cfg.cadence;
                        schedule.retune(cadence);
                        tracing::info!(
                            cadence_secs = cadence.as_secs(),
                            "capacity scorer cadence retuned from config:* (hot)"
                        );
                    }
                    if scoring_knobs(&cfg) != knobs {
                        knobs = scoring_knobs(&cfg);
                        last_watermark = None;
                        tracing::info!(
                            "capacity scorer thresholds changed from config:* — forcing a pass \
                             over the unchanged corpus"
                        );
                    }
                    let current = corpus_watermark(&engine).await;
                    let decision =
                        tick_decision(last_watermark, current, last_pass_at.elapsed());
                    if decision == TickDecision::Skip {
                        // AUDIBLE skip: the tick fired, the corpus had not moved,
                        // nothing was re-derived. A silent skip would read as a
                        // dead scorer from outside.
                        tracing::info!(
                            last_admitted_at = ?current.and_then(|w| w.last_admitted_at),
                            rows = current.map(|w| w.rows),
                            since_last_pass_s = last_pass_at.elapsed().as_secs(),
                            idle_refresh_s = IDLE_REFRESH.as_secs(),
                            "capacity scorer pass SKIPPED — corpus unchanged since the last pass"
                        );
                        continue;
                    }
                    let t0 = std::time::Instant::now();
                    let pass = run_pass(&engine, &node_key_id, &cfg).await;
                    // A pass's working set is freed at its end; hand it back
                    // now rather than at the next period, so the next peak
                    // does not stand on it (the 0.5.222 capped run).
                    crate::diag::trim_after("scorer pass");
                    match pass {
                        Ok(emitted) => {
                            last_watermark = current;
                            last_pass_at = std::time::Instant::now();
                            tracing::info!(
                                decision = ?decision,
                                emitted,
                                elapsed_ms = t0.elapsed().as_millis() as u64,
                                "capacity scorer pass done"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                elapsed_ms = t0.elapsed().as_millis() as u64,
                                "capacity scorer pass failed (will retry next cadence)"
                            );
                        }
                    }
                }
                changed = config_rx.changed() => {
                    if changed.is_err() {
                        // Config sender dropped — the serve stack is tearing down.
                        break;
                    }
                    let cfg = ScorerConfig::from_resolved(&config_rx.borrow());
                    if scoring_knobs(&cfg) != knobs {
                        // A threshold change is a reason to re-derive every
                        // score; drop the watermark so the next tick cannot
                        // take `Skip` on an unchanged corpus.
                        knobs = scoring_knobs(&cfg);
                        last_watermark = None;
                        tracing::info!(
                            "capacity scorer thresholds changed from config:* — the next tick \
                             re-scores the corpus"
                        );
                    }
                    if cfg.cadence != cadence {
                        cadence = cfg.cadence;
                        // `retune` re-anchors to NOW, so the next pass runs one
                        // (new) cadence from here — shortening 3600s -> 30s
                        // takes effect in 30s, not in the remainder of the old
                        // hour.
                        schedule.retune(cadence);
                        tracing::info!(
                            cadence_secs = cadence.as_secs(),
                            "capacity scorer cadence retuned from config:* (hot, mid-sleep re-arm)"
                        );
                    }
                }
            }
        }
    })
}

/// Run one full scoring pass over every agent with traces in the corpus.
/// Public so the integration test can drive a single deterministic pass without
/// waiting on the timer. Returns the number of `capacity:*` attestations emitted.
pub async fn run_pass(engine: &Engine, node_key_id: &str, cfg: &ScorerConfig) -> Result<usize> {
    let pass_started = std::time::Instant::now();
    // ── Phase 1: WHO IS ACTIVE (CIRISServer#758) ─────────────────────────────
    //
    // Every active agent is scored on its OWN window. This used to page ONE
    // unfiltered 500-row window and group it: each agent got its share of the
    // page, so with ~25 live agents nobody could reach the 20-row gate, and a
    // score was not recomputable (it depended on what everyone else emitted
    // that minute). CC 3.4.5 answers correctness by recomputability; "this
    // agent's latest `window` rows as of `asserted_at`" is.
    //
    // Persist's read surface still has no distinct-agent primitive, so the
    // active set is enumerated by paging the lookback by cursor (the
    // "sample-the-recent-corpus" stopgap the Lens gift package names), bounded
    // by MAX_ENUMERATION_PAGES. Through the ONE door (src/backend.rs): asking
    // for SQLite by name here once meant every pass on a postgres node
    // returned Err and no agent was ever scored.
    let now = chrono::Utc::now();
    let since = now - chrono::Duration::days(cfg.active_lookback_days.max(1));
    let mut active: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut cursor = None;
    let mut enumeration_pages = 0usize;
    let mut enumeration_rows = 0usize;
    loop {
        let page = crate::backend::list_trace_summaries(
            engine,
            // ADMITTED within the lookback: active from this node's point of
            // view, which is what a node's scorer can know; a backlog that
            // lands late is scored when it lands. Indexed on the canonical;
            // 30 days was 748 traces (two pages) for 122 agents.
            TraceFilter {
                admitted_window: Some(TimeWindow { since, until: now }),
                ..TraceFilter::default()
            },
            cursor.take(),
            cfg.window,
            CallerScope::Unauthenticated,
        )
        .await
        .map_err(|e| anyhow::anyhow!("enumerate active agents: {e}"))?;
        enumeration_pages += 1;
        enumeration_rows += page.items.len();
        for s in &page.items {
            active.insert(s.agent_id_hash.clone());
        }
        match page.next_cursor {
            Some(c) if enumeration_pages < MAX_ENUMERATION_PAGES => cursor = Some(c),
            Some(_) => {
                tracing::warn!(
                    enumeration_pages,
                    enumeration_rows,
                    lookback_days = cfg.active_lookback_days,
                    "capacity scorer: the active-agent enumeration hit its page bound — agents \
                     beyond it are not scored this pass; shorten scorer.active_lookback_days or \
                     raise scorer.window"
                );
                break;
            }
            None => break,
        }
    }

    // ── Phase 2: each active agent's OWN latest `window` rows ────────────────
    let mut by_agent: std::collections::BTreeMap<String, Vec<TraceSummary>> =
        std::collections::BTreeMap::new();
    for hash in active {
        let page = crate::backend::list_trace_summaries(
            engine,
            TraceFilter {
                agent_id_hash: Some(hash.clone()),
                ..TraceFilter::default()
            },
            None,
            cfg.window,
            CallerScope::Unauthenticated,
        )
        .await
        .map_err(|e| anyhow::anyhow!("list trace summaries for {hash}: {e}"))?;
        by_agent.insert(hash, page.items);
    }

    let n_summaries: usize = by_agent.values().map(Vec::len).sum();
    let n_agents = by_agent.len();
    tracing::info!(
        enumeration_pages,
        enumeration_rows,
        lookback_days = cfg.active_lookback_days,
        active_agents = n_agents,
        window_rows = n_summaries,
        read_ms = pass_started.elapsed().as_millis() as u64,
        "capacity scorer: active agents enumerated and read, one window each"
    );
    let mut empty_matrix_agents = 0usize;
    let mut unchanged_agents = 0usize;
    let mut not_consented_agents = 0usize;
    // CIRISServer#351 — counted SEPARATELY from `not_consented_agents`, and
    // deliberately absent from `accounted` below: an unreadable consent fold
    // must never help a zero-emission pass read as a healthy steady state.
    let mut consent_unreadable_agents = 0usize;
    // CIRISServer#374 — the same rule one plane over. A capacity-history read
    // that FAILED is not "nothing stands", so it may not help a zero-emission
    // pass read as a healthy steady state either.
    let mut standing_unreadable_agents = 0usize;
    let mut unregistered_agents = 0usize;
    // CIRISServer#757 — windows that carry no number yet. A legitimate state
    // (a thin corpus), so it counts toward `accounted` below. Split by WHY:
    // too few rows is the ordinary cold start; too few features that VARY on
    // every agent at once is a flat extractor, and must not read as calm.
    let mut indeterminate_agents = 0usize;
    let mut below_sample_gate_agents = 0usize;
    let mut below_coverage_agents = 0usize;
    // Rows authored this pass: crc-v1e evidence rows only. Nothing writes a
    // scored row (CC ruling S5).
    let mut emitted = 0usize;
    let mut not_stated_agents = 0usize;
    // #781 — the agent hosted IN this process. On an agent-hosted node the
    // engine signs as the actor, so the node's own agent's traces carry a key
    // this process wields; scoring it is self-attestation, which
    // `CapacityAttestation::new` refuses (CEG §7.5). Reaching that guard made
    // every pass on Eric's desktop end in an error. Excluded BY RULE, before
    // the work, and counted, not erred.
    let mut self_agents = 0usize;
    // 0.6: this node's own identity reference too (the `iss` it signs rows
    // as), which is the form a subject is named in.
    let own_iss = node_pen(engine).await.map(|p| p.iss).ok();
    let own_keys: Vec<&str> = [
        Some(node_key_id),
        crate::node_key::actor_identity(),
        own_iss.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    for (agent_id_hash, rows) in by_agent {
        let traces: Vec<&TraceSummary> = rows.iter().collect();
        // Attest ABOUT the agent's REGISTERED federation key_id (persist v20.1.0 /
        // CIRISPersist#498): `TraceSummary.agent_key_id` is the `signing_key_id`
        // resolved from `federation_keys` at verify time, so it is guaranteed to
        // satisfy `federation_attestations.attested_key_id`'s FK AND to differ
        // from the scorer's own key (anti-Goodhart). The AV-9 `agent_id_hash` was
        // NEVER an FK-resolvable identity — attesting about it FK-failed on every
        // real fold DB. When `agent_key_id` is absent (an unverified/legacy trace
        // with no resolvable emitter identity) we CANNOT attest — skip LOUDLY
        // rather than silently (no-silent-caps): a swallowed skip is exactly how
        // the whole plane read as green while emitting nothing.
        // 0.6 (persist 62.0.5): the subject is `agent_identity_ref`, the
        // verified `iss` of the statement the trace was admitted under. It
        // stays across a rotation. A locally kept trace (this node's own
        // agent) has none.
        let Some(attested_key_id) = traces.iter().find_map(|t| t.agent_identity_ref.clone()) else {
            unregistered_agents += 1;
            tracing::warn!(
                agent_id_hash = %agent_id_hash,
                n_traces = traces.len(),
                "capacity scorer: no registered agent_key_id on these traces (unverified/legacy \
                 emitter) — cannot attest capacity about an unregistered subject; skipping"
            );
            continue;
        };

        // 0.6: a capacity row's subject is an IDENTITY REFERENCE (the row's
        // `sub`). Persist 62's `agent_key_id` is the agent's own label for its
        // signing key ("ciris-agent-bootstrap-…"), not that reference, so it
        // can neither be the subject nor be compared with this node's `iss`
        // for the no-self-score rule. Until the summary carries the agent's
        // identity reference, such an agent is not scored: counted with the
        // unregistered, and said.
        if !ciris_verify_core::edition2::is_identity_ref(&attested_key_id) {
            unregistered_agents += 1;
            tracing::warn!(
                agent_key_id = %attested_key_id,
                n_traces = traces.len(),
                "capacity scorer: these traces name their agent by a key label, not an \
                 identity reference — no subject to attest about; skipping"
            );
            continue;
        }

        if own_keys.contains(&attested_key_id.as_str()) {
            self_agents += 1;
            tracing::debug!(
                agent = %attested_key_id,
                rule = "anti_goodhart_self",
                attester = %node_key_id,
                "capacity scorer: skipped — this agent is hosted by this node, and a node \
                 never scores itself (CEG §7.5 anti-Goodhart)"
            );
            continue;
        }
        // crc-v1e (CIRISServer#931): an agent whose latest rows are schema 4
        // is read by TIME, with the twelve columns, and states evidence and
        // no score. crc-v1's row count, gates and band are never applied.
        if traces.iter().any(|t| n_eff::V4Summary::of(t).is_some()) {
            match evidence_window(engine, &agent_id_hash, now, cfg, None).await {
                Ok(EvidenceWindow::NoLength) => {
                    tracing::warn!(
                        agent = %attested_key_id,
                        projection = n_eff::Projection::CrcV1e.as_str(),
                        "capacity scorer: schema-4 traces and no crc-v1e window length set — \
                         the window is not computed"
                    );
                }
                Ok(EvidenceWindow::Nothing { in_window, window_from }) => {
                    tracing::debug!(
                        agent = %attested_key_id,
                        in_window,
                        %window_from,
                        window_to = %now,
                        "capacity scorer: no selected schema-4 row in the window — nothing stated"
                    );
                }
                Ok(EvidenceWindow::Computed { evidence, window_from }) => {
                    match emit_evidence_row(
                        engine, node_key_id, &attested_key_id, &agent_id_hash, evidence,
                        window_from, now, cfg,
                    )
                    .await
                    {
                        Ok(EvidenceOutcome::Authored) => emitted += 1,
                        Ok(EvidenceOutcome::Standing) => unchanged_agents += 1,
                        Ok(EvidenceOutcome::NotConsented) => not_consented_agents += 1,
                        Ok(EvidenceOutcome::NotStated { why }) => {
                            not_stated_agents += 1;
                            tracing::warn!(
                                agent = %attested_key_id,
                                projection = n_eff::Projection::CrcV1e.as_str(),
                                why,
                                "capacity scorer: schema-4 evidence computed and not stated"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(agent = %attested_key_id, error = %format!("{e:#}"),
                                "capacity scorer: the crc-v1e evidence row was not authored");
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(agent = %attested_key_id, error = %e,
                        "capacity scorer: the crc-v1e window read failed");
                }
            }
            continue;
        }
        match score_and_emit(engine, node_key_id, &attested_key_id, &traces, cfg).await {
            Ok(ScoreOutcome::NotStated) => not_stated_agents += 1,
            Ok(ScoreOutcome::Indeterminate { why }) => {
                indeterminate_agents += 1;
                match why {
                    scoring::CapacityIndeterminate::BelowSampleGate { .. } => {
                        below_sample_gate_agents += 1;
                    }
                    scoring::CapacityIndeterminate::BelowFeatureCoverage { .. } => {
                        below_coverage_agents += 1;
                    }
                    scoring::CapacityIndeterminate::NoBand => {}
                }
                tracing::debug!(
                    agent = %attested_key_id,
                    ?why,
                    "capacity scorer: window is Indeterminate — no number, nothing authored \
                     (LC-AV-18, CIRISServer#757)"
                );
            }
            // Unchanged is the STEADY STATE on a healthy node, not a problem.
            // Counted separately so the pass line distinguishes "nothing to say"
            // from "nothing to say it with".
            // Declining to be scored is a permanent, legitimate choice. Count
            // it; do not alarm on it.
            Ok(ScoreOutcome::NotConsented { stance }) => {
                not_consented_agents += 1;
                tracing::debug!(
                    agent = %attested_key_id,
                    ?stance,
                    "capacity scorer: no live CC#46 `analyze` consent from this subject — \
                     skipping (an allowed choice, not a fault)"
                );
            }
            // The subject's answer could not be READ (CIRISServer#351). Not the
            // arm above: that one is the gate working. This one is the gate
            // blind, and CC 3.4.5 makes `capacity:*` the only family whose
            // admission turns on a consent read at all — so a failed read stops
            // the whole family. Per-agent at DEBUG (the 24,500-lines-a-day
            // lesson), aggregated into the pass line at WARN.
            Ok(ScoreOutcome::ConsentUnreadable { error }) => {
                consent_unreadable_agents += 1;
                tracing::debug!(
                    agent = %attested_key_id,
                    %error,
                    "capacity scorer: the CC#46 `analyze` consent fold FAILED TO READ for this \
                     subject — this is NOT a decline; see the pass line"
                );
            }
            // The capacity history could not be READ (CIRISServer#374). Not the
            // `Unchanged` arm below — that one is the coalescing working, this
            // one is the coalescing BLIND. Held out of `accounted` for the same
            // reason as the arm above: the pass authored nothing because it
            // could not tell whether it needed to, which is not a state this
            // node is allowed to sit in quietly.
            Ok(ScoreOutcome::StandingUnreadable { error }) => {
                standing_unreadable_agents += 1;
                tracing::debug!(
                    agent = %attested_key_id,
                    %error,
                    "capacity scorer: the standing-rows read FAILED for this subject — this is \
                     NOT \"nothing stands\"; nothing was authored because we cannot tell whether \
                     we already did; see the pass line"
                );
            }
            Ok(ScoreOutcome::Unchanged {
                standing_since,
                bucket_secs,
            }) => {
                unchanged_agents += 1;
                tracing::debug!(
                    agent = %attested_key_id,
                    %standing_since,
                    bucket_secs,
                    "capacity scorer: score unchanged and already standing — not re-authoring"
                );
            }
            Ok(ScoreOutcome::NoFeatureRows) => {
                // Scored-but-not-emitted: the agent had trace summaries but NO
                // usable feature rows (feature_matrix empty). Visible per-agent so
                // the window/feature-extraction semantics are never a silent zero.
                empty_matrix_agents += 1;
                // Under CIRIS_TESTING_MODE the per-agent skip is promoted to
                // INFO so harness E2Es (mesh-repro traceflow) see WHY an agent
                // was skipped without RUST_LOG=debug on the whole crate.
                if std::env::var("CIRIS_TESTING_MODE").as_deref() == Ok("true") {
                    tracing::info!(
                        agent = %attested_key_id,
                        n_traces = traces.len(),
                        "capacity scorer: agent scored zero usable feature rows (skipped) [testing-mode verbose]"
                    );
                } else {
                    tracing::debug!(
                        agent = %attested_key_id,
                        n_traces = traces.len(),
                        "capacity scorer: agent scored zero usable feature rows (skipped)"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    agent = %attested_key_id,
                    error = %e,
                    "capacity scoring failed for agent (skipping)",
                );
            }
        }
    }
    // The one line that decides the two field readings (CIRISServer#315):
    //   n_summaries=0            → no traces in the window the scorer reads.
    //   n_summaries>0, emitted=0 → traces present but every agent's feature
    //                              matrix was empty (window/feature semantics).
    //   emitted>0                → capacity rows authored → replication ships them.
    if emitted == 0 {
        // A ZERO MUST NAME ITS OWN CAUSE.
        //
        // The previous version reported `n_summaries=0` and left the reader to
        // guess which of three narrowings produced it. On the production
        // canonical that cost a night: 56 trace_events sat in the corpus, all
        // `cohort_scope=federation`, grouping cleanly into 4 trace_ids when the
        // scorer's own query was run by hand — and the scorer logged
        // `n_summaries=0` on every pass. Scope, projection and filter were each
        // excluded by measurement, one at a time, from the outside.
        //
        // So the zero path now probes the plane BELOW its own read and reports
        // the narrowing, turning "no traces in scope" from a conclusion into a
        // measurement. The three states are distinguishable at a glance:
        //
        //   raw_trace_events == 0            → nothing arrived. Delivery problem,
        //                                      upstream of the scorer entirely.
        //   raw > 0, n_summaries == 0        → THE READ IS NARROWING. Rows are in
        //                                      the corpus and the summary read
        //                                      cannot see them — scope gate,
        //                                      filter, or backend handle.
        //   n_summaries > 0, emitted == 0    → feature semantics (empty matrices,
        //                                      the sample gate, or CC#46 consent).
        //
        // This is the same inversion asked of the substrate in CIRISEdge#433 and
        // CIRISPersist#565: an absence is an event, and the instrument that
        // reports it must say which branch produced it.
        let raw_trace_events = crate::backend::list_trace_summaries(
            engine,
            TraceFilter::default(),
            None,
            cfg.window,
            CallerScope::Unauthenticated,
        )
        .await
        .map(|p| p.items.len())
        .unwrap_or(usize::MAX);
        let narrowing = if consent_unreadable_agents > 0 {
            // FIRST, ahead of every corpus narrowing below: the traces arrived
            // and were read fine; what failed is the CC#46 gate's own input.
            // Reporting this as "feature semantics" would send the reader to the
            // trace plane for a fault in the consent plane (CIRISServer#351).
            "THE CONSENT FOLD FAILED TO READ — this is NOT a subject declining. CC 3.4.5              makes `capacity:*` the one family gated on a consent read, so a failed read stops              the family. Check the federation directory backend handle, then                `resolve_scoped_consent` for the (attester, subject, `analyze`) triple"
        } else if standing_unreadable_agents > 0 {
            // Also ahead of the corpus narrowings, and for the same reason: the
            // traces arrived and were read fine. What failed is the read of what
            // this node has ALREADY said (CIRISServer#374).
            "THE STANDING-ROWS READ FAILED — this is NOT \"nothing stands\". The scorer suppresses              rather than author a row whose signed `asserted_at` would be derived from the read              that just failed. Check `list_attestations` (capacity:* about the subject) and              `revocations_for` on the attesting keys"
        } else if raw_trace_events == usize::MAX {
            "read FAILED — the summary read itself errored; the scorer cannot see the corpus"
        } else if raw_trace_events == 0 {
            "nothing arrived — the corpus has no traces this scorer can read (delivery, not scoring)"
        } else if n_summaries == 0 {
            "THE READ IS NARROWING — rows exist in the corpus but this pass saw none.              Compare the scope gate (Unauthenticated admits affiliations/species/biosphere/             federation), the filter, and whether this backend handle is the one replication              writes through"
        } else {
            "feature semantics — summaries present but no capacity authored (empty matrices,              the sample gate, or CC#46 analyze consent)"
        };
        // Coalescing changed what a zero MEANS, and this instrument predates it.
        //
        // Before 0.5.152 every pass authored a row, so `emitted == 0` could only
        // be a fault and the WARN above was right to shout. Now the steady state
        // on a perfectly healthy node is zero emissions — every score already
        // stands, asserted within its bucket, and there is nothing new to say.
        // Left alone this would WARN "feature semantics" once a minute forever,
        // and an operator would correctly learn to ignore it. An alarm that
        // fires on the happy path trains people to miss the real one.
        //
        // So account for the agents first: if every agent this pass is either
        // already-standing, feature-less, or unregistered, the zero is EXPLAINED
        // and it is not a fault.
        //
        // `consent_unreadable_agents` is NOT in this sum, and that omission is
        // the fix (CIRISServer#351). An outcome only accounts for a zero if it
        // is a state the system is legitimately allowed to be in; a consent fold
        // that cannot be read is not one, so it can never make a zero look
        // healthy. Before the split it did exactly that twice over — it counted
        // as `not_consented_agents`, which both entered this sum AND satisfies
        // the `|| not_consented_agents > 0` trigger, so a total failure of the
        // consent read logged INFO "steady state, not a fault" for every agent
        // in the corpus.
        //
        // `standing_unreadable_agents` is out of the sum for the identical
        // reason (CIRISServer#374), and its collapse was the same one aimed at
        // the OTHER trigger: an unreadable capacity-history read used to look
        // like "nothing stands", so the scorer re-authored — and once the row
        // landed, the next pass counted it as `unchanged_agents`, which is the
        // first of the two `|| ` triggers here. A blind coalescer therefore
        // wrote a row a minute AND reported itself as the steady state.
        let accounted = not_stated_agents
            + unchanged_agents
            + self_agents
            + not_consented_agents
            + empty_matrix_agents
            + unregistered_agents
            + indeterminate_agents;
        // Every agent that cleared the ROW gate failed COVERAGE: the features
        // are flat across the whole active set, which is an extractor or a
        // fixture fault, not a cold start. Said before the quiet branch below
        // can call it steady state.
        let reached_row_gate = n_agents
            .saturating_sub(unregistered_agents)
            .saturating_sub(empty_matrix_agents)
            .saturating_sub(below_sample_gate_agents);
        if below_coverage_agents > 0 && below_coverage_agents >= reached_row_gate {
            tracing::warn!(
                n_agents,
                below_coverage_agents,
                min_feature_dim = cfg.min_feature_dim,
                "capacity scorer: every agent past the row gate has fewer than min_feature_dim \
                 features that VARY — flat features across the corpus is an extractor fault, not \
                 a thin corpus"
            );
        }
        if consent_unreadable_agents > 0 {
            // Its own line, ahead of the generic zero WARN, because the MESSAGE
            // is what an operator reads: "the agents do not account for it" sends
            // them to the trace plane, and the trace plane is fine — the traces
            // arrived, the read saw them, and the CC#46 gate's own input is what
            // went missing. The `narrowing` field says the same thing; a fact
            // that only exists in a structured field is a fact most readers of a
            // log line do not have.
            tracing::warn!(
                n_summaries,
                n_agents,
                unchanged_agents,
                not_consented_agents,
                consent_unreadable_agents,
                standing_unreadable_agents,
                empty_matrix_agents,
                unregistered_agents,
                self_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                window = cfg.window,
                raw_trace_events,
                narrowing,
                "capacity scorer pass emitted ZERO because the history: CC#46 `analyze` consent fold \
                 FAILED TO READ — these subjects did NOT decline, their answer is unreadable, \
                 and capacity:* is the one family CC 3.4.5 gates on that read"
            );
        } else if standing_unreadable_agents > 0 {
            // Its own line, ahead of the quiet branch, for the CIRISServer#351
            // reason applied to CIRISServer#374's plane: the generic zero WARN
            // sends the reader to the trace plane, and the trace plane is fine.
            // What failed is the read of what this node has ALREADY said.
            tracing::warn!(
                n_summaries,
                n_agents,
                unchanged_agents,
                not_consented_agents,
                consent_unreadable_agents,
                standing_unreadable_agents,
                empty_matrix_agents,
                unregistered_agents,
                self_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                window = cfg.window,
                raw_trace_events,
                narrowing,
                "capacity scorer pass emitted ZERO because the STANDING-ROWS READ FAILED — this \
                 is NOT \"nothing stands\"; the scorer cannot tell whether it has already \
                 authored these scores, so it authored none"
            );
        } else if (unchanged_agents > 0
            || not_consented_agents > 0
            || indeterminate_agents > 0
            || self_agents > 0)
            && accounted >= n_agents
        {
            tracing::info!(
                n_summaries,
                n_agents,
                unchanged_agents,
                not_consented_agents,
                consent_unreadable_agents,
                standing_unreadable_agents,
                empty_matrix_agents,
                unregistered_agents,
                self_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                "capacity scorer pass authored nothing — every score already stands within its \
                 coalescing bucket, or the window is still Indeterminate (steady state, not a \
                 fault)"
            );
        } else if n_summaries == 0 && n_agents == 0 {
            // No agent has sent this node a trace in the window: there is
            // nothing to score, and that is the ordinary state of a node no
            // agent reports to yet.
            tracing::debug!(window = cfg.window, raw_trace_events, "capacity scorer pass: no traces in the window, nothing to score");
        } else {
            tracing::warn!(
                n_summaries,
                n_agents,
                unchanged_agents,
                not_consented_agents,
                consent_unreadable_agents,
                standing_unreadable_agents,
                empty_matrix_agents,
                unregistered_agents,
                self_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                indeterminate_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                below_sample_gate_agents,
                below_coverage_agents,
                window = cfg.window,
                raw_trace_events,
                sample_size_gate = cfg.sample_size_gate,
                narrowing,
                "capacity scorer pass emitted ZERO and the agents do not account for it — see \
                 `narrowing` for which plane stopped it"
            );
        }
    } else if consent_unreadable_agents > 0 {
        // A PARTIAL consent-fold failure is still a failure (CIRISServer#351).
        // `emitted > 0` says some subjects' answers were readable; it says
        // nothing about the ones whose were not, and folding those into the
        // "pass complete" INFO is how a gate degrades silently — the majority
        // path stays green while the gate goes blind for a subset.
        tracing::warn!(
            n_summaries,
            n_agents,
            emitted,
            unchanged_agents,
            not_consented_agents,
            consent_unreadable_agents,
            standing_unreadable_agents,
            unregistered_agents,
            self_agents,
            indeterminate_agents,
            below_sample_gate_agents,
            below_coverage_agents,
            "capacity scorer pass authored rows BUT the history: CC#46 `analyze` consent fold failed to \
             read for some subjects — those are NOT declines and were not scored"
        );
    } else if standing_unreadable_agents > 0 {
        // A PARTIAL standing-read failure is still a failure, same as above.
        // `emitted > 0` says the capacity history was readable for SOME
        // subjects; the ones it was not readable for were skipped, and folding
        // them into the "pass complete" INFO is how a coalescer goes blind for a
        // subset while the majority path stays green (CIRISServer#374).
        tracing::warn!(
            n_summaries,
            n_agents,
            emitted,
            unchanged_agents,
            not_consented_agents,
            consent_unreadable_agents,
            standing_unreadable_agents,
            unregistered_agents,
            self_agents,
            indeterminate_agents,
            below_sample_gate_agents,
            below_coverage_agents,
            "capacity scorer pass authored rows BUT the standing-rows read failed for some \
             subjects — that is NOT \"nothing stands\", and those subjects were not scored"
        );
    } else {
        tracing::info!(
            n_summaries,
            n_agents,
            emitted,
            unchanged_agents,
            not_consented_agents,
            consent_unreadable_agents,
            standing_unreadable_agents,
            unregistered_agents,
            self_agents,
            indeterminate_agents,
            below_sample_gate_agents,
            below_coverage_agents,
            "capacity scorer pass complete (capacity attestations authored → replication)"
        );
    }
    Ok(emitted)
}

// ── Re-assertion coalescing (CIRISPersist#519 item 2a-iii) ──────────────────

/// The base bucket the assertion instant is floored to — the **hourly floor**.
///
/// # Why a bucket at all
///
/// The scorer runs every [`config_reconcile::DEFAULT_SCORER_CADENCE_SECS`] (60s)
/// so a CHANGED score is visible within a minute. That is a detection property
/// and it is worth keeping. But 0.5.151 authored a new signed row on every pass:
/// 12 rows, 12 attestation_ids, 12 distinct content hashes in 12 minutes, all
/// asserting `score 0.0, sample_size 3` — identical measurements differing only
/// in `asserted_at`, which is inside the signed envelope. Against a 7-day
/// `valid_until` that is ~10,000 simultaneously-live rows per agent per
/// dimension, all saying the same thing.
///
/// Persist named the cure and we had not adopted it. `freshness.rs`:
///
/// > a producer SHOULD round `fresh_as_of` to a bucket boundary before emitting,
/// > so repeated touches within the same bucket dedupe on the wire (identical
/// > `fresh_as_of` ⇒ identical signed envelope ⇒ identical content hash)
///
/// Flooring the instant makes repeated identical measurements produce
/// byte-identical envelopes, which is what makes them recognisable as the same
/// assertion rather than a stream of new ones.
const SCORE_COALESCE_BASE: i64 = 3600;

/// The widest the bucket may attenuate to for a score that will not move.
///
/// Bounded by the validity window, not by taste: at 24h against a 7-day
/// `valid_until` a live score is re-asserted seven times before it could expire.
/// A bucket approaching the window would let a still-true score age out silently,
/// and "stopped being true" and "stopped being measured" would become the same
/// observation — the confirmed-vs-unverified ambiguity this codebase keeps
/// paying for.
const SCORE_COALESCE_MAX: i64 = 86_400;

/// Attenuate the bucket by how long this exact score has already held.
///
/// Stateless BY CONSTRUCTION — derived from the stored rows, never from a cache.
/// A process restart, a replica, and a backfill all compute the same width from
/// the same corpus, so there is no local state to diverge from the graph. (A
/// cached "last emitted" would be a second source of truth for a question the
/// rows already answer.)
///
/// Widening is safe in the direction it moves: `merge_floor` is a monotonic max,
/// so a coarser floor can never roll an assertion backwards.
fn coalesce_bucket(unchanged_for: chrono::Duration) -> chrono::Duration {
    let secs = match unchanged_for.num_hours() {
        h if h >= 24 => SCORE_COALESCE_MAX,
        h if h >= 6 => 6 * SCORE_COALESCE_BASE,
        _ => SCORE_COALESCE_BASE,
    };
    chrono::Duration::seconds(secs)
}

/// Page size for the capacity-plane read. Bounds the scan; the working set for
/// one subject's capacity history is far smaller.
// Read only by the scored-row write, which CC ruling S5 removed.
#[allow(dead_code)]
const CAPACITY_READ_LIMIT: i64 = 512;

/// This subject's live `capacity:*` rows, filtered IN THE QUERY.
///
/// # Why (CIRISServer#343)
///
/// `standing_assertion` and `unchanged_for` were each doing
/// `list_attestations_for(subject)` — every attestation about that subject —
/// and then filtering by dimension in Rust. Two full scans per agent per
/// 60-second pass. On a canonical with twenty agents that is forty scans a
/// minute, growing with every row anyone ever writes about anyone.
///
/// I added both of those helpers one cut before writing this, while fixing a
/// different unbounded-growth defect. The measured instance was elsewhere
/// (`graph_config`, 9,824 rows scanned fifteen times to read twelve values,
/// a 152-second boot phase) — but the shape was the same, and the reason it
/// went unnoticed in review is that `list_attestations_for(x)` reads as a
/// narrow query. It is not; the narrowing is the caller's `.filter()`.
///
/// # `revoked_after` (CIRISServer#355 / CIRISPersist#570 ask 4)
///
/// A row whose attester's statements are revoked from an instant covering it
/// does not count as live here, and the reason is a live attack rather than
/// tidiness. Everything downstream of this read is a SUPPRESSION decision: if
/// the corpus already carries this score in this bucket, the scorer authors
/// nothing ([`ScoreOutcome::Unchanged`]), and [`unchanged_for`] widens the
/// coalescing bucket the longer the score has apparently held. So a single
/// forged `capacity:*` row from a compromised key can silence honest scoring
/// of that subject for a day — no error, no warning, a perfectly healthy-
/// looking "unchanged". Honouring the bound is what makes the forged row stop
/// counting while the key's pre-compromise measurements keep doing so.
///
/// A revocation read that fails must never return the rows unfiltered — that
/// is the direction the attack above needs. It returns `Err`, which suppresses;
/// see [`StandingRows`] for why suppressing is safe on BOTH axes and an empty
/// set was safe on only one.
///
/// `Err` carries the backend's own message and means **the read failed**. It is
/// deliberately outside [`StandingRows`] rather than a fourth variant of it, for
/// the reason spelled out on that type.
async fn live_capacity_rows(
    engine: &Engine,
    attested_key_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<StandingRows, String> {
    // 0.6: persist 62's indexed read by subject (`ask::scoring`), in place of
    // 0.5's `list_attestations` filter. Same three liveness filters: this
    // dimension, not expired, and not retracted (a held `withdraws` or
    // `recants` row by the row's own signer naming it).
    let dir = engine.federation_directory();
    let all = ciris_persist::ask::scoring::capacity_rows_about(dir.as_ref(), attested_key_id)
        .await
        .map_err(|e| format!("capacity_rows_about: {e}"))?;
    let read = all.len();
    let now_ms = now.timestamp_millis();
    let rows: Vec<StandingRow> = all
        .into_iter()
        .filter(|r| r.dimension == CAPACITY_DIMENSION)
        .filter(|r| {
            r.expires_at_ms
                .is_none_or(|exp| i64::try_from(exp).unwrap_or(i64::MAX) > now_ms)
        })
        .filter(|r| {
            !r.named_by.iter().any(|n| {
                n.signer == r.attester && (n.row_type == "withdraws" || n.row_type == "recants")
            })
        })
        .filter_map(|r| {
            Some(StandingRow {
                attester: r.attester,
                weight: r.score,
                asserted_at: chrono::DateTime::from_timestamp_millis(r.asserted_at_ms)?,
            })
        })
        .collect();

    let attesters: Vec<String> = rows.iter().map(|r| r.attester.clone()).collect();
    let held = match key_standing::HeldRevocations::for_keys(engine, attesters).await {
        Ok(held) => held,
        Err(e) => return Err(format!("revocations_for(attesters): {e}")),
    };
    let live: Vec<StandingRow> = if held.is_empty() {
        rows
    } else {
        rows.into_iter()
            .filter(|a| {
                let fold = held.fold(&a.attester, a.asserted_at, now);
                if fold.standing.is_suspect() {
                    tracing::warn!(
                        path = "scorer",
                        attester = %a.attester,
                        asserted_at = %a.asserted_at,
                        "capacity row not counted: its signer's key is revoked from an instant \
                         covering it"
                    );
                    return false;
                }
                true
            })
            .collect()
    };

    Ok(if !live.is_empty() {
        StandingRows::Standing(live)
    } else if read == 0 {
        StandingRows::NeverScored
    } else {
        StandingRows::NoneStanding { read }
    })
}

/// One live capacity row, as the suppression decisions read it.
#[derive(Debug, Clone, PartialEq)]
struct StandingRow {
    /// The scorer that signed it (an identity reference).
    attester: String,
    /// The score it states; `None` on an evidence row.
    weight: Option<f64>,
    /// Its signed instant.
    asserted_at: chrono::DateTime<chrono::Utc>,
}

/// What the standing-rows read actually returned — **the three zeroes kept
/// apart** (CIRISServer#374).
///
/// This was `Vec<Attestation>`, and every failure inside
/// [`live_capacity_rows`] returned `Vec::new()`. So "the standing-rows read
/// FAILED" was reported to both callers as "nothing stands", which is the same
/// swallow CIRISServer#351 fixed one function down in this module: a failed
/// read wearing the costume of a real answer.
///
/// # Why an empty vec was not harmless
///
/// Both callers turn this read into a WRITE decision, and both degrade in the
/// same direction:
///
/// - [`standing_assertion`] reads "nothing stands", so the scorer re-authors a
///   row it may already have written — defeating the coalescing that took
///   production capacity rows from ~900/day to 21. Nothing downstream catches
///   it: `attestation_emit::assemble_and_put` stamps a fresh
///   `uuid::Uuid::new_v4()` on every emit, so persist has no content-level
///   dedupe and THIS suppression is the only thing standing between a failed
///   read and a new permanent row. Measured, not assumed: with the read broken
///   and the arm folded back to fail-open, the corpus went 1 → 2 rows on a pass
///   whose score had not moved at all.
/// - [`unchanged_for`] reads a zero-length run, so [`coalesce_bucket`] hands
///   back the BASE (hourly) bucket instead of the attenuated one. A score that
///   has held for a day is bucketed at 24h, so the fallback both narrows the
///   bucket — up to 24 authorings a day per subject rather than one — and puts
///   a DIFFERENT floored `asserted_at` inside the signed envelope than the row
///   already standing carries. The failure does not merely lose a suppression,
///   it re-creates the growth the suppression exists to stop.
///
/// # The zeroes
///
/// - [`Standing`](StandingRows::Standing) — rows stand. Never empty.
/// - [`NoneStanding`](StandingRows::NoneStanding) — the corpus holds
///   `capacity:*` rows about this subject and NONE of them are live: expired,
///   or their attester's statements revoked over them. A real, informative
///   zero — it is exactly what the CIRISServer#355 revocation filter is FOR.
/// - [`NeverScored`](StandingRows::NeverScored) — the corpus holds no
///   `capacity:*` row about this subject at all. A cold subject; the first pass
///   of every agent's life sees this.
///
/// `NoneStanding` and `NeverScored` both proceed to author, and deliberately:
/// they are the same DECISION reached from different facts, and collapsing them
/// would leave the log unable to say whether a re-emission followed a
/// revocation or a cold start. That is the distinction the previous shape
/// destroyed for all three at once.
///
/// # Why "unreadable" is NOT a variant here
///
/// It is the `Err` of [`live_capacity_rows`], because a failed read is not a
/// fourth kind of answer — it is the absence of one, and that is exactly the
/// distinction this type exists to hold. The module already answers this
/// question this way one gate up: `resolve_scoped_consent` returns
/// `Result<ConsentState, _>`, and `score_and_emit` splits it three ways with
/// the unreadable case in `Err`. Two shapes for one question is how the axes get
/// fused in the first place.
///
/// It is also the difference between a defect that is *detectable* and one that
/// is *unrepresentable*. An earlier draft of this fix made `Unreadable` a fourth
/// variant whose `rows()` returned `&[]`, with a doc comment claiming "the type
/// is what enforces it: a caller who ignores the arm cannot reach the rows
/// without saying so." That claim was false. Dropping the early return compiled
/// silently, `standing.rows()` handed back `&[]`, and the function walked
/// straight back into the original bug — a failed read reported as "nothing
/// stands" — with every test still green. With the failure in `Err`, there is no
/// `StandingRows` value to call `rows()` on until the error has been discharged,
/// so the silent form of that regression no longer compiles.
#[derive(Debug)]
enum StandingRows {
    /// Live `capacity:*` rows about this subject. Non-empty by construction.
    Standing(Vec<StandingRow>),
    /// Rows exist about this subject; none are live. `read` is how many were
    /// seen before the liveness filters, so the log can say how many stopped.
    NoneStanding {
        #[allow(dead_code)]
        read: usize,
    },
    /// No `capacity:*` row about this subject exists at all.
    NeverScored,
}

impl StandingRows {
    /// The live rows, as a slice — empty for both real zeroes.
    ///
    /// Every value of this type is an answer, so an empty slice here always
    /// means "nothing stands" and never "we could not tell". That is a property
    /// of the type, not of the caller's discipline: see the note on the type
    /// about why the unreadable case is `Err` rather than a variant.
    fn rows(&self) -> &[StandingRow] {
        match self {
            Self::Standing(rows) => rows,
            _ => &[],
        }
    }

    #[allow(dead_code)]
    /// For [`NoneStanding`](StandingRows::NoneStanding) only: how many rows
    /// existed about this subject and STOPPED counting (expired, or their
    /// attester's statements revoked over them).
    ///
    /// `None` on every other arm rather than `0`. This number is a fact about
    /// that one zero; handing the other arms a count would put two questions
    /// ("how many rows are live?" / "how many rows stopped?") on one name, which
    /// is the class of defect this whole type exists to undo.
    fn stopped(&self) -> Option<usize> {
        match self {
            Self::NoneStanding { read } => Some(*read),
            _ => None,
        }
    }

    /// The one-word fact for a log line: which of the three answers this was.
    fn kind(&self) -> &'static str {
        match self {
            Self::Standing(_) => "standing",
            Self::NoneStanding { .. } => "none_standing",
            Self::NeverScored => "never_scored",
        }
    }
}

/// The already-standing assertion for `(subject, capacity dimension)`, if the
/// corpus already says exactly this.
///
/// Returns `Some(prev_asserted_at)` when a live row already carries this score
/// with an assertion instant at or after `bucket_start` — i.e. we have already
/// said this, in this bucket, and saying it again would add a signed row
/// carrying no new information.
///
/// Compares the row's OWN stored `asserted_at` and `weight` rather than
/// recomputing persist's canonical hash. Reproducing the canonicalization here
/// would be a second implementation of persist's content-addressing, and a
/// divergence would fail SILENTLY — the check would simply never match and the
/// duplication would return, green. The stored fields cannot drift from
/// themselves.
///
/// A PURE fold over rows the caller has already read and already decided about
/// (CIRISServer#374). It used to issue its own [`live_capacity_rows`] call, as
/// did [`unchanged_for`] — so one pass read the same subject's capacity history
/// twice, at two instants, and derived the coalescing bucket from one corpus and
/// the standing check from the other. Reading once removes both the second scan
/// and that skew, and it is what lets the ONE read failure be handled in ONE
/// place instead of being swallowed identically in two.
fn standing_assertion(
    rows: &[StandingRow],
    score: f64,
    bucket_start: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    rows.iter()
        // Same measurement: the band we would author, already authored.
        .filter(|a| a.weight.is_some_and(|w| (w - score).abs() < f64::EPSILON))
        .map(|a| a.asserted_at)
        .filter(|t| *t >= bucket_start)
        .max()
}

/// How long this score has held unbroken, for [`coalesce_bucket`].
///
/// The span from the OLDEST live row still carrying this score to now. A score
/// that just changed has no such run and gets the base bucket, so a moving score
/// is never coarsened — attenuation only ever slows down the restatement of
/// something that is not moving.
///
/// Pure, for the reasons on [`standing_assertion`]. Note what the zero return
/// means here and why it must never be reachable from a failed read: zero run
/// ⇒ base bucket ⇒ a floored `asserted_at` that differs from the standing row's
/// ⇒ a different content hash ⇒ a genuinely new signed row. "I could not read
/// the history" and "the score just changed" produce the same number and
/// opposite truths.
fn unchanged_for(
    rows: &[StandingRow],
    score: f64,
    now: chrono::DateTime<chrono::Utc>,
) -> chrono::Duration {
    rows.iter()
        .filter(|a| a.weight.is_some_and(|w| (w - score).abs() < f64::EPSILON))
        .map(|a| a.asserted_at)
        .min()
        .map(|oldest| now - oldest)
        .unwrap_or_else(chrono::Duration::zero)
}

/// How long a capacity assertion stays live once made.
const SCORE_VALIDITY_DAYS: i64 = 7;

/// The `(asserted_at, valid_until)` pair one emission should carry.
///
/// Extracted so the CALL SITE is testable, not just persist's pure function
/// underneath it. The first version of these tests asserted that
/// `coalesce_touch_ts` floors — which was never in doubt — and a mutation adding
/// `+ bucket` at the call site sailed through every one of them. A test that
/// exercises the dependency instead of the code under test is the same shape as
/// a harness supplying the value production defaults.
///
/// Both instants derive from the COALESCED one. Deriving `valid_until` from raw
/// `now` would leave it varying every pass, the envelope would differ anyway,
/// and the coalescing would be real and entirely ineffective.
fn coalesced_assertion(
    now: chrono::DateTime<chrono::Utc>,
    bucket: chrono::Duration,
) -> (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) {
    let asserted_at = ciris_persist::federation::freshness::coalesce_touch_ts(now, bucket);
    (
        asserted_at,
        asserted_at + chrono::Duration::days(SCORE_VALIDITY_DAYS),
    )
}

/// What one agent's scoring pass actually did.
///
/// This was a `bool`, and coalescing gave the `false` arm a SECOND meaning:
/// "no usable feature rows" and "unchanged, deliberately not re-authored" are
/// opposite conditions — one is a gap in the data, the other is the system
/// working — and they were about to share a return value, a counter, and a log
/// line reading "agent scored zero usable feature rows". On a healthy node with
/// stable scores that line would have been printed for every agent, every pass.
///
/// One name answering two questions is the defect class this codebase has paid
/// for repeatedly (`root` meaning both signing holder and trust root;
/// `carries_infra_serve` asking about one scope of four). Naming the outcomes
/// costs one enum.
#[derive(Debug)]
enum ScoreOutcome {
    /// The window was computed and nothing was authored: crc-v1 states no
    /// score (CC ruling S5; CC 2.1 requires a confidence no source defines).
    NotStated,
    /// The window carries no number (too few rows, too few features, or no
    /// band), so NOTHING was authored (CIRISServer#757, LC-AV-18). A legitimate
    /// steady state for a thin corpus, never an error.
    Indeterminate { why: scoring::CapacityIndeterminate },
    /// The agent had trace summaries but no usable feature rows — a real gap in
    /// the corpus, worth surfacing per-agent.
    NoFeatureRows,
    /// The subject has not granted this attester the `analyze` scope, so
    /// CIRISConstitution#46 forbids a `capacity:*` claim about them.
    ///
    /// A PERMANENT, LEGITIMATE state — declining to be scored is an allowed
    /// choice, not a fault — and therefore never an error. It was one: persist
    /// refused at `put_attestation` and the refusal surfaced as `Err`, so every
    /// unconsented agent produced a WARN on every pass. Measured on the
    /// production canonical: 17 of 20 agents, 51 WARN lines every three minutes,
    /// roughly 24,500 a day, none of them actionable. An alarm that fires on a
    /// legitimate steady state trains people to ignore the log.
    ///
    /// Carries the stance persist's fold actually returned, so the log can name
    /// WHICH refusal it was: a subject who never spoke (`Unspecified`), one who
    /// spoke and withdrew (`Revoked`), and one whose grant ran out (`Expired`)
    /// are three different facts, and only the middle one is someone changing
    /// their mind.
    NotConsented { stance: ConsentState },
    /// **The consent fold could not be READ** (CIRISServer#351).
    ///
    /// NOT [`ScoreOutcome::NotConsented`]. "The subject declined" and "we could
    /// not ask the subject" are opposite facts: the first is the gate working,
    /// the second is the gate's only input missing. CC 3.4.5 leaves `capacity:*`
    /// as the ONE family whose admission turns on a consent read — the ruling
    /// keeps this gate and gates nothing else on a subject's say-so — so a
    /// consent read that FAILS is that whole gate failing, not a quiet no.
    ///
    /// They shared an arm. `resolve_scoped_consent` returns
    /// `Result<ConsentState, _>` and the gate asked `!matches!(stance,
    /// Ok(Granted))`, folding every backend error into the one outcome this
    /// module declares must never alarm — while `not_consented_agents > 0` is
    /// itself one of the two conditions that promote a zero-emission pass to
    /// INFO *"steady state, not a fault"*. So a corpus-wide failure of the
    /// consent read reported, once a minute, that every agent had declined and
    /// all was well: `FSD/RCA_TRACE_PLANE_2026-07-31.md`'s shape landing on the
    /// one gate CC 3.4.5 kept.
    ///
    /// Deliberately NOT an `Err`: the per-agent `Err` arm WARNs once per agent
    /// per pass, which is the 24,500-lines-a-day failure the arm above records.
    /// This is counted, named in the pass line, and — the load-bearing half —
    /// excluded from the set of outcomes that can account for a zero.
    ConsentUnreadable { error: String },
    /// **The standing-rows read could not be READ** (CIRISServer#374).
    ///
    /// The same shape as [`ScoreOutcome::ConsentUnreadable`], one plane over:
    /// [`live_capacity_rows`] swallowed every backend failure into an empty
    /// `Vec`, so "I could not read what already stands" arrived at both callers
    /// as "nothing stands". See [`StandingRows`] for what that costs.
    ///
    /// # Why this SUPPRESSES the write rather than proceeding
    ///
    /// The instinct is that re-authoring is harmless — the row would be
    /// identical, and a capacity score is worth having. Both halves are wrong,
    /// and the second is the load-bearing one.
    ///
    /// 1. **"Identical" would not save us even if it were true.** Persist
    ///    stamps a fresh `uuid::Uuid::new_v4()` on every emit and does not
    ///    dedupe by content, so a re-authored row is a NEW permanent row no
    ///    matter how identical its envelope is. This suppression is the entire
    ///    mechanism. Measured against the real backend: fail-open on a broken
    ///    read took the corpus 1 → 2 on a pass whose score had not moved.
    ///    And it is not identical anyway — `asserted_at` is inside the signed
    ///    envelope, floored to a bucket derived from [`unchanged_for`], i.e.
    ///    from the read that just failed; with no history the bucket falls back
    ///    to the hourly base, so a score that has held for a day gets a
    ///    different floored instant than the row already standing.
    /// 2. **The content is derived from the failed read.** Not just the
    ///    decision to write — the value of a signed field. Authoring here mints
    ///    a permanent, replicating, hybrid-signed row whose own `asserted_at`
    ///    is a fallback for data we did not have. That is CIRISPersist#541's
    ///    shape (a row corrupt BY CONSTRUCTION because a field was rewritten
    ///    from something other than the truth it claims to carry).
    /// 3. **The cost is asymmetric and the recovery is cheap.** Suppressing
    ///    costs one cadence — 60 seconds — and the next pass re-measures from
    ///    the same trace window. Authoring costs a row that cannot be deleted,
    ///    only superseded, and that replicates to every consenting peer.
    /// 4. **Fail-open is safe on ONE axis; suppression is safe on BOTH.** The
    ///    fail-open reasoning in [`live_capacity_rows`]'s own doc comment is
    ///    correct on the axis it was written for: a forged row must not silence
    ///    honest scoring, so a revocation read that fails must not return rows
    ///    unfiltered. Suppression satisfies that too — NOT writing can never
    ///    admit a forged suppression, and the forged row keeps being refused on
    ///    the next readable pass. Only the write-amplification axis
    ///    distinguishes them, and on that axis fail-open is the defect. One
    ///    function's failure mode was answering two questions and had only ever
    ///    been checked against one.
    ///
    /// The liveness objection — a sustained read failure lets the standing
    /// score expire after `SCORE_VALIDITY_DAYS` — is real and is answered by
    /// the counter, not by the write: a `list_attestations` that fails for days
    /// has broken far more of this node than the scorer, and it now WARNs with
    /// its own `narrowing` line every pass instead of quietly authoring rows.
    StandingUnreadable { error: String },
    /// The score is unchanged and already stands, asserted within the current
    /// coalescing bucket. Nothing to say; saying it anyway would cost a
    /// permanent, replicated row carrying no new information.
    Unchanged {
        standing_since: chrono::DateTime<chrono::Utc>,
        bucket_secs: i64,
    },
}

/// Score one agent and emit its `capacity:sustained_coherence:v1` attestation.
/// See [`ScoreOutcome`] for what the arms mean — they are NOT interchangeable
/// "did not emit" cases.
async fn score_and_emit(
    engine: &Engine,
    node_key_id: &str,
    attested_key_id: &str,
    traces: &[&TraceSummary],
    cfg: &ScorerConfig,
) -> Result<ScoreOutcome> {
    // Build the feature matrix (rows = traces, cols = lens constraint dims).
    let matrix = n_eff::feature_matrix(traces);
    if matrix.is_empty() {
        return Ok(ScoreOutcome::NoFeatureRows);
    }

    // The row gate BEFORE the computation (measure_n_eff.py refuses fewer
    // than 20 rows; the port used to compute from any N ≥ 2).
    if matrix.len() < cfg.sample_size_gate as usize {
        return Ok(ScoreOutcome::Indeterminate {
            why: scoring::CapacityIndeterminate::BelowSampleGate {
                rows: matrix.len(),
                gate: cfg.sample_size_gate,
            },
        });
    }

    // Faithful N_eff port — participation ratio (measure_n_eff.py n_eff_pr).
    let derivation = n_eff::n_eff(&matrix);
    let n_eff_pr = derivation.n_eff_pr;

    // Rows, coverage, then the band above the rank floor (CIRISServer#757).
    let score = match scoring::assess_capacity(
        matrix.len(),
        derivation.feature_dim,
        n_eff_pr,
        &cfg.gates(),
    ) {
        scoring::CapacityAssessment::Score(s) => s,
        scoring::CapacityAssessment::Indeterminate(why) => {
            return Ok(ScoreOutcome::Indeterminate { why });
        }
    };

    // Anti-Goodhart: attesting (Node A) MUST differ from attested (the agent).
    // Self-attestation would be rejected here, never reaching put_attestation.
    let anti_goodhart = CapacityAttestation::new(node_key_id, attested_key_id)
        .context("capacity attestation violates CEG §7.5 anti-Goodhart")?;

    let now = chrono::Utc::now();

    // ── CIRISConstitution#46, asked BEFORE the work ─────────────────────────
    //
    // persist enforces this at put_attestation; asking first is not a second
    // implementation of the rule, it is the same canonical fold
    // (`resolve_scoped_consent`) consulted early. Two things follow: an
    // unconsented subject costs no hybrid signature, and — the reason this
    // exists — declining is reported as the ordinary state it is rather than as
    // a refused write.
    // THREE ZEROES, NOT ONE (CIRISServer#351). `resolve_scoped_consent` returns
    // `Result<ConsentState, _>`, so "did the subject permit this?" has three
    // possible answers and the gate must not fold two of them together:
    //   Ok(Granted)   → proceed.
    //   Ok(_ )        → the subject declined. Legitimate, permanent, never an
    //                   alarm — and the stance says WHICH decline it was.
    //   Err(_)        → the subject's answer is UNREADABLE. The gate has no
    //                   input; this is a fault, and it is the fault that used to
    //                   be indistinguishable from the line above.
    // Fail-closed is preserved in every arm — nothing is emitted unless the fold
    // returns `Granted`. What changes is what the instrument SAYS about the two
    // ways it can fail to.
    // Consent is by humans (CIRISServer#599): the subject's STEWARD — the owner
    // the subject's owner-binding names — is asked first; the subject itself is
    // the legacy fallback (grants authored by a machine key before 0.5.210). A
    // split-key home's AGENT key carries no owner-binding of its own today (the
    // binding names the node), so for those the steward hop needs the substrate
    // to link agent → host node → owner (CIRISPersist, filed with #599); until
    // then such an agent scores only on a legacy machine-authored grant.
    let stance =
        resolve_analyze_stance_via_steward(engine, node_key_id, attested_key_id, now).await;
    match stance.map(|c| c.stance) {
        Ok(ConsentState::Granted) => {}
        Ok(declined) => return Ok(ScoreOutcome::NotConsented { stance: declined }),
        Err(e) => {
            return Ok(ScoreOutcome::ConsentUnreadable {
                error: e.to_string(),
            })
        }
    };

    // ── What already stands, read ONCE (CIRISServer#374) ────────────────────
    //
    // Read AFTER the consent gate, deliberately: a subject who declined is a
    // decline whatever the corpus says, so asking the corpus first would let a
    // capacity-plane read failure be reported about a subject whose answer was
    // "no" — the same category error one plane over. It also means an
    // unconsented subject costs no capacity scan, matching the comment above.
    //
    // ONE read feeds BOTH derivations. They used to issue one each, so the
    // bucket came from one corpus and the standing check from another, and each
    // swallowed its own failure into an empty vec independently.
    //
    // Split exactly like the consent gate above, and for the same reason:
    //   Ok(rows) → a real answer about what stands (which of the three zeroes it
    //              was is a fact for the log, not for the decision).
    //   Err(_)   → NO answer. FAIL CLOSED. The argument is on
    //              `ScoreOutcome::StandingUnreadable`; the short form is that
    //              the row we would author carries an `asserted_at` derived from
    //              the read that just failed, so "author it anyway, it would be
    //              identical" is false precisely when it matters.
    let standing = match live_capacity_rows(engine, attested_key_id, now).await {
        Ok(standing) => standing,
        Err(error) => return Ok(ScoreOutcome::StandingUnreadable { error }),
    };

    // ── Coalesce the assertion instant (CIRISPersist#519 item 2a-iii) ────────
    //
    // FLOOR, never ceiling or round-to-nearest. Persist's `coalesce_touch_ts`
    // spells out why, and the reason inverts the usual instinct: this is a LOWER
    // bound, so rounding UP could assert an instant past the real `now()` and
    // trip the future-skew guard on a legitimate, just-unlucky emission.
    // Flooring can only make the assertion more conservative, never less true.
    // (An upper bound like `valid_until` would round the other way, for exactly
    // the same reason — same operation, opposite direction, because the bound
    // points the other way.)
    let bucket = coalesce_bucket(unchanged_for(standing.rows(), score, now));
    let (asserted_at, valid_until) = coalesced_assertion(now, bucket);
    // Derive validity from the COALESCED instant, not from raw `now`. Deriving
    // it from `now` would leave `valid_until` varying every pass and the envelope
    // would differ anyway — the coalescing would be real and completely
    // ineffective, which is the worst of both.

    // Already said this, in this bucket? Then there is nothing new to assert,
    // and a signed row carrying no new information is pure cost: it is permanent,
    // it replicates, and it dilutes the corpus a reader has to fold.
    if let Some(prev) = standing_assertion(standing.rows(), score, asserted_at) {
        tracing::debug!(
            attested = %attested_key_id,
            score,
            bucket_secs = bucket.num_seconds(),
            standing_since = %prev,
            "capacity unchanged within the coalescing bucket — not re-authoring"
        );
        return Ok(ScoreOutcome::Unchanged {
            standing_since: prev,
            bucket_secs: bucket.num_seconds(),
        });
    }

    // CC ruling S5 (rc23, CC 2.1 and 3.1.8.1): the eleven-column method
    // states NO score. `score` and `confidence` are both required on a scored
    // row and no source defines a confidence for crc-v1, so no scored row is
    // written under it. A trace that carries no `requester_kind` is not a
    // scoring row under either projection, so nothing is stated here at all.
    let _ = (valid_until, &anti_goodhart);
    tracing::debug!(
        attested = %attested_key_id,
        projection = n_eff::Projection::CrcV1.as_str(),
        n_eff_pr,
        samples = matrix.len(),
        dim = derivation.feature_dim,
        standing = standing.kind(),
        "capacity scorer: crc-v1 window computed and not stated (CC S5: crc-v1 states no score)"
    );
    Ok(ScoreOutcome::NotStated)
}

#[cfg(test)]
mod outcome_accounting_tests {
    /// **A legitimate steady state must never be an alarm.**
    ///
    /// Every arm of [`super::ScoreOutcome`] that names a state the system is
    /// ALLOWED to be in must be counted into the zero-path accounting, or the
    /// pass WARNs that "the agents do not account for" a zero it can perfectly
    /// well account for. The two arms that are not such a state —
    /// `ConsentUnreadable` and `StandingUnreadable` — are held out by
    /// [`an_unreadable_consent_fold_never_accounts_for_a_zero`] and
    /// [`an_unreadable_standing_read_never_accounts_for_a_zero`], which are the
    /// other half of this rule and not exceptions to it.
    ///
    /// Measured before this was fixed: 17 of 20 agents on the production
    /// canonical had not granted CC#46 `analyze` consent — a permanent, allowed
    /// choice — and each produced a WARN on every 60s pass. 51 lines every three
    /// minutes, ~24,500 a day, none actionable. The zero was fully explained the
    /// whole time; nothing was counting the explanation.
    ///
    /// This asserts the SOURCE, because the condition is a property of the
    /// accounting expression rather than of any value it produces.
    #[test]
    fn every_non_emitting_outcome_is_counted_into_the_accounting() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scorer.rs"),
        )
        .expect("readable");
        let code = src.split("#[cfg(test)]").next().expect("code");
        let accounted = code
            .split_once("let accounted =")
            .expect("the zero-path accounting must exist")
            .1
            .split(';')
            .next()
            .unwrap_or("");
        for counter in [
            "unchanged_agents",
            "not_consented_agents",
            "empty_matrix_agents",
            "unregistered_agents",
        ] {
            assert!(
                accounted.contains(counter),
                "`{counter}` is not in the zero-path accounting, so a pass explained entirely by \
                 it still WARNs. Every non-emitting outcome is a reason the zero is EXPLAINED; \
                 an alarm that fires on an explained zero is noise, and noise is how a real one \
                 gets missed.\naccounting: {accounted}"
            );
        }
    }

    /// **An unreadable consent fold never accounts for a zero** — the inverse
    /// of the rule above, and the CIRISServer#351 fix (CC 3.4.5).
    ///
    /// CC 3.4.5 ratifies consent-before-scoring for `capacity:*` and for nothing
    /// else: it is the ONE family whose admission turns on reading a subject's
    /// answer. So the answer being UNREADABLE is not one of the states this pass
    /// is allowed to sit in, and it must not be able to make a zero-emission
    /// pass read as healthy.
    ///
    /// Before the split it could, twice over. `Err(_)` from
    /// `resolve_scoped_consent` folded into `NotConsented`, which (a) entered
    /// `accounted` and (b) is itself one of the two triggers for the INFO
    /// *"steady state, not a fault"* line. A corpus-wide failure of the consent
    /// read therefore printed, once a minute, that every agent had declined and
    /// all was well — an instrument reporting its own blindness as the subjects'
    /// choice, which is the `FSD/RCA_TRACE_PLANE_2026-07-31.md` shape landing on
    /// the one gate the ruling kept.
    ///
    /// Source-asserted for the same reason as the test above: both conditions
    /// are properties of expressions, not of any value they produce.
    #[test]
    fn an_unreadable_consent_fold_never_accounts_for_a_zero() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scorer.rs"),
        )
        .expect("readable");
        let code = src.split("#[cfg(test)]").next().expect("code");
        let (_, after) = code
            .split_once("let accounted =")
            .expect("the zero-path accounting must exist");
        let accounted = after.split(';').next().unwrap_or("");
        assert!(
            !accounted.contains("consent_unreadable_agents"),
            "`consent_unreadable_agents` is in the zero-path accounting, so a pass whose \
             consent fold failed for EVERY agent counts as fully explained. \"The subject \
             declined\" and \"we could not read the subject's answer\" are opposite facts; \
             only the first accounts for a zero.\naccounting: {accounted}"
        );

        // …and it must be DECIDED BEFORE the quiet branch, not merely left out
        // of the sum: a single readable decline plus N unreadable folds would
        // otherwise still satisfy `unchanged || not_consented` and log INFO.
        // Everything between the accounting and the first `tracing::info!` is
        // the guard the quiet line sits behind.
        let before_the_quiet_line = after
            .split_once("tracing::info!")
            .map(|(guard, _)| guard)
            .unwrap_or("");
        assert!(
            before_the_quiet_line.contains("consent_unreadable_agents > 0"),
            "nothing between the zero-path accounting and the INFO \"steady state, not a \
             fault\" line tests `consent_unreadable_agents`, so one readable decline is enough \
             to let an otherwise-blind pass report itself healthy.\nguard: \
             {before_the_quiet_line}"
        );
    }

    /// **An unreadable standing-rows read never accounts for a zero**
    /// (CIRISServer#374) — the same rule as above, one plane over.
    ///
    /// `live_capacity_rows` swallowed every backend failure into `Vec::new()`,
    /// so "the capacity history could not be read" reached both of its callers
    /// as "nothing stands". That is not a state this node is allowed to sit in,
    /// and it is worse than it looks in the zero-path accounting: the swallow
    /// made the scorer AUTHOR a row (it could not see the one already there),
    /// and on the next pass that row counted as `unchanged_agents` — the first
    /// of the two triggers for the INFO *"steady state, not a fault"* line. A
    /// blind coalescer therefore wrote a permanent row a minute while reporting
    /// itself as the steady state, which is how ~900 rows/day happened.
    ///
    /// Source-asserted, like its two neighbours, because the condition is a
    /// property of an expression rather than of any value it produces.
    #[test]
    fn an_unreadable_standing_read_never_accounts_for_a_zero() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scorer.rs"),
        )
        .expect("readable");
        let code = src.split("#[cfg(test)]").next().expect("code");
        let (_, after) = code
            .split_once("let accounted =")
            .expect("the zero-path accounting must exist");
        let accounted = after.split(';').next().unwrap_or("");
        assert!(
            !accounted.contains("standing_unreadable_agents"),
            "`standing_unreadable_agents` is in the zero-path accounting, so a pass whose \
             capacity-history read failed for EVERY agent counts as fully explained. \"Nothing \
             stands\" and \"we could not read what stands\" are opposite facts; only the first \
             accounts for a zero.\naccounting: {accounted}"
        );

        // …and DECIDED BEFORE the quiet branch, not merely left out of the sum.
        let before_the_quiet_line = after
            .split_once("tracing::info!")
            .map(|(guard, _)| guard)
            .unwrap_or("");
        assert!(
            before_the_quiet_line.contains("standing_unreadable_agents > 0"),
            "nothing between the zero-path accounting and the INFO \"steady state, not a \
             fault\" line tests `standing_unreadable_agents`, so one genuinely-unchanged \
             subject is enough to let a pass with a blind coalescer report itself \
             healthy.\nguard: {before_the_quiet_line}"
        );
    }

    /// **The CC#46 consent gate is asked BEFORE the standing-rows read**
    /// (CIRISServer#374).
    ///
    /// A subject who declined is a decline whatever the corpus says. Asking the
    /// corpus first would report a capacity-plane read failure about a subject
    /// whose answer was "no" — the #351 category error, committed by the fix for
    /// it — and would make an unconsented subject pay for a scan the gate is
    /// about to render pointless.
    ///
    /// Source-asserted because the property IS a source ordering, and this is
    /// the form of that assertion which can fail: move the read above the gate
    /// and the two offsets swap. (`find` takes the first occurrence of each, so
    /// the earliest mention of either is what is compared.)
    ///
    /// # What used to be here, and why it is gone
    ///
    /// This test also asserted that `score_and_emit` "returns
    /// `StandingUnreadable` before reaching `emit_attestation_self`" — by
    /// checking that the *string* `ScoreOutcome::StandingUnreadable` occurred
    /// somewhere in the source ahead of the emit. **That assertion could not
    /// fail.** Mutation D — hang the early return off the wrong arm, so an
    /// unreadable read falls through and authors — leaves the string exactly
    /// where it was, and the gate stayed green over the restored bug.
    ///
    /// It is not replaced by a stricter source scan, because the property is not
    /// a source property. It has two better owners now:
    ///
    /// - the TYPE, which no longer admits the silent form of the regression at
    ///   all (see [`StandingRows`]); and
    /// - `an_unreadable_standing_read_is_not_nothing_standing` in
    ///   `tests/capacity_scorer.rs`, which breaks the read against a real
    ///   backend and counts the rows in the corpus — measuring the suppression
    ///   rather than looking for a name. Its own justification for being
    ///   source-asserted ("no return value distinguishes suppressed from would
    ///   have suppressed") was simply untrue: `run_pass` returns the emitted
    ///   count, and the corpus is countable.
    #[test]
    fn the_consent_gate_is_asked_before_the_standing_rows_read() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scorer.rs"),
        )
        .expect("readable");
        let code = src.split("#[cfg(test)]").next().expect("code");
        let body = code
            .split_once("async fn score_and_emit")
            .expect("score_and_emit must exist")
            .1;
        let consent_at = body
            .find("resolve_scoped_consent")
            .expect("the CC#46 gate must exist");
        let standing_at = body
            .find("live_capacity_rows")
            .expect("the standing-rows read must exist");
        assert!(
            consent_at < standing_at,
            "the standing-rows read runs BEFORE the CC#46 consent gate, so a subject who \
             declined can be reported as a capacity-plane read failure — and an unconsented \
             subject pays for a capacity scan the gate is about to make pointless"
        );
    }
}

#[cfg(test)]
mod coalescing_tests {
    use super::*;
    use ciris_persist::federation::freshness::coalesce_touch_ts;

    fn t(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(s).unwrap().into()
    }

    /// **Flooring, never ceiling** — the safety property, and the one whose
    /// reasoning inverts the instinct.
    ///
    /// `asserted_at` is a temporal LOWER bound. Rounding up (or to nearest)
    /// could push it past the real `now()` and trip the future-skew guard on a
    /// legitimate, just-unlucky emission. Flooring can only make the assertion
    /// more conservative, never less true. An upper bound like `valid_until`
    /// would round the OTHER way for the same reason.
    #[test]
    fn the_coalesced_instant_never_moves_into_the_future() {
        let bucket = chrono::Duration::seconds(SCORE_COALESCE_BASE);
        // Exercise the CALL SITE, not persist's pure function underneath it.
        for iso in [
            "2026-08-01T17:00:00Z",
            "2026-08-01T17:42:25Z",
            "2026-08-01T17:59:59Z",
        ] {
            let now = t(iso);
            let (asserted, valid_until) = coalesced_assertion(now, bucket);
            assert!(
                asserted <= now,
                "{iso}: the emit path asserts liveness at {asserted}, AFTER now. A lower bound \
                 may only ever understate; the future-skew guard refuses this."
            );
            assert_eq!(
                valid_until,
                asserted + chrono::Duration::days(SCORE_VALIDITY_DAYS),
                "{iso}: validity must derive from the COALESCED instant. Derived from raw now it \
                 varies every pass, the envelope differs anyway, and the coalescing does nothing."
            );
        }
        for iso in [
            "2026-08-01T17:00:00Z", // exactly on a boundary
            "2026-08-01T17:00:01Z", // just after
            "2026-08-01T17:59:59Z", // just before the next
            "2026-08-01T17:42:25Z", // the observed production instant
        ] {
            let now = t(iso);
            let coalesced = coalesce_touch_ts(now, bucket);
            assert!(
                coalesced <= now,
                "{iso}: coalescing moved the assertion FORWARD to {coalesced}. For a lower bound \
                 that asserts liveness we did not have, and the future-skew guard refuses it."
            );
            assert!(
                now - coalesced < bucket,
                "{iso}: coalescing dropped more than a full bucket ({coalesced}) — the assertion \
                 would be needlessly stale"
            );
        }
    }

    /// The dedup property this exists for: two passes inside one bucket, same
    /// score, must produce the SAME assertion instant — which is what makes the
    /// signed envelopes identical rather than merely similar.
    /// The idle short-circuit never skips without a baseline, never skips a
    /// moved corpus, and never skips past the refresh floor (CIRISServer#553).
    #[test]
    fn the_tick_skips_only_an_unchanged_recently_scored_corpus() {
        use std::time::Duration;
        let t = chrono::Utc::now();
        let w = CorpusWatermark {
            last_admitted_at: Some(t),
            rows: 10,
        };
        let moved_row = CorpusWatermark {
            last_admitted_at: Some(t),
            rows: 11,
        };
        let moved_time = CorpusWatermark {
            last_admitted_at: Some(t + chrono::Duration::seconds(1)),
            rows: 10,
        };
        assert_eq!(
            tick_decision(None, Some(w), Duration::ZERO),
            TickDecision::RunNoBaseline
        );
        assert_eq!(
            tick_decision(Some(w), None, Duration::ZERO),
            TickDecision::RunNoBaseline
        );
        assert_eq!(
            tick_decision(Some(w), Some(moved_row), Duration::ZERO),
            TickDecision::RunCorpusChanged
        );
        assert_eq!(
            tick_decision(Some(w), Some(moved_time), Duration::ZERO),
            TickDecision::RunCorpusChanged
        );
        assert_eq!(
            tick_decision(Some(w), Some(w), Duration::from_secs(60)),
            TickDecision::Skip
        );
        assert_eq!(
            tick_decision(Some(w), Some(w), IDLE_REFRESH),
            TickDecision::RunIdleRefresh
        );
        assert!(
            IDLE_REFRESH.as_secs() * 24 <= 24 * 3600 * 24,
            "refresh floor sits well inside a day"
        );
    }

    #[test]
    fn passes_within_one_bucket_share_an_assertion_instant() {
        let bucket = chrono::Duration::seconds(SCORE_COALESCE_BASE);
        // The eleven observed production passes, 17:32:25 .. 17:42:25.
        let instants: Vec<_> = (32..=42)
            .map(|m| t(&format!("2026-08-01T17:{m:02}:25Z")))
            .map(|n| coalesce_touch_ts(n, bucket))
            .collect();
        assert!(
            instants.windows(2).all(|w| w[0] == w[1]),
            "eleven passes inside one hour produced {} distinct instants — each one is a distinct \
             signed envelope, a distinct content hash, and a permanent row. That is exactly the \
             0.5.151 behaviour this replaces.",
            instants
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        );
    }

    /// Attenuation only ever slows the restatement of something that is NOT
    /// moving. A score that just changed must get the base bucket, so a moving
    /// score is never coarsened.
    #[test]
    fn attenuation_is_monotonic_and_a_fresh_score_is_never_coarsened() {
        let base = coalesce_bucket(chrono::Duration::zero());
        assert_eq!(
            base.num_seconds(),
            SCORE_COALESCE_BASE,
            "a score with no unbroken run must get the base bucket — otherwise a score that just \
             moved would be restated more slowly than one that never moves"
        );
        let widths: Vec<i64> = [0i64, 1, 5, 6, 12, 23, 24, 72, 24 * 30]
            .iter()
            .map(|h| coalesce_bucket(chrono::Duration::hours(*h)).num_seconds())
            .collect();
        assert!(
            widths.windows(2).all(|w| w[0] <= w[1]),
            "attenuation must be monotonic in the unchanged run: {widths:?}"
        );
        assert_eq!(
            *widths.last().unwrap(),
            SCORE_COALESCE_MAX,
            "a very old unchanged score must saturate at the cap, not keep widening"
        );
    }

    /// **The cap is bounded by the validity window, not by taste.**
    ///
    /// A bucket approaching `valid_until` would let a still-true score age out
    /// silently, and "stopped being true" and "stopped being measured" would
    /// become the same observation from outside. That is the confirmed-vs-
    /// unverified ambiguity the trace-plane RCA is about, and it is worse here
    /// because the row is what peers read.
    #[test]
    fn the_widest_bucket_re_asserts_well_inside_the_validity_window() {
        let validity = chrono::Duration::days(7).num_seconds();
        let re_assertions = validity / SCORE_COALESCE_MAX;
        assert!(
            re_assertions >= 4,
            "at the widest bucket a live score is re-asserted only {re_assertions}x before it \
             expires. Fewer than a handful and one missed pass silently ages out a score that is \
             still true. Narrow SCORE_COALESCE_MAX or widen the validity — deliberately, together."
        );
    }
}

/// The CC#46 consent-before-scoring stance for `subject`: persist's
/// `capacity_consent_stance` (v53.1.8, CIRISPersist#1013), the ONE fold the
/// emit gate itself asks, so this precheck and the gate cannot disagree. It
/// walks the principals (the subject's own rows plus its stewards' rows that
/// name it — the owner-binding for a node, the login ceremony's occurrence
/// anchor for an agent, CIRISServer#601 items 5 and 8) and asks the
/// family-narrowed scope `analyze:capacity`: a bare `analyze` covers it, a
/// grant narrowed to another family does not.
///
/// Before v53.1.8 this asked bare `analyze` by principals while the gate read
/// only the subject's own rows. On the canonical that refused 13 agents at
/// emit every pass (their only grant was a steward's bare `analyze`), and a
/// subject that granted only `analyze:capacity` read Unspecified here and was
/// never scored.
async fn resolve_analyze_stance_via_steward(
    engine: &Engine,
    attester_key_id: &str,
    subject_key_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ciris_persist::ask::consent::CapacityConsent, String> {
    // 0.6 (persist 62.0.5): `Engine::capacity_consent`, the fold the store's
    // own door decides on. It answers whether the subject's consent covers
    // `analyze:capacity` (the agent and its owner's identity, per party; any
    // standing revoke wins; a bare `analyze` covers it), as of `now`, and on
    // Granted the grants the capacity row names. The scorer is named only so
    // the read can refuse a self-score: it is this node's `iss`, the form a
    // subject is named in.
    let _ = attester_key_id;
    let scorer = node_pen(engine).await.map_err(|e| e.to_string())?.iss;
    let consent = engine
        .capacity_consent(&scorer, subject_key_id, None, Some(now.timestamp_millis()))
        .await
        .map_err(|e| e.to_string())?;
    // A consent row whose past is not all held concludes nothing and was not
    // counted: said, so a grant that is on its way is not read as a decline.
    if !consent.waiting.is_empty() {
        tracing::debug!(
            subject = %subject_key_id,
            waiting = consent.waiting.len(),
            "capacity scorer: consent rows held whose past is not all held — not counted"
        );
    }
    Ok(consent)
}

/// This node's pen: the key the engine signs with (the scorer's `iss`).
async fn node_pen(engine: &Engine) -> Result<ciris_persist::ask::produce::Pen> {
    let signer = engine
        .composite_signer("ciris_server.scorer")
        .map_err(|e| anyhow::anyhow!("this engine's key: {e}"))?;
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| anyhow::anyhow!("this engine's composite key: {e}"))?;
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    Ok(ciris_persist::ask::produce::Pen {
        kid,
        iss: ciris_verify_core::edition2::identity_ref(&kid),
    })
}

/// What one agent's crc-v1e window came to.
enum EvidenceWindow {
    /// No window length is set: nothing is computed.
    NoLength,
    /// The window holds no selected schema-4 row.
    Nothing {
        in_window: usize,
        window_from: chrono::DateTime<chrono::Utc>,
    },
    /// The evidence of the window `(window_from, as_of]`.
    Computed {
        evidence: n_eff::EvidenceV4,
        window_from: chrono::DateTime<chrono::Utc>,
    },
}

/// One agent's crc-v1e window as of `as_of` (spec rule 7): every summary whose
/// completion time is after `as_of - length` and not after `as_of`, by the
/// trace's own signed instant (`completed_window`); no node clock decides
/// membership. Paged to the end, so `rows_excluded` counts the whole window.
async fn evidence_window(
    engine: &Engine,
    agent_id_hash: &str,
    as_of: chrono::DateTime<chrono::Utc>,
    cfg: &ScorerConfig,
    from: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<EvidenceWindow> {
    let Some(length) = cfg.crc_v1e_window else {
        return Ok(EvidenceWindow::NoLength);
    };
    let by_length = as_of
        - chrono::Duration::from_std(length).context("the crc-v1e window length")?;
    // A window never spans an owner change (CC 3.1.8.1): `from` is the change,
    // and only ever shortens the window.
    let window_from = from.map_or(by_length, |f| f.max(by_length));
    let window = ciris_persist::ceg::CompletedWindow::new(window_from, as_of)
        .map_err(|e| anyhow::anyhow!("the crc-v1e window: {e}"))?;
    let mut rows: Vec<TraceSummary> = Vec::new();
    let mut cursor = None;
    let mut pages = 0usize;
    loop {
        let page = crate::backend::list_trace_summaries(
            engine,
            TraceFilter {
                agent_id_hash: Some(agent_id_hash.to_owned()),
                completed_window: Some(window),
                ..TraceFilter::default()
            },
            cursor.take(),
            cfg.window,
            CallerScope::Unauthenticated,
        )
        .await
        .map_err(|e| anyhow::anyhow!("list the window's summaries for {agent_id_hash}: {e}"))?;
        pages += 1;
        rows.extend(page.items);
        match page.next_cursor {
            Some(c) if pages < MAX_ENUMERATION_PAGES => cursor = Some(c),
            Some(_) => anyhow::bail!(
                "the window holds more than {MAX_ENUMERATION_PAGES} pages; a partial window \
                 would misstate rows_excluded"
            ),
            None => break,
        }
    }
    let refs: Vec<&TraceSummary> = rows.iter().collect();
    Ok(match n_eff::evidence_v4(&refs) {
        Some(evidence) => EvidenceWindow::Computed { evidence, window_from },
        None => EvidenceWindow::Nothing { in_window: rows.len(), window_from },
    })
}


/// What became of one agent's crc-v1e evidence.
enum EvidenceOutcome {
    /// An evidence row was signed and stored.
    Authored,
    /// This node's own row for the window still stands: the next is due one
    /// window length after its `window_to`.
    Standing,
    /// The subject's consent does not cover `analyze:capacity`.
    NotConsented,
    /// Computed and not stated, for a reason this node cannot fix.
    NotStated { why: String },
}

/// **Author one crc-v1e evidence row** (spec rule 12; CC 3.1.8.1 "the
/// evidence row"): the indeterminate result, with the window's evidence, the
/// people count and the grants it rests on, and no score, confidence, band or
/// composite. A window that would span an owner change starts at the change.
#[allow(clippy::too_many_arguments)]
async fn emit_evidence_row(
    engine: &Engine,
    node_key_id: &str,
    subject: &str,
    agent_id_hash: &str,
    mut evidence: n_eff::EvidenceV4,
    mut window_from: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    cfg: &ScorerConfig,
) -> Result<EvidenceOutcome> {
    use ciris_persist::ask::scoring::{
        capacity_score, CapacityMeasure, CapacityScore, ConsentBasisEntry, PeopleCountError,
    };
    let ms = |t: chrono::DateTime<chrono::Utc>| u64::try_from(t.timestamp_millis()).unwrap_or(0);
    let Some(length) = cfg.crc_v1e_window else {
        return Ok(EvidenceOutcome::NotStated { why: "no window length is set".into() });
    };
    let pen = node_pen(engine).await?;
    let projection = n_eff::Projection::CrcV1e.as_str();

    // Already stated for this window? A row says nothing after its
    // `window_to`, and the next pass is due one window length after it.
    let length_ms = u64::try_from(length.as_millis()).unwrap_or(u64::MAX);
    let dir = engine.federation_directory();
    let held = ciris_persist::ask::scoring::capacity_rows_about(dir.as_ref(), subject)
        .await
        .map_err(|e| anyhow::anyhow!("capacity_rows_about: {e}"))?;
    let standing = held.iter().any(|r| {
        r.attester_iss == pen.iss
            && r.dimension == CAPACITY_DIMENSION
            && r.measure.projection.as_deref() == Some(projection)
            && !r.named_by.iter().any(|n| {
                n.signer == r.attester && (n.row_type == "withdraws" || n.row_type == "recants")
            })
            && r.measure.window_to.is_some_and(|to| to.saturating_add(length_ms) > ms(now))
    });
    if standing {
        return Ok(EvidenceOutcome::Standing);
    }

    // The subject's consent, and the grants the row names.
    let consent = resolve_analyze_stance_via_steward(engine, node_key_id, subject, now)
        .await
        .map_err(|e| anyhow::anyhow!("the consent read: {e}"))?;
    if consent.stance != ConsentState::Granted {
        return Ok(EvidenceOutcome::NotConsented);
    }
    let mut by_grant: std::collections::BTreeMap<(String, ciris_persist::federation::edition2::names::RowId), std::collections::BTreeSet<_>> =
        std::collections::BTreeMap::new();
    for b in &consent.basis {
        by_grant.entry((b.principal.clone(), b.row_id)).or_default().insert(b.path);
    }
    let consent_basis: Vec<ConsentBasisEntry> = by_grant
        .into_iter()
        .map(|((principal, grant), paths)| ConsentBasisEntry {
            principal,
            paths: paths.into_iter().collect(),
            grant,
        })
        .collect();
    let cites: Vec<_> = consent_basis
        .iter()
        .map(|e| e.grant)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if cites.is_empty() {
        return Ok(EvidenceOutcome::NotStated { why: "consent stands and names no grant".into() });
    }

    // The people count. A window never spans an owner change: where it would,
    // it starts at the change and the evidence is read again over it.
    let window = |from| {
        ciris_persist::ceg::CompletedWindow::new(from, now)
            .map_err(|e| anyhow::anyhow!("the crc-v1e window: {e}"))
    };
    let mut people = engine.distinct_requesters(subject, window(window_from)?).await;
    if let Err(PeopleCountError::OwnerChangedInWindow { at_ms }) = people {
        let Some(at) = i64::try_from(at_ms).ok().and_then(chrono::DateTime::from_timestamp_millis) else {
            anyhow::bail!("the owner change instant {at_ms} is no time");
        };
        match evidence_window(engine, agent_id_hash, now, cfg, Some(at)).await? {
            EvidenceWindow::Computed { evidence: e, window_from: f } => {
                evidence = e;
                window_from = f;
            }
            _ => {
                return Ok(EvidenceOutcome::NotStated {
                    why: format!("the owner changed at {at_ms} ms and no selected row follows it"),
                })
            }
        }
        people = engine.distinct_requesters(subject, window(window_from)?).await;
    }
    let people = match people {
        Ok(n) => n,
        Err(e) => return Ok(EvidenceOutcome::NotStated { why: format!("the people count: {e}") }),
    };

    let in_window = evidence.sample_size + evidence.rows_excluded;
    let draft = capacity_score(
        &pen,
        &CapacityScore {
            subject,
            dimension: CAPACITY_DIMENSION,
            score: None,
            confidence: None,
            consent_basis,
            cites,
            asserted_at_ms: ms(now),
            expires_at_ms: None,
            measure: CapacityMeasure {
                sample_size: Some(evidence.sample_size as u64),
                feature_dim: Some(evidence.n_eff.feature_dim as u64),
                // The window's width in rows: every summary the window held.
                window: Some(in_window as u64),
                n_eff_pr: Some(evidence.n_eff.n_eff_pr),
                n_eff_h: Some(evidence.n_eff.n_eff_h),
                projection: Some(projection.to_owned()),
                window_from: Some(ms(window_from)),
                window_to: Some(ms(now)),
                rows_excluded: Some(evidence.rows_excluded as u64),
                distinct_requesters: Some(people),
                // No gate and no people floor is set under crc-v1e yet (spec
                // rule 14), so none is stated.
                ..CapacityMeasure::default()
            },
            relay: None,
            at: ciris_persist::ask::produce::BindingScope::Federation,
        },
    )
    .map_err(|e| anyhow::anyhow!("the evidence row draft: {e}"))?;
    let statement = engine
        .sign_draft(&draft)
        .await
        .map_err(|e| anyhow::anyhow!("sign the evidence row: {e}"))?;
    engine
        .put_edition2_statement(&statement, None)
        .await
        .map_err(|e| anyhow::anyhow!("put the evidence row: {e}"))?;
    crate::mesh_runtime::wake_store().await;
    tracing::info!(
        attested = %subject,
        projection,
        sample_size = evidence.sample_size,
        rows_excluded = evidence.rows_excluded,
        feature_dim = evidence.n_eff.feature_dim,
        n_eff_pr = evidence.n_eff.n_eff_pr,
        distinct_requesters = people,
        %window_from,
        window_to = %now,
        "authored a crc-v1e evidence row (no score)"
    );
    Ok(EvidenceOutcome::Authored)
}
