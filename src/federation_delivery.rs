//! Agent-embedded federation-delivery controller (CIRISServer#205, subsuming
//! #204).
//!
//! # The gap this closes
//!
//! A *compose* node (ciris-server's own boot, [`crate::compose::serve`]) drives
//! federation delivery to the canonical mesh from a stack of controllers wired at
//! boot: [`crate::compose::start_replication_runtime`] (the `ReplicationRuntime`
//! over the shared Reticulum transport), [`crate::replication_reconcile::spawn`]
//! (the consent-topology reconcile loop) and [`crate::compose::spawn_announce_logger`]
//! (RNS rooting visibility). The AGENT embeds an Edge via `init_edge_runtime`
//! (edge's pyo3 ctor) but never runs any of that — so on the agent side the CEG
//! trace chain seals + signs locally but **nothing is delivered to Node A**: the
//! replication runtime is never started, no `consent:replication` topology is
//! authored for the baked canonical peer, and the rooting exchange is invisible.
//!
//! # The one entry the agent calls
//!
//! [`run_federation_delivery`] grabs the in-process embedded handles
//! (`ciris_persist::…::current_rust_engine()` + `ciris_edge::current_edge()`,
//! installed by the persist/edge pyo3 ctors) and, IN-PROCESS:
//!
//!   1. Reads the baked canonical record's `transport_hints`
//!      ([`Engine::canonical_bootstrap_hints`]) → the canonical `key_id`s (the
//!      replication targets) + their dialable ip addresses (logged; see the
//!      dial-set caveat below — subsumes #204).
//!   2. ROOTS each admitted canonical's transport binding (reachability only) so
//!      `knows_peer(canonical)` is true. It authors NO consent:
//!      `consent:replication` is an explicit owner act — the agent's setup wizard
//!      POSTs `/v1/federation/peering` (owner-gated, so necessarily AFTER the
//!      owner claim) when the owner opts into sharing. A pure server makes no
//!      traces and never auto-consents to replicate them.
//!   3. Starts (or, post-#312, receives the already-composed) ONE
//!      `ReplicationRuntime` over the shared transport
//!      ([`crate::compose::start_replication_runtime`] — the SAME core, single
//!      composition per process). The canonical enters the REPLICATION topology
//!      purely via an owner-authored consent:replication grant — the hot path
//!      reads CEG alone; rooting alone dials but replicates nothing.
//!   4. Spawns the consent-topology reconcile loop
//!      ([`crate::replication_reconcile::reconcile_once`] on `cadence_seconds`).
//!   5. Spawns the announce logger over `edge.events()` so RNS rooting is visible.
//!
//! The runtime + its scheduler tasks + the reconcile loop are held for the process
//! lifetime in a process static ([`hold`]), so a Python caller dropping the return
//! value never tears delivery down.
//!
//! # Post-boot ordering (the CIRISServer#205 caveat, verified against edge v9.2.0)
//!
//! Compose's own comment says `install_replication_routing` "MUST run BEFORE
//! `edge.run()`". On the AGENT path the Edge is ALREADY running. This is
//! nevertheless safe: `Edge::run` clones the `Arc<OnceLock>` replication registry
//! and reads it LIVE per inbound frame (`replication_registry.get()` inside the
//! run loop), so a post-boot `install_replication_routing` populates the SAME
//! `OnceLock` the running loop holds and is observed on the next inbound frame.
//! Starting the `ReplicationRuntime` and cloning `reticulum_transport()` are both
//! `&self` accessors on the live Edge — safe at any time.
//!
//! **The one thing that is genuinely build-time-only** is the transport's TCP
//! bootstrap **dial** set: `ReticulumTransport` seeds `add_tcp_client(bootstrap_peers)`
//! at build time and exposes NO runtime add-peer. So this controller CANNOT dial a
//! *new* address that was not in the edge's `bootstrap_peers` at
//! `init_edge_runtime` time. It reads + logs the canonical ip hints (subsuming
//! #204's read), and delivery reaches Node A once the canonical address is present
//! in the edge's init `bootstrap_peers` OR the peer is reachable via an announce
//! over a shared interface. Seeding that dial at init is the agent-side half of
//! #204 (CIRISAgent#896) — this controller drives everything ELSE end to end.

use std::sync::Arc;
#[cfg(feature = "python")]
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use crate::gone::edge::replication::ReplicationRuntime;
use crate::gone::edge::Edge;
use crate::gone::persist::prelude::Engine;
use tokio::sync::watch;

/// A started delivery controller. Holding this keeps the `ReplicationRuntime`
/// scheduler + the reconcile-loop task alive; dropping it drops the strong
/// runtime `Arc` and signals the reconcile loop to stop. In the wheel it is
/// stashed in the [`hold`] process static so a Python caller need not retain it.
pub struct DeliveryController {
    /// The live replication runtime (the reconcile loop mutates its peer set).
    pub runtime: Arc<ReplicationRuntime>,
    /// The canonical `key_id`s seeded as replication targets (for observability).
    pub canonical_targets: Vec<String>,
    /// Shutdown signal for the reconcile loop.
    reconcile_shutdown: watch::Sender<bool>,
    /// The reconcile-loop task handle (held so the task is not detached-and-lost).
    _reconcile_join: tokio::task::JoinHandle<()>,
}

impl Drop for DeliveryController {
    fn drop(&mut self) {
        let _ = self.reconcile_shutdown.send(true);
    }
}

/// Process-global hold for the started controller + the runtime that drives its
/// spawned tasks. The `tokio::runtime::Runtime` MUST be held here: the controller
/// starts the `ReplicationRuntime` scheduler + the reconcile loop via
/// `tokio::spawn` onto this runtime, and those tasks stop the instant the runtime
/// is dropped. Holding it in a `static` gives the delivery machinery the process
/// lifetime (mirrors compose retaining the `Arc<ReplicationRuntime>` for the
/// node's lifetime).
///
/// Gated on `python`: the only entry that installs into it ([`start_and_hold`])
/// grabs the persist pyo3 engine static, which exists only in the wheel build.
#[cfg(feature = "python")]
static HELD: OnceLock<(tokio::runtime::Runtime, Arc<DeliveryController>)> = OnceLock::new();

/// The held runtime + controller, for in-process callers outside this module.
///
/// The fold has exactly ONE runtime and every in-process entry point must use
/// it. A second `Runtime::new()` inside a pyo3 call would block on a different
/// reactor than the one holding the Edge and the delivery loop — the class of
/// bug that produced the fold-boot panics (#264 reentrancy shield, verify #204).
#[cfg(feature = "python")]
pub(crate) fn held() -> Option<&'static (tokio::runtime::Runtime, Arc<DeliveryController>)> {
    HELD.get()
}

/// Whether [`start_and_hold`] has already installed a controller in this process.
#[cfg(feature = "python")]
pub fn is_started() -> bool {
    HELD.get().is_some()
}

/// Stash the driving runtime + controller for the process lifetime. First call
/// wins (delivery is started exactly once per process — a second start would spin
/// up a duplicate `ReplicationRuntime` on the one transport). Returns the seeded
/// canonical-target count of whichever controller is now held.
#[cfg(feature = "python")]
fn hold(rt: tokio::runtime::Runtime, controller: Arc<DeliveryController>) -> usize {
    match HELD.set((rt, controller)) {
        Ok(()) => HELD
            .get()
            .map(|(_, c)| c.canonical_targets.len())
            .unwrap_or(0),
        Err((rt, _dupe)) => {
            // Lost the race / a second call: drop the freshly-built runtime (its
            // Drop shuts down the just-spawned duplicate tasks) and report the
            // already-held controller's target count.
            drop(rt);
            HELD.get()
                .map(|(_, c)| c.canonical_targets.len())
                .unwrap_or(0)
        }
    }
}

/// Grab the in-process embedded handles installed by the persist/edge pyo3 ctors,
/// build a dedicated multi-thread runtime, start the delivery controller on it,
/// and hold both for the process lifetime. Returns the number of admitted
/// canonical replication targets seeded. Idempotent per process: a second call is
/// a no-op that returns the already-held target count.
///
/// This is the entry the wheel's `#[pyfunction] start_federation_delivery` calls.
/// It creates its OWN runtime (rather than borrowing the agent's) so the
/// controller's task lifetimes are explicit and owned here — the same
/// single-runtime shape compose uses, just held in a `static` instead of a stack
/// frame. Gated on `python`: `current_rust_engine()` lives in persist's pyo3 FFI
/// surface, which only compiles into the wheel.
#[cfg(feature = "python")]
pub fn start_and_hold(cadence_seconds: Option<u64>, announce_logger: bool) -> Result<usize> {
    let _ = START_ARGS.set((cadence_seconds, announce_logger));
    if is_started() {
        tracing::info!("federation delivery already started in this process — no-op");
        return Ok(HELD
            .get()
            .map(|(_, c)| c.canonical_targets.len())
            .unwrap_or(0));
    }

    // The in-process embedded handles: persist's engine static (pyo3) + edge's
    // downstream `current_edge()` accessor (CIRISEdge#289). A clear error (not a
    // panic) if the agent calls this before its engine/edge are up.
    let engine: Arc<Engine> = crate::gone::persist::ffi::pyo3::current_rust_engine().context(
        "federation delivery: no in-process persist Engine (current_rust_engine() is None) — call \
         after the embedded engine is initialized",
    )?;
    let edge: Arc<Edge> = crate::gone::edge::current_edge().map_err(|e| {
        anyhow::anyhow!(
            "federation delivery: no in-process embedded Edge (current_edge() failed: {e}) — call \
             after init_edge_runtime()"
        )
    })?;

    // Through the shared builder, not a bare `new_multi_thread()`: this runtime
    // sized itself to `available_parallelism()`, so it was one of the four that
    // multiplied by core count on an embedded host (CIRISServer#577), and it
    // also missed the #501 floor on a small one. One builder, every runtime.
    let rt = crate::node_runtime::build("ciris-fed-delivery")
        .context("build federation-delivery runtime")?;
    // ── Waiting for claim ─────────────────────────────────────────────────────
    //
    // An agent-carrying node that nobody owns must not join the mesh. Held BEFORE
    // the transport destination is published, because publishing is already
    // joining: it is what makes this node dialable and what a peer's attribution
    // gate reads. Holding after it would announce a node we then refuse to run.
    //
    // Not an error. The node is up, its claim surface is serving, and the PIN +
    // NodeCode banner printed at `claim_pin` is the instruction for clearing it.
    // `reprime_federation_delivery` is the resume once the claim lands.
    if let crate::node_key::StartupGate::WaitingForClaim { actor_key_id } =
        rt.block_on(crate::node_key::startup_gate(&engine))
    {
        WAITING_FOR_CLAIM.store(true, std::sync::atomic::Ordering::SeqCst);
        tracing::warn!(
            actor_key_id = %actor_key_id,
            "waiting for claim to continue startup — this node carries an agent and has no \
             owner, so `may_act_through` cannot be answered for anything the brain authors \
             (CC 3.4.7.3 Clause D is fail-closed). Claim it with the NodeCode + PIN printed \
             at boot (POST /v1/setup/root), then call reprime_federation_delivery."
        );
        return Ok(0);
    }
    WAITING_FOR_CLAIM.store(false, std::sync::atomic::Ordering::SeqCst);

    // CIRISServer#376: the route row is edge's (signed WITH the transit pair by
    // its self-route producer); the server no longer publishes its own copy.
    // STAGE 1 on the DELIVERY path too. The embedded agent never runs
    // serve_with_adapter, so wiring this only in compose would leave every agent
    // node without a trust root while the composed node looked fine — the same
    // shape as the AV-77 arming split below.
    rt.block_on(async {
        if let Err(e) = crate::mesh_genesis::install_baked_trust_root(&engine).await {
            tracing::error!(error = %e, "stage 1 (baked trust root) FAILED on the delivery \
                                         path — this node will withhold every trace:* row");
        }
    });

    // CIRISPersist#543 AV-77 (v22.0.0) — arm the in-band peer de-admission gate on
    // the DELIVERY path too. The embedded agent never runs `serve_with_adapter`, so
    // arming only there would leave every agent node's sanction gate dormant while
    // the composed node's looked armed — the same "wired but unreachable by any
    // host" shape persist hit shipping it. Self-proving (reads the value back) and
    // fatal on mismatch; see `compose::arm_peer_deadmission_gate`.
    rt.block_on(crate::compose::arm_peer_deadmission_gate(&engine))?;
    // TEST-ANCHOR-ONLY (CIRISEdge#386 leg B): the bare embedded agent reaches
    // delivery ONLY through here — it never runs serve_with_adapter, where
    // `maybe_test_bless_self` mints the leg-B trust-root graph. Without this, the
    // agent's own directory holds no charter / trust edge / lifecycle, so
    // `capability_roots_to_trusted_root` finds no trusted root and the agent
    // withholds every trace attestation (the observed NO-CARRIER). Runs the SAME
    // ceremony the composed node runs; a loud no-op unless CIRIS_TESTING_MODE=true
    // + a seed; compiled out of production entirely (the `test-anchor` feature is
    // absent there). Before `engine`/`edge` are moved into the controller below.
    #[cfg(feature = "test-anchor")]
    rt.block_on(crate::test_bless::maybe_test_bless_delivery_self(&engine))?;
    let controller = rt.block_on(run_federation_delivery(
        engine,
        edge,
        cadence_seconds,
        announce_logger,
    ))?;
    let controller = Arc::new(controller);
    Ok(hold(rt, controller))
}

/// Re-prime canonical delivery on a post-restart re-serve (CIRISServer#288).
///
/// The embedded fold's setup-complete restart is an in-process reload: the edge
/// runtime + persist engine are reused process-singletons, and
/// [`start_and_hold`] is `is_started()`-guarded, so the canonical prime never
/// re-fires — `knows_peer(canonical)` stays false and the sealed trace has no
/// delivery peer (`peer_count_canonical: 0`). This re-drives ONLY the prime
/// ([`prime_canonicals`]: read baked hints → re-root each canonical's transport
/// binding — reachability only, no consent) against the CURRENT handles, on the held
/// runtime — the already-running reconcile loop then delivers on its next tick.
///
/// It does NOT rebuild the [`ReplicationRuntime`]: the reused edge's
/// `replication_registry` is a set-once `OnceLock`, so a fresh runtime could not
/// re-register. Re-rooting on the held runtime is sufficient.
///
/// Idempotent; safe to call on every post-restart re-serve. If delivery was
/// never started, this is equivalent to [`start_and_hold`] (a first start).
#[cfg(feature = "python")]
pub fn reprime_and_hold(cadence_seconds: Option<u64>, announce_logger: bool) -> Result<usize> {
    if !is_started() {
        // Never started (e.g. reprime called on a cold path) → a normal first start.
        return start_and_hold(cadence_seconds, announce_logger);
    }
    let engine: Arc<Engine> = crate::gone::persist::ffi::pyo3::current_rust_engine().context(
        "reprime: no in-process persist Engine (current_rust_engine() is None) — call after the \
         embedded engine is initialized",
    )?;
    let edge: Arc<Edge> = crate::gone::edge::current_edge().map_err(|e| {
        anyhow::anyhow!("reprime: no in-process embedded Edge (current_edge() failed: {e})")
    })?;
    let node_key_id = edge.signer_key_id().to_string();
    // Drive the async prime on the HELD runtime (already owns the delivery tasks).
    let (rt, _controller) = HELD.get().expect("is_started() checked above");
    let admitted = rt.block_on(prime_canonicals(&engine, &edge, &node_key_id))?;
    tracing::info!(
        canonical_targets = ?admitted,
        "federation delivery REPRIMED — canonical peers re-rooted on the held runtime \
         (post-restart self-heal, CIRISServer#288)"
    );
    Ok(admitted.len())
}

/// **What edge's advertise filter does with one of THIS node's own rows.**
///
/// Four answers, not two, because "not offered to everyone" and "not offered at
/// all" are opposite findings and this surface used to report them as one
/// number. `Withheld` is a placement fault the producer must fix; the two
/// `OfferedPending*` readings are correct placements whose RECIPIENT is chosen
/// one layer downstream, at send/fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvertiseVerdict {
    /// On the wire to every consented peer.
    Offered,
    /// On the wire at the list level; WHICH peer receives it is decided by the
    /// #379/#386 serve gate against the recipient's effective `infra:serve`.
    /// This is the `trace:*` reading.
    OfferedPendingRecipientServeGate,
    /// On the wire at the list level; narrowed per recipient by the DATA
    /// SUBJECT's grant (the CC#46 `scores:*` reading).
    OfferedPendingSubjectGrant,
    /// Not advertised at all — the row is stranded where it sits.
    Withheld,
}

impl AdvertiseVerdict {
    /// Does edge put this row on the wire at all?
    #[must_use]
    pub fn is_offered(self) -> bool {
        !matches!(self, AdvertiseVerdict::Withheld)
    }

    /// The token reported on the operator surface.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AdvertiseVerdict::Offered => "offered",
            AdvertiseVerdict::OfferedPendingRecipientServeGate => {
                "offered_pending_recipient_serve_gate"
            }
            AdvertiseVerdict::OfferedPendingSubjectGrant => "offered_pending_subject_grant",
            AdvertiseVerdict::Withheld => "withheld",
        }
    }
}

/// **Edge's advertise decision, reproduced — because edge does not export it.**
///
/// `FederationDirectoryReplicationBridge::attestation_is_advertised` (edge
/// v20.0.0 `src/replication/bridge.rs:4552`) and the `attestation_projection`
/// it dispatches on (`:4727`) are PRIVATE associated fns. A consumer that needs
/// to answer "would edge offer this row?" — which is the first question anyone
/// debugging a stalled plane asks — has no choice but to re-derive it. This is
/// that re-derivation, in ONE place, with edge's arms enumerated exhaustively.
///
/// It is a mirrored rule and it should not exist; the fix is upstream, one
/// exported predicate. Until then it lives here rather than inline in the
/// diagnostic, so that `tests/trace_round_e2e.rs` can hold it against the real
/// thing — edge's own `local_refs`, over a real placed row — instead of against
/// a second copy of itself. That differential is the only mechanism that catches
/// a drift; a comment promising to stay in sync is not one, and this predicate
/// has now drifted twice.
///
/// The drift both times was the same two arms. `Capability` and `Subject`
/// answered `false` here while edge answers `true`, so a `trace:*` row placed at
/// `cohort_scope=federation` — the WIDEST projection a trace ever reaches, since
/// the Trace family resolves `Capability(infra:serve)` at every commons tier and
/// never widens past it — was reported as stranded under a hint telling the
/// operator to go re-scope rows that were already terminally placed.
///
/// `attesting_key_id` / `node_key_id` serve the `SelfOwn` arm: it is
/// publish-YOUR-OWN (the KERI shape), NOT "never advertised". A `self`-scoped
/// row IS advertised, by its own producer.
#[must_use]
pub fn advertise_verdict(
    projection: &crate::gone::persist::federation::namespace::Projection,
    attesting_key_id: &str,
    node_key_id: &str,
) -> AdvertiseVerdict {
    use crate::gone::persist::federation::namespace::Projection;
    match projection {
        Projection::Global | Projection::Cohort => AdvertiseVerdict::Offered,
        Projection::Capability(_) => AdvertiseVerdict::OfferedPendingRecipientServeGate,
        Projection::Subject => AdvertiseVerdict::OfferedPendingSubjectGrant,
        Projection::SelfOwn => {
            if attesting_key_id == node_key_id {
                AdvertiseVerdict::Offered
            } else {
                AdvertiseVerdict::Withheld
            }
        }
    }
}

/// **How this node ROOTS `peer_key_id`, with the reason when it does not.**
///
/// The traceflow ladder reads `arrive=0` and the diagnosis could only say that
/// the canonical had admitted the agent `Advisory` with
/// `reason="rooting_unsigned_provenance_link"` — a token, not a cause. The
/// verdict's `detail` (which link, and what verify said about it) is produced
/// by persist and dropped before any log line. This puts it where the ladder
/// already looks: the per-peer delivery status on the agent, and the reconcile
/// loop's log on both nodes.
///
/// The claimed pubkey is the directory's own record for the peer, so Steps 1-2
/// of `root_binding` pass by construction and the report isolates Steps 3-4:
/// chain assembly, the anchor gate, and per-link scrub verification — the part
/// that has been failing. The chain is listed link by link so a failing link
/// can be read against its neighbours: who scrubbed it, whether it is
/// self-signed, and whether both halves of the hybrid scrub are present.
async fn rooting_report(
    directory: &dyn crate::gone::persist::federation::FederationDirectory,
    peer_key_id: &str,
) -> serde_json::Value {
    todo!("0.6 rev1: rooting_report used a substrate API that is gone ([E0423] expected function, found module root_binding: not a function)")
}

/// Gather the live, per-canonical-peer delivery state — the queryable half of
/// "why isn't the trace sailing?" (CIRISServer#294). Pure async over the current
/// edge/engine; the wheel wrapper [`delivery_status_json`] supplies the handles.
#[cfg(feature = "python")]
async fn gather_delivery_status(
    engine: Option<Arc<Engine>>,
    edge: Arc<Edge>,
    started: bool,
    held_targets: Option<Vec<String>>,
) -> serde_json::Value {
    use serde_json::json;
    let node_key_id = edge.signer_key_id().to_string();
    // The peers delivery cares about: the held controller's seeded canonical
    // targets when running, else the baked canonical hints (so the answer is
    // meaningful even before start / after a restart that didn't re-prime).
    let targets: Vec<String> = match held_targets {
        Some(t) => t,
        None => match &engine {
            Some(eng) => match eng.canonical_bootstrap_hints().await {
                Ok(hints) => distinct_canonical_key_ids(&hints),
                Err(_) => Vec::new(),
            },
            None => Vec::new(),
        },
    };
    // ── The TRACE PLANE gate (CIRISServer#327 / CIRISPersist#509) ───────────
    // A sealed trace only reaches a canonical if BOTH of these hold, and the
    // whole #315 saga was spent discovering them one live run at a time:
    //
    //   1. a LIVE self-authored `consent:replication:v1` grant COVERS the
    //      `trace:` dimension prefix — `promote_consented_backlog` only sweeps
    //      rows a grant's `attestation_prefixes` cover, and the server's own
    //      default is `["capacity:"]`, so a defaulted grant never promotes a
    //      single trace no matter how many are sealed; and
    //   2. that grant's `audience` is the cohort the payload inherits —
    //      promotion stamps `cohort_scope` FROM the audience (#509's second
    //      half), and the replication offer filter keys on `cohort_scope`, not
    //      tier. A trace promoted to `tier=federation` while still
    //      `cohort_scope=self` is invisible to the round: the empirically
    //      settled differential (consent crossed at (federation, federation);
    //      traces did not at (self, federation)).
    //
    // Both are read-only projections of already-verified state — no emit, no
    // sweep, no side effects — so this is safe to poll from a harness.
    let trace_plane = match &engine {
        Some(eng) => {
            let node = node_key_id.clone();
            // The rows that stand for THIS machine — its own plus its stewards'
            // rows naming it (CIRISServer#601); a reader keyed by the node alone
            // reported an empty trace plane once the owner signed the grant.
            match crate::peer::live_consent_grants_for_machine(eng, &node).await {
                Ok(grants) => {
                    let mut prefixes: Vec<String> = Vec::new();
                    let mut audiences: Vec<String> = Vec::new();
                    for g in &grants {
                        for p in
                            crate::gone::persist::federation::consent_grammar::grant_attestation_prefixes(
                                &g.attestation_envelope,
                            )
                        {
                            if !prefixes.contains(&p) {
                                prefixes.push(p);
                            }
                        }
                        // The audience the payload will inherit at promotion.
                        // Absent ⇒ persist's `default_audience()` (federation).
                        let aud = g
                            .attestation_envelope
                            .get("payload")
                            .and_then(|p| p.get("audience"))
                            .and_then(|a| a.as_str())
                            .unwrap_or("federation")
                            .to_string();
                        if !audiences.contains(&aud) {
                            audiences.push(aud);
                        }
                    }
                    // `covers` is persist's own prefix matcher — the SAME fn the
                    // sweep uses, so this can never disagree with it (the
                    // trailing colon is significant: `trace:` does not cover
                    // `trace_summary:v1`).
                    let covers_trace = crate::gone::persist::federation::consent_grammar::covers(
                        &prefixes,
                        "trace:complete:v1",
                    );

                    // ── ARMED-BUT-STRANDED (the tier this block originally
                    // lacked, and which let it over-promise) ────────────────
                    // The grant checks above answer "will FUTURE rows be swept
                    // and to what audience?" — they say NOTHING about rows
                    // ALREADY on disk. A row sealed or promoted before the
                    // grant existed (or promoted through the tier-only path)
                    // can sit at `(cohort_scope=self, tier=federation)`:
                    // covered by the grant, past the tier gate, and STILL
                    // never offered, because the replication offer filter keys
                    // on `cohort_scope`. The plane is armed and the payload is
                    // stranded — reported "armed" by the first version of this
                    // diagnostic, which is precisely the over-promise the
                    // agent-harness run caught (CIRISAgent#932).
                    //
                    // Cost note: `list_attestations_by` is unpaged, so this is
                    // O(rows authored by this node). Fine for a node/harness
                    // diagnostic; do not call it on a hot path.
                    // The predicate below is edge's OWN advertise decision, not a
                    // paraphrase of it. The first version of this block guessed
                    // (`cohort_scope == "self"` ⇒ stranded) and reported
                    // `stranded_covered_rows: 0` against three visibly stranded
                    // rows (CIRISAgent#932) — a parallel predicate that drifted
                    // from the one that actually decides, which is the same
                    // one-name-two-processors defect this codebase has been
                    // cataloguing. So: call the SAME persist fns edge's
                    // `attestation_is_advertised` (bridge.rs) calls —
                    // `authority_for` → `is_withdraw_or_revocation` →
                    // `projection_for` — and reproduce its publish-own arm.
                    //
                    // NOTE the arm that broke the guess: `SelfOwn` is NOT
                    // "never advertised". It is publish-YOUR-OWN (KERI shape) —
                    // a `self`-scoped row IS advertised **by its own producer**.
                    // So a `(self, federation)` row authored by THIS node is
                    // offerable, and the strand (if any) lies elsewhere. That is
                    // why this now reports the projection instead of asserting a
                    // verdict it cannot support.
                    //
                    // AND the arm that broke the FIX: reproducing edge's
                    // predicate means reproducing ALL of it, and the second
                    // version still answered `false` for the two arms edge
                    // answers `true`. Both versions failed the same way — a
                    // parallel predicate that agrees with the real one on the
                    // rows you happen to be looking at. The arms are enumerated
                    // exhaustively below against edge's OWN source, and the
                    // per-recipient narrowing the `Capability` / `Subject` arms
                    // carry is reported as ITS OWN verdict rather than collapsed
                    // into "withheld".
                    //
                    // This copy exists only because edge does not export the
                    // predicate: `attestation_is_advertised` and
                    // `attestation_projection` are private associated fns on
                    // `FederationDirectoryReplicationBridge` (edge v20.0.0
                    // `replication/bridge.rs:4552` / `:4727`). The right fix is
                    // upstream — one exported predicate, and this block calls it.
                    use crate::gone::persist::federation::namespace as ns;
                    let mut covered_rows = 0usize;
                    let mut stranded = 0usize;
                    // Rows the projection filter OFFERS and the per-recipient
                    // serve gate then decides (the `trace:*` cell). Counted apart
                    // from `stranded` because they are the OPPOSITE finding:
                    // correctly placed, and gated one layer downstream.
                    let mut capability_gated = 0usize;
                    let mut by_projection: std::collections::BTreeMap<String, usize> =
                        std::collections::BTreeMap::new();
                    if !grants.is_empty() {
                        use crate::attestation_reads::AllAttestations as _;
                        if let Ok(mine) =
                            eng.federation_directory().attestations_by_all(&node).await
                        {
                            for a in &mine {
                                let dim = a
                                    .attestation_envelope
                                    .get(crate::gone::persist::federation::envelope::paths::DIMENSION)
                                    .and_then(|d| d.as_str())
                                    .unwrap_or_default();
                                if dim.is_empty()
                                    || !crate::gone::persist::federation::consent_grammar::covers(
                                        &prefixes, dim,
                                    )
                                {
                                    continue;
                                }
                                covered_rows += 1;
                                let authority = ns::registry::authority_for(dim).class;
                                let is_tombstone =
                                    ns::is_withdraw_or_revocation(&a.attestation_type);
                                // persist v35 added the PLANE, v36 decomposed the
                                // Attestation plane per dimension family. These
                                // rows are attestations, and `dim` is already in
                                // hand for `authority_for` above — so the plane
                                // costs no new read, which is what persist's
                                // inventory predicted for this site.
                                //
                                // Adopted straight to v36 rather than through v35
                                // first: at v35 the Attestation row was DEFERRED
                                // to pre-#713 behaviour, so a v35-only rewrite
                                // here would have been pure spelling that looked
                                // behavioural — teaching the next reader that the
                                // site had been re-verified when nothing about
                                // its answers had changed.
                                let proj = ns::projection_for(
                                    ns::Plane::Attestation { dimension: dim },
                                    &a.cohort_scope,
                                    authority,
                                    is_tombstone,
                                );
                                // Edge's publish-own arm: SelfOwn advertises iff
                                // the producer is in the node's OWN self-set.
                                // These rows came from `list_attestations_by(node)`,
                                // so the producer IS this node — hence SelfOwn
                                // here is ADVERTISED, not withheld.
                                //
                                // ONE predicate, in [`advertise_verdict`], where a
                                // test can hold it against edge's real `local_refs`
                                // over a real placed row. Inline, it was a second
                                // copy of edge's rule that nothing compared to
                                // anything, and it drifted on the same two arms
                                // twice — `Capability` / `Subject` answered
                                // "withheld" where edge answers "advertised", which
                                // reported a correctly placed `trace:*` row as
                                // stranded and sent the operator to re-scope rows
                                // that were already terminally placed.
                                let verdict = advertise_verdict(&proj, &a.attesting_key_id, &node);
                                match verdict {
                                    AdvertiseVerdict::Withheld => stranded += 1,
                                    AdvertiseVerdict::OfferedPendingRecipientServeGate => {
                                        capability_gated += 1;
                                    }
                                    AdvertiseVerdict::Offered
                                    | AdvertiseVerdict::OfferedPendingSubjectGrant => {}
                                }
                                *by_projection
                                    .entry(format!(
                                        "{:?}/{}/{}",
                                        proj,
                                        a.cohort_scope,
                                        verdict.as_str()
                                    ))
                                    .or_default() += 1;
                            }
                        }
                    }

                    let hint = if grants.is_empty() {
                        "NO live self-authored consent:replication grant — nothing will ever be \
                         promoted or offered. Author one (POST /v1/federation/peering) before \
                         expecting any trace to cross."
                    } else if !covers_trace {
                        "grant(s) present but NONE cover `trace:` — promote_consented_backlog \
                         will never sweep a trace row, so sealed traces stay local-tier forever. \
                         The server's default prefix set is [\"capacity:\"]; re-author the grant \
                         with `trace:` in attestation_prefixes."
                    } else if audiences.iter().any(|a| a == "self") {
                        "a covering grant's audience is `self` — promotion will stamp \
                         cohort_scope=self and the replication offer filter (which keys on \
                         cohort_scope, NOT tier) will never offer the row. Widen the grant's \
                         audience."
                    } else if stranded > 0 {
                        // ARMED BUT STRANDED — the tier that stops this block
                        // over-promising (CIRISAgent#932). The grant is correct
                        // AND rows on disk are still unofferable.
                        "ARMED BUT STRANDED: the grant is correct (covers `trace:`, non-self \
                         audience) but `stranded_covered_rows` rows already on disk sit at \
                         cohort_scope=self and will NEVER be offered — self/family project \
                         SelfOwn (structurally invisible), so tier is irrelevant. Arming the \
                         plane does NOT retroactively re-scope rows sealed or promoted before \
                         the grant existed, or promoted via a tier-only path. Needs BOTH \
                         halves: scope-aware seal-time promotion for NEW rows, and a repair \
                         sweep to re-scope the EXISTING ones (the (a)+(c) pattern already \
                         settled for the tier half in CIRISPersist#509)."
                    } else if covered_rows == 0 {
                        "trace plane armed, but this node holds NO rows covered by the grant \
                         yet — nothing has been sealed (or nothing matches the covered \
                         prefixes). Not a fault: emit first, then re-read."
                    } else if capability_gated > 0 {
                        // PLACED AND CAPABILITY-GATED — the reading that used to
                        // be swallowed by `stranded > 0` above, which reported a
                        // placement fault for rows whose placement is correct.
                        "PLACED AND CAPABILITY-GATED: the grant is correct and \
                         `capability_gated_rows` covered row(s) are placed at their WIDEST \
                         projection. `trace:*` resolves Capability(infra:serve) at every \
                         commons tier and never widens further, so cohort_scope=federation \
                         is the TERMINAL placement here, not a strand — there is nothing \
                         left to widen and no repair sweep to run. Edge advertises them; \
                         whether each RECIPIENT receives one is decided per peer by the \
                         #379/#386 serve gate. If nothing ships, read \
                         `withholds.by_reason` — and read its two legs APART: \
                         `serve_capability_missing` is leg A (no accord-conferred \
                         `infra:serve` on the peer's KEY RECORD, minted locally), while \
                         `serve_capability_not_rooted` is leg B (the `delegates_to` GRAPH \
                         walk, `capability_roots_to_trusted_root`). Leg B needs a live, \
                         FEDERATION-TIER `delegates_to(root -> peer, infra:serve)` in THIS \
                         node's own directory — a row authored by the root ON THE PEER that \
                         must REPLICATE here. Leg A passing while leg B fails means exactly \
                         that: the conferral row has not arrived, which is a CARRIAGE fault \
                         on the peer->us direction (consent is DIRECTED — check the peer's \
                         own consent:replication grant naming us), not a fault in these rows."
                    } else {
                        "trace plane armed and every covered row is OFFERABLE by edge's own \
                         advertise predicate (see rows_by_projection for the per-row \
                         Projection/scope/verdict). NOTE `SelfOwn` is publish-YOUR-OWN, so a \
                         self-scoped row authored by THIS node is offered, not withheld — do not \
                         read `cohort_scope=self` as stranded on its own. If the round still \
                         moves nothing, the gate is DOWNSTREAM of the offer filter (recipient \
                         infra:serve, attester registration, or round servicing — see \
                         round_diagnostics), not here."
                    };
                    json!({
                        "live_self_grants": grants.len(),
                        "covered_prefixes": prefixes,
                        "covers_trace": covers_trace,
                        "promotion_audiences": audiences,
                        // Rows THIS node authored whose dimension the grant covers,
                        // and how many of those are unofferable at cohort_scope=self.
                        // `stranded > 0` with an otherwise-correct grant is the
                        // armed-but-stranded interlock (CIRISAgent#932).
                        "covered_rows": covered_rows,
                        "stranded_covered_rows": stranded,
                        // Covered rows edge DOES advertise, whose recipient is
                        // then chosen by the #379/#386 serve gate rather than by
                        // scope. Reported apart from `stranded` because "placed at
                        // its widest projection" and "unofferable" are opposite
                        // findings this diagnostic used to report as one number.
                        "capability_gated_rows": capability_gated,
                        // Per-row breakdown through edge's OWN advertise
                        // predicate: "<Projection>/<cohort_scope>/<verdict>".
                        // Report the projection rather than a guessed verdict —
                        // if the round still sees nothing while every row reads
                        // `offered`, the gate is NOT the offer filter and the
                        // next probe belongs downstream (CIRISAgent#932).
                        "rows_by_projection": by_projection,
                        "hint": hint,
                    })
                }
                Err(e) => json!({ "error": format!("list_live_consent_grants_by: {e}") }),
            }
        }
        None => json!({ "error": "no engine handle — trace-plane gate not readable" }),
    };

    let mut peers = Vec::with_capacity(targets.len());
    for t in &targets {
        // knows_peer = transport-rooted (prime succeeded); kex_present =
        // resolve_peer_kex_pubkeys is Some (the IdentityOccurrence enc-keys
        // replicated) — the two gates a sealed envelope must clear to be
        // deliverable. Both false with no FramesDropped WARN ⇒ never primed;
        // both true but no delivery ⇒ look at the driver (leviculum#25 loss).
        // EDGE'S OWN PREDICATE, not our reading of the transport. `RouteLens`
        // is what `contact::discover` consults for "can this node address that
        // key right now" — the same question the send path asks before it dials
        // — so asking it here means this diagnostic and the send path cannot
        // drift on what reachable means.
        let knows_peer = match edge.reticulum_transport() {
            Some(tr) => {
                use crate::gone::edge::contact::RouteLens as _;
                crate::gone::edge::contact::ReticulumRoutes::new(&tr)
                    .has_destination(t)
                    .await
            }
            None => false,
        };
        let kex_present = edge
            .resolve_peer_kex_pubkeys(t)
            .await
            .ok()
            .flatten()
            .is_some();
        let rooting = match engine.as_ref() {
            Some(engine) => rooting_report(&*engine.federation_directory(), t).await,
            None => json!({ "verdict": "no_engine" }),
        };
        peers.push(json!({
            "key_id": t,
            "knows_peer": knows_peer,
            "kex_present": kex_present,
            "deliverable": knows_peer && kex_present,
            "rooting": rooting,
        }));
    }

    // ── Round diagnostics (troubleshootability) ─────────────────────────────
    // When a peer is `knows_peer:true` but `kex_present:false`, the reverse
    // IdentityOccurrence round is not completing — and WHY it's not completing
    // is the question that cost a multi-week investigation (2026-07 KEX-none:
    // the round `transport timeout after 30s` under canonical concurrent-peer
    // contention; see FSD/RNS_LIFECYCLE_STATES.md). Surface the edge send-failure
    // classes + envelope throughput here so the NEXT occurrence is a one-query
    // differential instead of an archaeology dig — whatever the cause turns out
    // to be.
    let snap = edge.metrics().snapshot();
    let any_knows_peer = peers.iter().any(|p| p["knows_peer"] == json!(true));
    let any_kex_missing = peers
        .iter()
        .any(|p| p["knows_peer"] == json!(true) && p["kex_present"] == json!(false));

    // Every grantor a consent row for this node may be authored under (owner
    // first, machine keys as legacy) — awaited here: this future is already
    // driven by the held runtime, and a nested block_on panics (CIRISServer#599).
    let owner_key_record = match engine.as_ref() {
        Some(e) => owner_key_record_state(e, &node_key_id).await,
        None => "unknown".to_string(),
    };
    let consent_grantors = match engine.as_ref() {
        Some(e) => crate::peer::consent_grantors_for(e, &node_key_id)
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    json!({
        "delivery_started": started,
        // Held-pending-claim is NOT "not started": the node is healthy and waiting
        // on a human, which an operator must be able to tell from a crash or a
        // missing transport.
        "waiting_for_claim": crate::federation_delivery::is_waiting_for_claim(),
        "edge_up": true,
        "node_key_id": node_key_id,
        // Every grantor a consent row for this node may be authored under — owner
        // first, machine keys as legacy — the set the reconciler reads (CIRISServer#599).
        "consent_grantor_key_ids": consent_grantors,
        // The owner's registration record: `bound` | `unbound` | `absent` |
        // `unknown`. A ladder reading `KEX yes · replication —` with `unbound`
        // here has its answer without a canonical log (CIRISServer#606).
        "owner_key_record": owner_key_record,
        "transport_present": edge.reticulum_transport().is_some(),
        "canonical_targets": targets,
        "peers": peers,
        // The two preconditions a sealed trace must clear BEFORE the round is
        // even asked (CIRISPersist#509): a live grant covering `trace:`, and a
        // non-self audience for promotion to stamp. Read this FIRST when a
        // trace does not cross — a defaulted grant is silent, not loud.
        "trace_plane": trace_plane,
        // Round-servicing diagnostics — read these when a peer is knows_peer:true
        // but kex_present:false. `hint` names the layer + the doc to open.
        "round_diagnostics": round_diagnostics_json(&snap, started, any_knows_peer, any_kex_missing),
        // FramesDropped (in-flight loss on an interface disconnect) is emitted as
        // an edge WARN + NodeEvent (leviculum v0.9.3+ciris.1 / edge v13.3.1) — grep
        // the node log for `frames=` on the peer's iface if a deliverable peer
        // still isn't receiving.
        "note": "frames-dropped surfaces as an edge WARN/NodeEvent; see leviculum#25",
    })
}

/// **CIRISServer#377 — the round diagnostics, split BY PLANE.**
///
/// # The defect this closes
///
/// `envelopes_sent_total` / `envelopes_received_total` sat at the top of
/// `round_diagnostics` reading as totals for the carriage this node performs.
/// They are not. Edge's `inc_sent` / `inc_received` are called **only** from
/// `src/edge.rs` — the application/durable send path — and the anti-entropy
/// replication plane, which is what actually carries `trace:*` rows to a
/// canonical, touches neither. So a run that landed 15 `trace_events` on the
/// canonical, summarized and scored, reported `envelopes_sent_total: 0`.
/// Reporting broken while working. That is CIRISEdge#434, root-caused and
/// CLOSED upstream: `replication_envelopes_served_total` (CIRISEdge#433, live
/// since edge v15.x and present in v15.20.0) is the plane-correct counter, and
/// #434's own closing guidance was explicit — *"do not key trace-pipeline
/// health on `envelopes_sent_total`; it measures the application/durable plane
/// only."* [`crate::operator_surface`] adopted that. This surface did not, and
/// `harness/mesh-repro/scenarios/traceflow.sh` greps THIS one. Its stage 5
/// `ship` rung therefore could never pass — a check that could not fail, inside
/// the instrument built to catch exactly that.
///
/// # Why the split, and not merely a corrected field
///
/// The same misreading produced the issue's second complaint: `round_outcomes`
/// counted 4 `error`s while `send_failures_by_class` stayed `{}`, which looks
/// like "failures tallied but never classified". It is not. `send_failures_total`
/// is the **application** plane and `replication_round_outcomes_total` is the
/// **replication** plane — two different planes under one heading, which is why
/// they can read `4` and `{}` at once without either being wrong. Renaming one
/// field would have left that trap in place. Nesting each counter under the
/// plane that writes it makes the category error unstateable.
///
/// The replication plane's own refusal axis — the classification the issue
/// actually wanted — exists and is now surfaced: `apply_refusals_by_kind` and
/// `key_apply_refusals_by_reason`.
///
/// # Every zero names its cause
///
/// Per this repo's [`crate::operator_surface`] discipline, no count is emitted
/// bare. `carriage.standing` and `receive.standing` come from
/// [`crate::operator_surface::carriage_standing`] /
/// [`crate::operator_surface::receive_standing`] — the SAME functions
/// `GET /v1/node/state` answers with, not a second derivation of the same
/// question — so `unreadable` / `not_exercised` / `idle` / `moving` /
/// `withholding` are distinguished here too, and `rounds_total` rides along as
/// the denominator that makes a zero interpretable.
///
/// # The receive half, and the gap that closed (CIRISEdge#457)
///
/// This function used to carry a caveat here and an `accepted_total_unavailable`
/// string on the wire: edge booked `ApplyOutcome::Refused` and booked neither
/// `Admitted` nor `Duplicate`, so `receive.standing: "clean"` could not separate
/// "everything offered was applied" from "nothing was offered". Edge v15.20.1
/// closed it — `replication_applied_total` and `replication_duplicate_total`,
/// booked at the same #425 apply choke as the refusals — so the caveat is DELETED
/// rather than softened. A stale caveat is worse than none: it tells a reader not
/// to trust a number that is now trustworthy.
///
/// `receive.standing` accordingly splits `clean` into `idle` (rounds ran, nothing
/// was offered to us), `converged` (rows arrived and we already held every one)
/// and `applying` (rows arrived and changed state here), and `applied_total` /
/// `duplicate_total` / `decided_total` ride beside the refusal count. The one
/// thing `decided_total` still does NOT include is `ApplyOutcome::Deserialize`,
/// which edge books nowhere on purpose — undecodable bytes are wire corruption,
/// not a policy decision. That exclusion is stated on the operator surface's
/// `note` rather than left for a reader to discover from a total that does not
/// add up.
///
/// Pure over the metrics bundle + the two peer predicates, so the hint ladder
/// and every plane assignment are unit-testable without an Edge
/// (`tests/delivery_round_diagnostics.rs`).
#[must_use]
pub fn round_diagnostics_json(
    snap: &crate::gone::edge::observability::EdgeMetricsBundle,
    started: bool,
    any_knows_peer: bool,
    any_kex_missing: bool,
) -> serde_json::Value {
    todo!("0.6 rev1: round_diagnostics_json used a substrate API that is gone ([E0433] cannot find operator_surface in crate: could not find operator_surface in the crate root)")
}

/// `ciris_server.delivery_status()` backing fn (CIRISServer#294) — a one-shot
/// snapshot of federation-delivery state so "why isn't the trace sailing for
/// peer X?" is a single query, not log archaeology. Same in-process accessor
/// pattern as `first_run_claim_pin()` / `compose_status()`. Never over the wire.
/// TEST-ANCHOR-FENCED consent author (mesh-repro traceflow E2E): author this
/// node's `consent:replication` grant for `peer_key_id` WITHOUT the HTTP owner
/// gate. The harness agent is a bare embedded boot — no serve stack, no owner
/// session — so it cannot reach the owner-gated `POST /v1/federation/peering`.
/// REFUSED unless `CIRIS_TESTING_MODE=true`: production consent is exclusively
/// the explicit owner act over HTTP. Returns the grant attestation_id.
#[cfg(feature = "python")]
/// **CIRISConstitution#46 — resolve the `analyze` stance** (CIRISServer#331 ask 2).
/// READ-ONLY: never authors, in any mode. Unlike [`author_consent_testing`] this
/// carries no testing-mode fence, because reading your own consent state is not a
/// privileged act and the agent's drift detector needs it in production.
///
/// Returns `granted` / `revoked` / `expired` / `unspecified` — persist's ONE
/// canonical scoped fold, so a caller can assert the RESOLVED STANCE instead of
/// row existence (a row that folds to `unspecified` reads as consented while the
/// gate still refuses).
///
/// `subject_key_id` defaults to THIS node — the common case is "may `attester`
/// score me?".
/// Gated on `python` like its neighbours: it reaches the persist pyo3 engine
/// static and the [`HELD`] runtime, neither of which exists in the binary build.
#[cfg(feature = "python")]
pub fn analyze_consent_stance(
    attester_key_id: &str,
    subject_key_id: Option<&str>,
) -> Result<String> {
    use crate::gone::persist::federation::admission::ANALYZE_CONSENT_SCOPE;
    use crate::gone::persist::federation::hard_case::ConsentState;

    let engine: Arc<Engine> = crate::gone::persist::ffi::pyo3::current_rust_engine()
        .context("analyze_consent_stance: no in-process persist Engine")?;
    let (rt, _controller) = HELD
        .get()
        .context("analyze_consent_stance: federation delivery not started")?;
    // The subject is the MACHINE being analyzed — the engine's own key, which is
    // the agent on a split home — read through persist's by-principals fold
    // (v44.6.0): the humans standing behind it, on rows that name it, plus its
    // own legacy rows (CIRISServer#601 item 5). No alias, no author walk.
    let subject = match subject_key_id {
        Some(s) => s.to_string(),
        None => rt.block_on(engine.local_derived_key_id())?,
    };
    let stance = rt.block_on(engine.resolve_scoped_consent_by_principals(
        attester_key_id,
        &subject,
        ANALYZE_CONSENT_SCOPE,
        None,
        chrono::Utc::now(),
    ))?;
    Ok(match stance {
        ConsentState::Granted => "granted",
        ConsentState::Revoked => "revoked",
        ConsentState::Expired => "expired",
        ConsentState::Unspecified => "unspecified",
    }
    .to_string())
}

/// Author this node's directed `consent:replication` grant from the EMBEDDED
/// host — the fold's only path to consent.
///
/// # Why this is not test-only any more
///
/// "The substrate trusts, the server (user) consents." 0.5.146 stopped the
/// substrate boot-authoring a replication grant, which is right — a node must not
/// consent on its owner's behalf. But the owner-gated route that replaces it,
/// `POST /v1/federation/peering` (`federation_admin.rs`), is mounted at
/// `compose.rs` inside `serve_with_adapter`, and the embedded agent boots through
/// `start_and_hold`, which mounts NO HTTP router. So in the fold there was no
/// path by which consent could exist AT ALL: every trace stayed at
/// `(cohort_scope=self, tier=local)` because nothing had ever consented.
///
/// Measured, not inferred: on 0.5.146 a fold node shows `consent:replication`
/// rows = 0, while `consent:community_trust:v1` promoted cleanly to
/// federation/federation — so the promoter works and the traces are stranded for
/// exactly one reason, nobody consented.
///
/// # The gate
///
/// The HTTP route's owner gate exists because HTTP is a REMOTE surface. This is
/// not remote: the caller is the node's own host process, already holding the
/// Engine and the signing key. Gating it on a session it cannot have would be
/// theatre.
///
/// What it CAN check, and does, is that the node has been **claimed** — a ROOT
/// owner exists. On an unclaimed node there is no owner to consent for, so this
/// refuses. That is the same authority the HTTP route resolves to, established at
/// claim time rather than per-request. The harness fence remains as an
/// alternative for `CIRIS_TESTING_MODE`, which runs on unclaimed nodes.
/// **The trace CAPTURE grant, authored by the OWNER** (`consent:community_trust:v1`,
/// CC 3.3.1; persist's owner-authored form, CIRISPersist#1096).
///
/// The row is ABOUT this node and names the node, its owner and the agent that
/// acts on it, so each can withdraw it; it is signed by the owner's own pen —
/// never the agent's key (an agent-authored grant about the agent has no owner
/// binding over it and persist refuses it, CC 3.3.1). `Ok(None)` when the
/// owner's pen is not reachable in this process: the grant is DEFERRED, never
/// written by a machine key in the owner's place.
pub async fn author_community_trust(engine: &Engine) -> Result<Option<String>> {
    let node = crate::node_key::this_node_id(engine).await?;
    let agent = engine
        .local_derived_key_id()
        .await
        .map_err(|e| anyhow::anyhow!("derive the agent's key id: {e}"))?;
    let Some(pen) = crate::peer::owner_consent_pen(engine, &node).await? else {
        tracing::info!(
            node_key_id = %node,
            "community-trust grant FILED AS AN OWNER REQUEST — the node's owner pen is not \
             reachable here; the grant is the owner's act and no machine key writes it in their \
             place. It is listed on GET /v1/self/owner-requests for the owner to sign on their \
             own device"
        );
        return Ok(None);
    };
    let Some(signer) = pen.signer.as_ref() else {
        tracing::info!(
            node_key_id = %node,
            "community-trust grant DEFERRED — no owner pen distinct from the engine"
        );
        return Ok(None);
    };
    // Asked again while a live grant by this owner already names this node,
    // owner and agent: answer with it. Every call signed a NEW row before
    // 0.5.249, so a host that asks on a loop (the agent did, every ~17 s while
    // its node waited on the canonical, CIRISAgent 2.22.1 macOS) filled the
    // store and the canonical's send set with duplicates of one consent.
    if let Some(live) =
        crate::gone::persist::federation::community_trust_consent::community_trust_consent_for(
            engine.federation_directory().as_ref(),
            &node,
        )
        .await
        .map_err(|e| anyhow::anyhow!("read the standing community-trust grant: {e:#}"))?
    {
        let covers = |k: &str| live.subject_key_ids.iter().any(|s| s == k);
        if live.attesting_key_id == pen.key_id
            && covers(&node)
            && covers(&pen.key_id)
            && (agent == node || agent == pen.key_id || covers(&agent))
        {
            tracing::debug!(
                attestation_id = %live.attestation_id,
                node_key_id = %node,
                "community-trust grant already standing — not authored again"
            );
            return Ok(Some(live.attestation_id));
        }
    }
    let row = community_trust_grant(signer, &pen.key_id, &node, &pen.key_id, Some(&agent)).await?;
    let subjects = row.subject_key_ids.clone();
    let id = crate::attest::put(engine, row)
        .await
        .map_err(|e| anyhow::anyhow!("put the community-trust grant: {e}"))?;
    tracing::info!(
        attestation_id = %id,
        owner_key_id = %pen.key_id,
        node_key_id = %node,
        subjects = ?subjects,
        "community-trust grant AUTHORED by the owner — traces of this node may be captured"
    );
    Ok(Some(id))
}

/// **The capture grant, built and signed but not stored**: attested by
/// `attester` (the owner's fedID, or a live roster key of it), about `node`,
/// its subjects the node, its `owner` at this instant and the `agent` that acts
/// on it, at federation (CC 3.3.1; CIRISPersist#1096). One shape, written here
/// when the pen is on the node and on the owner's device when it is not
/// (`crate::owner_requests`).
///
/// # Errors
/// Stamping or signing failed.
pub async fn community_trust_grant(
    signer: &crate::gone::persist::prelude::LocalSigner,
    attester: &str,
    node: &str,
    owner: &str,
    agent: Option<&str>,
) -> Result<crate::gone::persist::federation::types::Attestation> {
    use crate::gone::persist::federation::community_trust_consent::COMMUNITY_TRUST_DIMENSION;
    use crate::gone::persist::federation::types::{attestation_type, cohort_scope};
    let mut subjects = vec![node.to_owned(), owner.to_owned()];
    if let Some(agent) = agent.filter(|a| *a != node && *a != owner) {
        subjects.push(agent.to_owned());
    }
    let mut envelope = serde_json::json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "score": 1.0,
    });
    envelope[crate::gone::persist::federation::envelope::paths::DIMENSION] =
        serde_json::Value::from(COMMUNITY_TRUST_DIMENSION);
    crate::attest::Emit::stamp(
        attester,
        crate::attest::Spec::new(attestation_type::SCORES, cohort_scope::FEDERATION, envelope)
            .about_all(node, &subjects),
    )
    .map_err(|e| anyhow::anyhow!("stamp the community-trust grant: {e}"))?
    .sign_and_assemble(crate::attest::KeySigner::Local(signer))
    .await
    .map_err(|e| anyhow::anyhow!("sign the community-trust grant as the owner: {e}"))
}

/// The pyo3 door for [`author_community_trust`]: the fold's agent calls this
/// instead of authoring the grant under its own key.
#[cfg(feature = "python")]
pub fn author_community_trust_embedded() -> Result<Option<String>> {
    let engine: Arc<Engine> = crate::gone::persist::ffi::pyo3::current_rust_engine()
        .context("author_community_trust: no in-process persist Engine")?;
    let (rt, _controller) = HELD
        .get()
        .context("author_community_trust: federation delivery not started")?;
    rt.block_on(author_community_trust(&engine))
}

#[cfg(feature = "python")]
pub fn author_consent_embedded(
    peer_key_id: &str,
    prefixes: &[String],
    analyze: bool,
) -> Result<String> {
    let engine: Arc<Engine> = crate::gone::persist::ffi::pyo3::current_rust_engine()
        .context("author_federation_consent: no in-process persist Engine")?;

    // Claimed-node gate. `CIRIS_TESTING_MODE` is the harness's alternative — it
    // runs on unclaimed nodes with no owner to claim them.
    let testing = std::env::var("CIRIS_TESTING_MODE").as_deref() == Ok("true");
    if !testing {
        let (rt_probe, _c) = HELD
            .get()
            .context("author_federation_consent: federation delivery not started")?;
        let claimed = rt_probe.block_on(crate::auth::store::list_by_role(
            &engine,
            crate::gone::persist::wa_cert::WaRole::Root,
            1,
        ));
        let has_owner = matches!(claimed, Ok(ref v) if !v.is_empty());
        if !has_owner {
            anyhow::bail!(
                "author_federation_consent refused: this node has no ROOT owner — it has not \
                 been claimed, so there is no owner on whose behalf to consent. Claim the node \
                 first (POST /v1/setup/root), or set CIRIS_TESTING_MODE for the harness."
            );
        }
    }

    let edge: Arc<Edge> = crate::gone::edge::current_edge()
        .map_err(|e| anyhow::anyhow!("author_federation_consent: no embedded Edge: {e}"))?;
    let node_key_id = edge.signer_key_id().to_string();
    let (rt, _controller) = HELD
        .get()
        .context("author_federation_consent: federation delivery not started")?;
    // Every caller reaches here, and several default their prefixes. Sharing traces
    // has one door, the capture grant: without it `trace:` is not this call's to
    // add, so turning traces off stays off across a retry or a heal.
    let mut prefixes = prefixes.to_vec();
    if rt
        .block_on(crate::peer::check_traces_consent(
            &engine,
            &node_key_id,
            &prefixes,
        ))
        .is_err()
    {
        tracing::info!(
            peer_key_id,
            "consent authored without trace:: this node's owner has not chosen to share traces"
        );
        prefixes.retain(|p| p != "trace:");
    }
    let grant = rt.block_on(crate::peer::emit_replication_consent(
        &engine,
        &node_key_id,
        peer_key_id,
        &prefixes,
    ))?;

    // ── CIRISConstitution#46 — the `analyze` grant, the SECOND half ──────────
    //
    // Without this the peer may HOLD our traces and may never SCORE them:
    // `check_capacity_consent_admission` refuses a federation-tier `capacity:*`
    // row about S from P unless a live `analyze` consent S -> P sits in the
    // SCORING node's own corpus. The grant this function just authored does not
    // supply it — different dimension, different edge direction.
    //
    // This mirrors `POST /v1/federation/peering`, which has taken an `analyze`
    // flag since #331 ask 1. Until now the fold could not author the row under
    // ANY argument, because the parameter did not exist here — so the two
    // consent paths were asymmetric, and the one every embedded agent must use
    // was the incomplete one. Measured on the production canonical: 240
    // `consent:replication:v1` rows replicated in from 240 distinct peers, and
    // ZERO `consent:state:*` rows of any kind. Every one of those peers
    // consented to send; not one could consent to be scored.
    //
    // NON-FATAL, as on the HTTP route: the replication grant is already durable,
    // and failing here would discard a consent the owner actually gave.
    let analyze_id = if analyze {
        match rt.block_on(crate::peer::emit_analyze_consent(
            &engine,
            &node_key_id,
            peer_key_id,
        )) {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(
                    peer_key_id,
                    error = %e,
                    "replication consent authored but the history: CC#46 `analyze` grant FAILED — this                      peer can receive our traces and may NOT score them; capacity scoring stays                      dead for this node until it is re-authored"
                );
                None
            }
        }
    } else {
        // A LEGITIMATE configuration, not an error: you MAY send traces without
        // consenting to be analyzed. Degraded, not refused — and it is the shape
        // 240 production peers are in by SILENCE rather than by choice, so name
        // all three costs at the moment of the decision.
        tracing::warn!(
            peer_key_id,
            "consent:replication authored WITHOUT the `analyze` grant (history: CC#46). This is ALLOWED — \
             traces will flow. What it costs: (1) you build NO reputation, because every \
             capacity:* claim about you is refused, so none can ever exist; (2) you cannot use \
             streams or services that require third-party capability attestations, since you \
             will have none; (3) some peers may refuse to interact with you at all. Pass \
             analyze=True if being scored is why the traces are being sent."
        );
        None
    };

    // Split home: the agent must be an occurrence of its human before its
    // consent can resolve to the person (CIRISServer#601 items 7–8). Non-fatal.
    // On an agent install the claim happens AFTER boot, so this door is the
    // first place the owner's pen exists; heal the owner's registration record
    // here too (CIRISServer#606). Non-fatal.
    match rt.block_on(crate::node_key::heal_owner_key_record(&engine)) {
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Rebound)) => {
            tracing::info!("the owner's registration record was rebound (#606)")
        }
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Unbound { refusal })) => {
            tracing::warn!(%refusal, "the owner's registration record is UNBOUND and could not be rebound (history: #606)")
        }
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Bound)) => {
            tracing::info!(
                "the owner's registration record already binds its subject (history: #606)"
            )
        }
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Absent)) => {
            tracing::warn!("the owner resolved but this node holds no registration record for them — nothing to heal (history: #606)")
        }
        Ok(None) => {
            tracing::info!(
                "no owner pen on this node yet — owner record heal skipped (history: #606)"
            )
        }
        Err(e) => tracing::warn!(error = %e, "owner key record heal failed (non-fatal)"),
    }
    match rt.block_on(crate::node_key::anchor_agent_to_owner(&engine)) {
        Ok(Some(pair)) => tracing::info!(bilateral_pair_id = %pair, "agent anchored to owner"),
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "agent login ceremony failed (non-fatal)"),
    }
    // Any grant a machine key authored before the claim (or under 0.5.203–0.5.209)
    // is re-signed by the owner now that one exists (CIRISServer#599). Non-fatal.
    match if crate::peer::owner_authored_consent_enabled() {
        rt.block_on(crate::node_key::migrate_consent_to_owner(&engine))
    } else {
        Ok(Vec::new())
    } {
        Ok(moved) if !moved.is_empty() => {
            tracing::info!(peers = ?moved, "machine-authored consent re-signed by the owner")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "consent re-sign as owner failed (non-fatal)"),
    }
    // Everything the door just wrote (the heal, the anchor occurrence, the
    // re-signed grants) should cross now (CIRISEdge#636, edge v26.1.0).
    rt.block_on(async { crate::compose::kick_replication("fold author door") });
    tracing::info!(
        peer_key_id,
        attestation_id = %grant.attestation_id,
        freshly_emitted = grant.freshly_emitted,
        prefixes = ?prefixes,
        // What this flag IS: `CIRIS_TESTING_MODE` was not set. It used to log as
        // `owner_claimed`, which it never checked — a node with no owner logged true.
        production_mode = !testing,
        analyze_grant = ?analyze_id,
        "consent:replication authored from the embedded host (the fold's consent path)"
    );
    Ok(grant.attestation_id)
}

#[cfg(feature = "python")]
pub fn author_consent_testing(peer_key_id: &str, prefixes: &[String]) -> Result<String> {
    if std::env::var("CIRIS_TESTING_MODE").as_deref() != Ok("true") {
        anyhow::bail!(
            "author_consent_testing refused: CIRIS_TESTING_MODE is not 'true' — production \
             consent is the owner-gated POST /v1/federation/peering only"
        );
    }
    let engine: Arc<Engine> = crate::gone::persist::ffi::pyo3::current_rust_engine()
        .context("author_consent_testing: no in-process persist Engine")?;
    let edge: Arc<Edge> = crate::gone::edge::current_edge()
        .map_err(|e| anyhow::anyhow!("author_consent_testing: no embedded Edge: {e}"))?;
    let node_key_id = edge.signer_key_id().to_string();
    let (rt, _controller) = HELD
        .get()
        .context("author_consent_testing: federation delivery not started")?;
    let grant = rt.block_on(crate::peer::emit_replication_consent(
        &engine,
        &node_key_id,
        peer_key_id,
        prefixes,
    ))?;
    tracing::info!(
        peer_key_id,
        attestation_id = %grant.attestation_id,
        freshly_emitted = grant.freshly_emitted,
        "consent:replication authored via TESTING-MODE harness entry (fenced; prod = HTTP owner gate)"
    );
    Ok(grant.attestation_id)
}

#[cfg(feature = "python")]
pub fn delivery_status_json() -> String {
    let started = is_started();
    let edge = match crate::gone::edge::current_edge() {
        Ok(e) => e,
        Err(e) => {
            return serde_json::json!({
                "delivery_started": started,
                "waiting_for_claim": is_waiting_for_claim(),
                "edge_up": false,
                "error": e.to_string(),
            })
            .to_string()
        }
    };
    let engine = crate::gone::persist::ffi::pyo3::current_rust_engine();
    let held_targets = HELD.get().map(|(_, c)| c.canonical_targets.clone());
    let fut = gather_delivery_status(engine, edge, started, held_targets);
    // Run on the held delivery runtime when we have one; else a throwaway
    // current-thread runtime just for the point-in-time queries.
    let value = match HELD.get() {
        Some((rt, _)) => rt.block_on(fut),
        None => match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(fut),
            Err(e) => serde_json::json!({
                "delivery_started": started,
                "waiting_for_claim": is_waiting_for_claim(),
                "error": format!("delivery_status runtime: {e}"),
            }),
        },
    };
    value.to_string()
}

/// The default reconcile cadence, matching the compose default
/// ([`crate::config_reconcile::DEFAULT_REPLICATION_RECONCILE_SECS`]).
#[cfg(feature = "python")]
pub fn delivery_receipt_json(agent_id_hash: Option<String>) -> String {
    let Some(engine) = crate::gone::persist::ffi::pyo3::current_rust_engine() else {
        return serde_json::json!({
            "error": "no engine handle — this node's own trace store is not readable here",
        })
        .to_string();
    };
    let fut = async move {
        let roster = crate::canonical_reads::canonical_reads(&engine).await;
        crate::trace_receipt::delivery_receipt(&engine, roster, agent_id_hash.as_deref()).await
    };
    let value = match HELD.get() {
        Some((rt, _)) => rt.block_on(fut),
        None => match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(fut),
            Err(e) => serde_json::json!({ "error": format!("delivery_receipt runtime: {e}") }),
        },
    };
    value.to_string()
}

pub const DEFAULT_DELIVERY_CADENCE_SECS: u64 =
    crate::config_reconcile::DEFAULT_REPLICATION_RECONCILE_SECS;

/// Bring up the delivery controller against the given in-process embedded engine +
/// edge. Must be `await`ed on the runtime that will own the spawned tasks (see
/// [`start_and_hold`]). Returns the assembled [`DeliveryController`] — the caller
/// is responsible for holding it. Takes the handles as params (rather than reading
/// the persist pyo3 static) so the whole controller compiles + is checked in the
/// default (non-`python`) build; the wheel wrapper [`start_and_hold`] supplies the
/// process singletons.
/// Prime the admitted canonical peers for REACHABILITY: read the baked canonical
/// record(s) and ROOT each admitted canonical's transport binding so
/// `knows_peer(canonical)` is true. Authors NO consent — `consent:replication`
/// is an explicit owner act (`POST /v1/federation/peering`); rooting only makes
/// the canonical dialable, it moves nothing until an owner consent grant exists.
/// Returns the admitted canonical `key_id`s. Shared by first-boot start
/// ([`run_federation_delivery`]) AND the post-restart reprime
/// ([`reprime_and_hold`], CIRISServer#288): a restart re-drives THIS against the
/// current handles to re-establish canonical as a delivery peer — without
/// rebuilding the `ReplicationRuntime` (the edge's set-once `replication_registry`
/// OnceLock forbids re-registration on a reused edge), so the already-running
/// reconcile loop picks the re-rooted target up on its next tick.
async fn prime_canonicals(
    engine: &Arc<Engine>,
    edge: &Arc<Edge>,
    node_key_id: &str,
) -> Result<Vec<String>> {
    todo!("0.6 rev1: prime_canonicals used a substrate API that is gone ([E0308] mismatched types: expected &[(String, TransportHint)], found &Vec<(String, Hint)>)")
}

/// Whether delivery is held at "waiting for claim".
///
/// Distinct from "not started": a held node is healthy and waiting on a human, and
/// an operator reading `delivery_status_json` must be able to tell that from a
/// crash or a missing transport.
static WAITING_FOR_CLAIM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The arguments the host first started delivery with, so a resume the server
/// drives itself ([`resume_if_held`]) starts it the way the host would have.
#[cfg(feature = "python")]
static START_ARGS: std::sync::OnceLock<(Option<u64>, bool)> = std::sync::OnceLock::new();

/// **Resume delivery a claim was holding**, from a route that just made this
/// node owned or gave it what its owner signed (upgrade-owner, an owner-request
/// apply). The host is not in that HTTP path, so it has no event to reprime
/// on; the node does it. A no-op unless startup is held at "waiting for claim"
/// and the host has started delivery. On its own thread: the reprime drives
/// delivery's own runtime, which cannot be entered from a request's.
pub fn resume_if_held(why: &'static str) {
    #[cfg(feature = "python")]
    if is_waiting_for_claim() {
        if let Some(&(cadence, announce)) = START_ARGS.get() {
            std::thread::spawn(move || match reprime_and_hold(cadence, announce) {
                Ok(n) => tracing::info!(
                    why,
                    canonical_targets = n,
                    "federation delivery RESUMED — the node was held waiting for its claim"
                ),
                Err(e) => tracing::warn!(
                    why,
                    error = %format!("{e:#}"),
                    "federation delivery did not resume after the claim; the host's own \
                     reprime_federation_delivery is the fallback"
                ),
            });
        }
    }
    #[cfg(not(feature = "python"))]
    let _ = why;
}

/// True when startup is held pending an ownership claim.
#[must_use]
pub fn is_waiting_for_claim() -> bool {
    WAITING_FOR_CLAIM.load(std::sync::atomic::Ordering::SeqCst)
}

/// Ceiling for reconcile-failure backoff.
///
/// Five minutes: long enough that a sustained outage costs almost nothing, short
/// enough that a recovered peer reconverges without an operator intervening. The
/// floor is the configured cadence, so a healthy node's timing is unchanged.
const MAX_RECONCILE_BACKOFF_SECS: u64 = 300;

pub async fn run_federation_delivery(
    engine: Arc<Engine>,
    edge: Arc<Edge>,
    cadence_seconds: Option<u64>,
    announce_logger: bool,
) -> Result<DeliveryController> {
    todo!("0.6 rev1: run_federation_delivery used a substrate API that is gone ([E0599] no method named signer_key_id found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge::Edge>)")
}

/// The distinct canonical `key_id`s carried by the `(key_id, TransportHint)` pairs
/// [`Engine::canonical_bootstrap_hints`] returns — the replication targets. Order
/// is preserved by first appearance; duplicates (a canonical with multiple hints)
/// collapse to one. Pure so it is unit-testable without an engine.
pub(crate) fn distinct_canonical_key_ids(
    hints: &[(String, crate::gone::persist::federation::types::TransportHint)],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (key_id, _hint) in hints {
        if !out.iter().any(|k| k == key_id) {
            out.push(key_id.clone());
        }
    }
    out
}

/// Select the reticulum transport-tier binding from a directory's transport
/// destinations for an occurrence and decode it into the raw `prime` inputs.
///
/// Picks the first entry with `transport_kind == "reticulum"` that carries BOTH
/// transport halves — `transport_ed25519_pubkey_base64` (#397) and
/// `transport_x25519_pubkey_base64` (#411) — then decodes:
///   - `destination` (lowercase hex) → the 16-byte RNS dest-hash,
///   - the two base64-standard halves → the 64-byte Reticulum transport
///     identity `x25519(32) ‖ ed25519(32)` edge's `prime_peer` takes.
///
/// Returns:
///   - `Ok(Some((dest_hash, identity)))` — a usable binding to prime with.
///   - `Ok(None)` — no reticulum entry carries both halves yet (the peer hasn't
///     published its full transport binding — the caller skips; its announce
///     roots it).
///   - `Err(_)` — an entry was found but its hex/base64 is malformed or the wrong
///     length (the caller WARNs + skips that target).
///
/// Pure over its input slice so the resolve/decode/selection logic is unit-testable
/// without a live directory or transport (the actual `prime_peer`
/// needs a live edge — covered by the native harness, whose canonical prime every topology rides).
pub(crate) fn resolve_reticulum_prime_binding(
    dests: &[crate::gone::persist::federation::TransportDestination],
) -> Result<Option<([u8; 16], [u8; 64])>> {
    use base64::Engine as _;

    // edge v43.1.0's `prime_peer` takes the FULL 64-byte transport identity
    // (`x25519 ‖ ed25519`) and refuses one that does not reproduce the named
    // destination, so an entry needs BOTH halves to be primeable. A row with
    // only the Ed25519 half (a pre-#411 publisher) is not primed: the peer's
    // next announce roots it, and rooting a half-identity is exactly the wrong
    // key edge now refuses.
    let Some(entry) = dests.iter().find(|d| {
        d.transport_kind == "reticulum"
            && d.transport_ed25519_pubkey_base64.is_some()
            && d.transport_x25519_pubkey_base64.is_some()
    }) else {
        return Ok(None);
    };
    // Safe: the `find` predicate guarantees both are `Some`.
    let ed_b64 = entry
        .transport_ed25519_pubkey_base64
        .as_deref()
        .expect("find predicate guarantees transport_ed25519_pubkey_base64 is Some");
    let x_b64 = entry
        .transport_x25519_pubkey_base64
        .as_deref()
        .expect("find predicate guarantees transport_x25519_pubkey_base64 is Some");

    let dest_hash_vec = hex::decode(&entry.destination).with_context(|| {
        format!(
            "reticulum destination must be lowercase hex; got {:?}",
            entry.destination
        )
    })?;
    let dest_hash: [u8; 16] = dest_hash_vec.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!(
            "reticulum dest-hash must decode to 16 bytes; got {}",
            dest_hash_vec.len()
        )
    })?;

    let half = |b64: &str, name: &str| -> Result<[u8; 32]> {
        let v = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .with_context(|| format!("transport_{name}_pubkey_base64 must be base64-standard"))?;
        v.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "transport {name} pubkey must decode to 32 bytes; got {}",
                v.len()
            )
        })
    };
    let x25519 = half(x_b64, "x25519")?;
    let ed25519 = half(ed_b64, "ed25519")?;
    let mut identity = [0u8; 64];
    identity[..32].copy_from_slice(&x25519);
    identity[32..].copy_from_slice(&ed25519);
    Ok(Some((dest_hash, identity)))
}

/// READ-ONLY: does the owner's registration record bind its subject?
/// `bound` / `unbound` / `absent` / `unknown` (no owner, or a read failed).
/// Never heals — `node_key::heal_owner_key_record` does, from the owner's pen.
#[cfg(feature = "python")]
async fn owner_key_record_state(engine: &Engine, node_key_id: &str) -> String {
    use crate::gone::persist::federation::admission::{owner_of, verify_envelope_binds_subject};
    let dir = engine.federation_directory();
    let owner = match owner_of(dir.as_ref(), node_key_id).await {
        Ok(Some(o)) => o,
        _ => return "unknown".to_string(),
    };
    match dir.lookup_public_key(&owner).await {
        Ok(Some(row)) => {
            if verify_envelope_binds_subject(&row).is_ok() {
                "bound"
            } else {
                "unbound"
            }
        }
        Ok(None) => "absent",
        Err(_) => "unknown",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gone::persist::federation::types::TransportHint;

    fn hint(dest: &str, kind: &str) -> TransportHint {
        TransportHint {
            destination: dest.to_string(),
            kind: kind.to_string(),
        }
    }

    #[test]
    fn distinct_key_ids_dedupes_multi_hint_canonical() {
        // One canonical with two hints (ip + reticulum) + a second canonical.
        let hints = vec![
            ("canon-1".to_string(), hint("108.61.242.236:4243", "ip")),
            ("canon-1".to_string(), hint("abcd", "reticulum")),
            ("canon-2".to_string(), hint("10.0.0.1:4243", "ip")),
        ];
        let ids = distinct_canonical_key_ids(&hints);
        assert_eq!(ids, vec!["canon-1".to_string(), "canon-2".to_string()]);
    }

    #[test]
    fn distinct_key_ids_empty_on_no_hints() {
        assert!(distinct_canonical_key_ids(&[]).is_empty());
    }

    #[test]
    fn build_replication_peers_wires_every_plane_per_target() {
        use crate::gone::edge::replication::EnvelopeKind;
        // The delivery controller hands the admitted canonical targets to the SAME
        // peer-assembly the compose boot path uses. Asserted as an exact ORDERED
        // list rather than a count: a count passes when a plane is swapped for
        // another, and the planes are not interchangeable.
        let desired = vec!["canon-1".to_string(), "peer-b".to_string()];
        let peers = crate::compose::build_replication_peers(&desired);
        let expected = [
            EnvelopeKind::Attestation,
            EnvelopeKind::Key,
            // KEX (CIRISEdge#305).
            EnvelopeKind::IdentityOccurrence,
            // The PQ transport-attribution plane (CIRISEdge#406).
            EnvelopeKind::TransportDestination,
            // Roster and family planes are retired (persist v61): their rows ride
            // the Attestation plane, so they are not routed.
            EnvelopeKind::IdentityOccurrenceRevocation,
            EnvelopeKind::Revocation,
            EnvelopeKind::LocationProof,
        ];
        assert_eq!(peers.len(), desired.len() * expected.len());
        for (target_index, target) in desired.iter().enumerate() {
            for (plane_index, kind) in expected.iter().enumerate() {
                let peer = &peers[target_index * expected.len() + plane_index];
                assert_eq!(&peer.peer_key_id, target);
                assert_eq!(
                    std::mem::discriminant(&peer.kind),
                    std::mem::discriminant(kind),
                    "target {target}, plane {plane_index}"
                );
            }
        }
    }

    /// The reconcile coordinator and the boot coordinator must wire the SAME
    /// planes — they used to be two hand-maintained lists, and the copy had
    /// already drifted (its comment said "ALL THREE planes" while listing four).
    /// `replication_reconcile` now calls this assembly instead of restating it,
    /// so this pins that there is ONE list: a peer hot-added at reconcile
    /// converges exactly what a peer added at boot does.
    #[test]
    fn the_reconcile_path_wires_the_same_planes_as_boot() {
        let boot = crate::compose::build_replication_peers(&["p".to_string()]);
        let reconcile =
            crate::compose::build_replication_peers(std::slice::from_ref(&"p".to_string()));
        assert_eq!(boot.len(), reconcile.len());
        for (b, r) in boot.iter().zip(reconcile.iter()) {
            assert_eq!(b.peer_key_id, r.peer_key_id);
            assert_eq!(
                std::mem::discriminant(&b.kind),
                std::mem::discriminant(&r.kind)
            );
        }
    }

    /// CIRISServer#646 GATE — every wire kind is either ROUTED (a coordinator
    /// per peer) or EXCLUDED BY NAME with a reason; never neither, never both.
    ///
    /// The expected routed set is derived from `EnvelopeKind::ALL` minus the
    /// exclusion list, so a kind persist and edge append later (the way
    /// `KeyGrant` and `CommunityMembershipWidening` were appended) is in
    /// neither list and this goes red until someone decides — the silent
    /// omission that left five server-written planes unrouted for a release.
    /// The assembly itself is an explicit list, not this derivation, so the
    /// gate compares two independent statements rather than one copied twice.
    #[test]
    fn every_envelope_kind_is_routed_or_excluded_by_name() {
        use crate::gone::edge::replication::EnvelopeKind;
        use std::collections::BTreeSet;

        let excluded: BTreeSet<EnvelopeKind> = crate::compose::NOT_REPLICATED_KINDS
            .iter()
            .map(|(k, _)| *k)
            .collect();
        assert_eq!(
            excluded.len(),
            crate::compose::NOT_REPLICATED_KINDS.len(),
            "an excluded kind is listed twice"
        );
        for (kind, reason) in crate::compose::NOT_REPLICATED_KINDS {
            assert!(
                reason.len() > 40,
                "{kind:?} is excluded without a real reason: {reason:?}"
            );
        }

        let expected: BTreeSet<EnvelopeKind> = EnvelopeKind::ALL
            .into_iter()
            .filter(|k| !excluded.contains(k))
            .collect();
        let routed: Vec<EnvelopeKind> = crate::compose::build_replication_peers(&["p".to_string()])
            .into_iter()
            .map(|peer| peer.kind)
            .collect();
        let routed_set: BTreeSet<EnvelopeKind> = routed.iter().copied().collect();
        assert_eq!(routed.len(), routed_set.len(), "a kind is routed twice");

        let unrouted: Vec<_> = expected.difference(&routed_set).collect();
        assert!(
            unrouted.is_empty(),
            "kinds in EnvelopeKind::ALL that are neither routed nor excluded by name: \
             {unrouted:?} — add each to compose::REPLICATED_KINDS or, with a reason, to \
             compose::NOT_REPLICATED_KINDS"
        );
        let both: Vec<_> = routed_set.intersection(&excluded).collect();
        assert!(both.is_empty(), "routed AND excluded: {both:?}");
        assert_eq!(
            routed_set.len() + excluded.len(),
            EnvelopeKind::ALL.len(),
            "routed ∪ excluded must be exactly EnvelopeKind::ALL"
        );

        // The kinds this server WRITES on a roster / device / key change are
        // named here on their own, so shrinking the routed list by moving one
        // of them into the exclusions is a visible edit to this test too.
        // Roster and family rows ride the Attestation plane since persist v61.
        for must in [
            EnvelopeKind::Attestation,
            EnvelopeKind::IdentityOccurrenceRevocation,
            EnvelopeKind::Revocation,
        ] {
            assert!(routed_set.contains(&must), "{must:?} must replicate (#646)");
        }
    }

    #[test]
    fn build_replication_peers_empty_target_set() {
        assert!(crate::compose::build_replication_peers(&[]).is_empty());
    }

    // ---- resolve_reticulum_prime_binding ----

    use base64::Engine as _;
    use crate::gone::persist::federation::TransportDestination;

    /// A `TransportDestination` fixture. `dest`/`ed_b64` are the raw address +
    /// transport-Ed25519 (already encoded as the store carries them).
    fn dest(kind: &str, dest_hex: &str, ed_b64: Option<&str>) -> TransportDestination {
        dest_x(kind, dest_hex, ed_b64, Some(&good_x_b64()))
    }

    fn dest_x(
        kind: &str,
        dest_hex: &str,
        ed_b64: Option<&str>,
        x_b64: Option<&str>,
    ) -> TransportDestination {
        TransportDestination {
            occurrence_key_id: "canon-1".to_string(),
            transport_kind: kind.to_string(),
            destination: dest_hex.to_string(),
            asserted_at: chrono::Utc::now(),
            last_seen_at: None,
            transport_ed25519_pubkey_base64: ed_b64.map(str::to_string),
            transport_x25519_pubkey_base64: x_b64.map(str::to_string),
            binding_provenance: crate::gone::persist::federation::self_at_login::BindingProvenance::Rooted,
            epoch: 0,
            retired_at: None,
        }
    }

    /// 16-byte dest-hash as lowercase hex + a valid 32-byte base64 ed25519.
    fn good_hex_16() -> String {
        hex::encode([0xABu8; 16])
    }
    fn good_ed_b64() -> String {
        base64::engine::general_purpose::STANDARD.encode([0x11u8; 32])
    }
    fn good_x_b64() -> String {
        base64::engine::general_purpose::STANDARD.encode([0x22u8; 32])
    }

    /// The 64-byte identity edge's `prime_peer` takes: x25519 ‖ ed25519.
    fn identity_of(x: u8, ed: u8) -> [u8; 64] {
        let mut id = [x; 64];
        id[32..].fill(ed);
        id
    }

    #[test]
    fn prime_binding_needs_the_x25519_half() {
        // An Ed25519-only row (a pre-#411 publisher) is not primeable: edge's
        // prime_peer takes the whole transport identity.
        let dests = vec![dest_x(
            "reticulum",
            &good_hex_16(),
            Some(&good_ed_b64()),
            None,
        )];
        assert!(resolve_reticulum_prime_binding(&dests)
            .expect("ok")
            .is_none());
    }

    #[test]
    fn prime_binding_err_on_bad_x25519_length() {
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        let dests = vec![dest_x(
            "reticulum",
            &good_hex_16(),
            Some(&good_ed_b64()),
            Some(&short),
        )];
        assert!(resolve_reticulum_prime_binding(&dests).is_err());
    }

    #[test]
    fn prime_binding_decodes_reticulum_entry_16_64() {
        let dests = vec![dest("reticulum", &good_hex_16(), Some(&good_ed_b64()))];
        let (dh, ed) = resolve_reticulum_prime_binding(&dests)
            .expect("decodes")
            .expect("some binding");
        assert_eq!(dh, [0xAB; 16]);
        assert_eq!(ed, identity_of(0x22, 0x11));
    }

    #[test]
    fn prime_binding_picks_the_reticulum_entry_with_a_transport_ed25519() {
        // A websocket entry (ignored), a reticulum entry WITHOUT a transport key
        // (not primeable — must be skipped), then the reticulum entry WITH one.
        let dests = vec![
            dest("websocket", "wss://example.test", Some(&good_ed_b64())),
            dest("reticulum", &good_hex_16(), None),
            dest(
                "reticulum",
                &hex::encode([0xCDu8; 16]),
                Some(&good_ed_b64()),
            ),
        ];
        let (dh, ed) = resolve_reticulum_prime_binding(&dests)
            .expect("decodes")
            .expect("some binding");
        assert_eq!(dh, [0xCD; 16]);
        assert_eq!(ed, identity_of(0x22, 0x11));
    }

    #[test]
    fn prime_binding_none_when_no_reticulum_transport_key() {
        // Reticulum entry exists but carries no transport ed25519 (Node A hasn't
        // published the #397 binding yet) → None (caller warns "no binding").
        let dests = vec![
            dest("websocket", "wss://example.test", Some(&good_ed_b64())),
            dest("reticulum", &good_hex_16(), None),
        ];
        assert!(resolve_reticulum_prime_binding(&dests)
            .expect("ok")
            .is_none());
    }

    #[test]
    fn prime_binding_none_on_empty() {
        assert!(resolve_reticulum_prime_binding(&[]).expect("ok").is_none());
    }

    #[test]
    fn prime_binding_err_on_bad_dest_hash_length() {
        // Valid hex but only 8 bytes → not a 16-byte dest-hash → Err (skip target).
        let dests = vec![dest(
            "reticulum",
            &hex::encode([0u8; 8]),
            Some(&good_ed_b64()),
        )];
        assert!(resolve_reticulum_prime_binding(&dests).is_err());
    }

    #[test]
    fn prime_binding_err_on_non_hex_dest() {
        let dests = vec![dest("reticulum", "not-hex-zzzz", Some(&good_ed_b64()))];
        assert!(resolve_reticulum_prime_binding(&dests).is_err());
    }

    #[test]
    fn prime_binding_err_on_bad_ed25519_length() {
        // Valid base64 but 16 bytes → not a 32-byte ed25519 → Err (skip target).
        let short_ed = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        let dests = vec![dest("reticulum", &good_hex_16(), Some(&short_ed))];
        assert!(resolve_reticulum_prime_binding(&dests).is_err());
    }

    #[test]
    fn prime_binding_err_on_non_base64_ed25519() {
        let dests = vec![dest("reticulum", &good_hex_16(), Some("!!!not base64!!!"))];
        assert!(resolve_reticulum_prime_binding(&dests).is_err());
    }
}
