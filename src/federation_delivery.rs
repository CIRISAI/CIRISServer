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


/// **Resume delivery a claim was holding**, from a route that just made this
/// node owned or gave it what its owner signed (upgrade-owner, an owner-request
/// apply). The host is not in that HTTP path, so it has no event to reprime
/// on; the node does it. A no-op unless startup is held at "waiting for claim"
/// and the host has started delivery. On its own thread: the reprime drives
/// delivery's own runtime, which cannot be entered from a request's.
pub fn resume_if_held(why: &'static str) {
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
