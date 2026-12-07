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






