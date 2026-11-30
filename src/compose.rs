//! The composition root — CIRISServer builds the substrate ONCE (one persist
//! `Engine` + one **Reticulum** `Edge` = one federation identity) and
//! orchestrates that shared access into the cores. **No core builds its own
//! Edge** (MISSION §1.2/§4): take persist/edge/verify and orchestrate their
//! access from lens/registry/node.
//!
//! **The floor is a Reticulum node.** The Edge transport is Reticulum, so the
//! node is reachable/routable on the CEG/RET fabric the moment it boots —
//! always, on any host. Heavier features gate behind **realistic resource
//! minimums** ([`Capabilities`]): the lens corpus + read API need real disk, so
//! below the minimum the node still runs as a Reticulum relay node (no local
//! corpus / read API). The registry (0.5) and node (1.0) slices attach to the
//! *same* Edge as their co-bumps land.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use crate::gone::edge::transport::reticulum::{
    ReticulumAuth, ReticulumTransport, ReticulumTransportConfig,
};
use crate::gone::edge::transport::store_and_forward::{
    MemoryStoreAndForward, StoreAndForward, StoreAndForwardConfig,
};
use crate::gone::edge::transport::PendingDelivery;
use crate::gone::edge::{Edge, LocalSigner as EdgeSigner};
use ciris_keyring::{
    BlobTransportKeystore, HardwareSigner, MlDsa65SoftwareSigner, PqcSigner, SealedEd25519Signer,
    TransportIdentityKeystore,
};
use crate::gone::lens::{LensCore, PeerAcl, ScoringConfig, UxConfig};
use crate::gone::persist::prelude::Engine;
use tokio::sync::watch;

use crate::adapter::{Adapter, AdapterContext, NoopAdapter};
use crate::config::{Capabilities, ServerConfig};

/// Re-announce cadence for the local Reticulum destination (Leviculum default).
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(300);






fn announce_interval() -> Duration {
    #[cfg(feature = "test-anchor")]
    if let Ok(v) = std::env::var("CIRIS_TEST_ANNOUNCE_SECS") {
        if let Ok(secs) = v.trim().parse::<u64>() {
            let secs = secs.max(5);
            tracing::warn!(
                secs,
                "TEST-ANCHOR: announce interval overridden (harness only)"
            );
            return Duration::from_secs(secs);
        }
    }
    ANNOUNCE_INTERVAL
}

/// Boot the node with the default ([`NoopAdapter`]) — the byte-identical
/// pre-seam composition: build the shared Engine + Reticulum Edge, attach the
/// active slices the host can support, serve until shutdown.
pub async fn serve(cfg: ServerConfig) -> Result<()> {
    serve_with_adapter(cfg, Arc::new(NoopAdapter)).await
}

/// Boot the node with a downstream [`Adapter`] folded into the SAME shared core
/// (one persist `Engine` + one Reticulum `Edge`): the adapter's routers merge
/// onto the read-API listener, its `start` runs before the lifecycle, its
/// `run_lifecycle` runs as a supervised background task, and its `stop` runs on
/// shutdown. This is the "ciris-server + an adapter" seam (MISSION §1.2); the
/// default [`serve`] passes [`NoopAdapter`], so existing behavior is unchanged.
/// How long one teardown step may take before the stop proceeds without it.
/// The read API drains under its own graceful shutdown before any of these
/// run; what these bound is the node's OWN loops and the edge's run loop.
pub const STOP_STEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// One teardown step, TIMED and BOUNDED (CIRISServer#568).
///
/// The stop probe that found this: after SIGTERM the read API drained in
/// under a millisecond and every loop logged "shutting down" — and the
/// process lived on for eight minutes, the capacity scorer and the trace-plane
/// watch still ticking, until SIGKILL. `edge_join.await` never returned
/// (edge's `run` joins transport tasks that do not observe its shutdown), and
/// nothing after it ran: no propagate, no exit, no line saying why. A `docker
/// stop` of the same node ended in exit 137 for the same reason.
///
/// So every step says how long it took, and a step that outlives its budget
/// is logged at ERROR by name and LEFT BEHIND: the stop proceeds, the process
/// exits, and the runtime takes the straggler with it. A stop that can hang
/// on one join is not a stop; a stop that names the straggler is one an
/// operator can read.
async fn stop_step<T>(name: &'static str, fut: impl std::future::Future<Output = T>) -> Option<T> {
    let t0 = std::time::Instant::now();
    match tokio::time::timeout(STOP_STEP_BUDGET, fut).await {
        // The step name is IN the message, not only a field: the log dedup
        // collapses lines whose message normalises the same, and it hid the
        // retention / mesh-config / config steps behind the first three "done"
        // lines on the very probe that proved this path (CIRISServer#568).
        Ok(out) => {
            tracing::info!(
                step = name,
                took_ms = t0.elapsed().as_millis() as u64,
                "teardown step done: {name}"
            );
            Some(out)
        }
        Err(_) => {
            tracing::error!(
                step = name,
                budget_ms = STOP_STEP_BUDGET.as_millis() as u64,
                "teardown step did NOT finish within its budget: {name} — proceeding without \
                 it; the process will exit and the runtime takes the straggler with it. This \
                 step is the reason a stop of this node used to hang until SIGKILL \
                 (history: CIRISServer#568)"
            );
            None
        }
    }
}

pub async fn serve_with_adapter(cfg: ServerConfig, adapter: Arc<dyn Adapter>) -> Result<()> {
    // A node its owner's roster released wipes itself here, before any key is
    // opened, and boots as a new node (crate::device_release).
    crate::device_release::wipe_if_released(&cfg)?;
    cfg.ensure_dirs()?;
    // Before ANY key is opened by this crate, edge or persist: a home whose keys
    // are software-tier must not meet a newly loadable TPM plugin (#783).
    crate::key_tier::apply_apple_store_defaults();
    crate::key_tier::pin_process_tier(&cfg.home);
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        substrate = crate::substrate_line(),
        "ciris-server starting"
    );

    // SIGTERM handling for the life of the PROCESS, installed before anything
    // is bound or spawned (CIRISServer#555; #556 review): a `docker stop`
    // during boot is latched and honoured the moment the serve starts waiting,
    // and one between the embedded fold's serve calls is honoured by the next.
    // Idempotent across re-serves; returns once the handler is registered.
    crate::node_control::install_terminate_broker();
    crate::node_control::serve_began();
    // Every exit from here on — the stop-select's teardown or any `?` on a boot
    // step — runs `serve_ended`, which propagates a latched SIGTERM the serve
    // did not get to answer itself (#556 review: a boot that fails past the
    // broker's installation must not leave a suppressed SIGTERM behind).
    struct ServeGuard;
    impl Drop for ServeGuard {
        fn drop(&mut self) {
            crate::node_control::serve_ended();
        }
    }
    let _serve_guard = ServeGuard;

    // A re-serve in this process (the embedded fold's restart) may be another
    // home: the config snapshot is process-global, so it is dropped here
    // (CIRISServer#557).
    crate::graph_config::invalidate();

    // ── RNG startup health-check (CIRISServer#283 finding 2) ──────────────────
    // Arm the SP 800-90B latch ONCE at boot so `ciris_crypto::random::fill`'s
    // fail-secure gate is live: if the OS entropy source is producing detectably
    // non-random output, every subsequent draw (nonces, keys, salts, seeds)
    // degrades CLOSED instead of emitting predictable bytes. Idempotent; the
    // check draws once here, never on the hot path.
    crate::init_rng_health();

    // ── HUMANITY_ACCORD STARTUP GATE (CC 4.2.3) ───────────────────────────────
    // Before anything else: refuse to boot if a 2-of-3 CONSTITUTIONAL halt latch
    // exists. "Not a recoverable pause" — only a manual removal of the latch (the
    // human act a valid accord:lifecycle:active re-activation authorizes) clears it.
    crate::compose_status::phase("halt_gate");
    // What did the PREVIOUS serve on this home leave? A marker still present
    // means it did not stop through the door — replaced, killed or crashed —
    // and this is where that becomes a line in THIS log rather than a guess
    // from a caller's dropped connection (CIRISServer#568). After the first
    // phase has opened, so its compose_status mark has somewhere to land.
    let previous_serve = crate::serve_marker::inspect_at_boot(&cfg.data_dir);
    // rc7 (CIRISConstitution#146): a halt pauses agents, it does not stop a
    // node. The latch is READ here (and a presented offline release token
    // consumed), never a reason to refuse to start; the agent act gate reads
    // it through /v1/accord/halt-status.
    // The node's halt predicate (src/halt_gate.rs) is installed before any
    // door exists and asserted installed. It is read by the SERVED status
    // (GET /v1/accord/halt-status) for the agent's act gate — the latch's one
    // reader — and by no data door (CC 4.2.1.1 rc7, 0.5.226).
    crate::halt_gate::install(cfg.home.clone());
    assert!(
        crate::halt_gate::is_installed(),
        "the constitutional-halt gate must be installed before any door opens"
    );
    if let Err(e) = crate::accord_halt::load_halt_latch(&cfg.home) {
        tracing::warn!(
            error = %format!("{e:#}"),
            "halt latch unreadable at boot — a latch that cannot be read is served as \
             `halted: null`; read the file by hand"
        );
    }

    crate::compose_status::phase("capabilities");
    let caps = Capabilities::detect(&cfg);
    tracing::info!(
        disk_free_gib = caps.disk_free_gib(),
        lens_store = caps.lens_store,
        "host capabilities"
    );
    // Server tier (Eric, 2026-11-10): reported at every boot so an operator can
    // see which nodes qualify. Host facts only: no name, no path.
    let tier = crate::host_kind::ServerTier::detect(&cfg.data_dir);
    tracing::info!(
        server_tier = tier.qualifies,
        disk_total_gb = tier.disk_total_bytes / 1_000_000_000,
        personal = tier.personal,
        host_kind = %crate::host_kind::host_kind(),
        why = tier.why(),
        "host: server tier"
    );

    // ── ONE federation signing identity — a TPM / Secure-Enclave / StrongBox
    //    SEALED Ed25519 seed (verify v5.4.0 get_platform_ed25519_signer;
    //    CIRISVerify#70). The seed is hardware-custodied at rest, yet the pubkey
    //    stays 32-byte Ed25519 — so key_id + the Reticulum announce (AV-42) are
    //    preserved, and an existing `ed25519.seed` is adopted byte-identically
    //    (no re-key on takeover). Shared by the persist Engine AND the edge
    //    transport signer => ONE federation identity, hardware-custodied
    //    (MISSION §1.5). Software-encrypted fallback when no hardware. ──────────
    crate::compose_status::phase("federation_signer");
    let signer: Arc<dyn HardwareSigner> = Arc::from(federation_signer(&cfg)?);

    // ── The post-quantum half (ML-DSA-65) → the federation signature is a FULL
    //    HYBRID (Ed25519 + ML-DSA-65). Classical is hardware-sealed; PQC is a
    //    software seed (no sealed-ML-DSA backend exists). ───────────────────────
    crate::compose_status::phase("pqc_signer");
    let pqc: Arc<dyn PqcSigner> = federation_pqc_signer(&cfg)?;

    crate::compose_status::phase("engine");
    // ── ONE shared persist Engine (hybrid hardware signer — hard cut) ─────────
    // build_engine + the federation/pqc/user signers above all key their KEYSTORE
    // blobs off `cfg.keystore_alias` (the RAW --key-id label) — so they MUST run
    // BEFORE the key_id derivation below, which leaves `keystore_alias` untouched.
    //
    // CIRISServer#221 — the AGENT FOLD. When the wheel runs with an already-composed
    // in-process engine (the brain's embedded runtime installed the persist
    // process-singleton via `Engine(config)`, so `current_rust_engine()` returns it),
    // REUSE it rather than `build_engine`'s `Engine::with_hardware_signer_hybrid`,
    // which opens a SECOND connection pool + sweeper on the same DSN (WAL-safe but
    // not clean; SQLITE_BUSY under a bursty cognitive loop). Mirrors
    // `start_federation_delivery`'s reuse. `embedded` then also drives the edge reuse
    // + skip-run below. The standalone binary (no embedded engine → `None`) builds
    // fresh, byte-for-byte unchanged.
    #[cfg(feature = "python")]
    let embedded_engine = crate::gone::persist::ffi::pyo3::current_rust_engine();
    #[cfg(not(feature = "python"))]
    let embedded_engine: Option<Arc<Engine>> = None;
    let embedded = embedded_engine.is_some();
    let engine = match embedded_engine {
        Some(e) => {
            tracing::info!(
                "serve_with_adapter: folding onto the in-process embedded Engine \
                 (CIRISServer#221) — one pool, one sweeper, no second writer"
            );
            e
        }
        None => build_engine(&cfg, Arc::clone(&signer), Arc::clone(&pqc)).await?,
    };

    crate::compose_status::phase("key_id_derivation");
    // ── Derive the FSD-003 fingerprinted federation key_id (CIRISServer#27) ────
    // `cfg.key_id` started as the BARE label (== keystore_alias). Replace it with
    // the WIRE/DIRECTORY identity `derive_key_id(label, ed25519_pubkey)` =
    // `"<label>-<10char-b32(sha256(pubkey))>"`, derivable + verifiable from the
    // node's own federation pubkey. From here on every wire/directory surface
    // (KeyRecord.key_id, attestation author, NodeCode, config:*/consent author,
    // AdapterContext.key_id, occurrence_id, edge announce id) carries the derived
    // value; the KEYSTORE alias stays the raw label (no re-key). This re-keys the
    // node's directory ROW vs. a prior bare-"ciris-server" deploy — intended (#27).
    // CIRISServer#315/#312/#313 — ONE node self-identity. Derive `cfg.key_id`
    // from the ENGINE's OWN signer (`local_derived_key_id()`), NOT the compose-path
    // `signer`. The two are byte-identical on the standalone binary (the Engine is
    // built FROM `signer`), so this is a no-op there. In the EMBEDDED FOLD they
    // FORK: the reused agent Engine signs every CEG row as ITS identity, while the
    // old code derived `cfg.key_id` from the compose federation signer — a
    // DIFFERENT key. Result: the owner claim / NodeCode / owned-nodes bound under
    // the compose-derived key, while config-gate / consent / trace authored under
    // the engine key, so an OWNED node's own owner-op 403'd ("no responsible
    // party") while `/v1/setup/owned-nodes` reported `is_self:true` — the same fork
    // relocated. Deriving from the engine makes `cfg.key_id == local_derived_key_id()
    // == emit_attestation_self's attester` by CONSTRUCTION, so every downstream
    // surface that reads `cfg.key_id` (NodeCode, claim, owned-nodes, self-publish,
    // seed graphs) realigns with the corpus identity at the source — the whole
    // phantom-identity class, one derivation.
    let mut cfg = cfg;
    cfg.key_id = engine
        .local_derived_key_id()
        .await
        .context("resolve the engine's derived federation key_id (the node's one identity)")?;
    cfg.occurrence_id = cfg.key_id.clone();
    let cfg = cfg;
    // CIRISServer#410 — stamp the node's self-name the moment the one identity
    // exists: every health route's `node` block flips "unresolved" →
    // "identified" HERE, so a probe of this node's port can name it from this
    // point on (and could already name the process before it, via the lazily
    // minted instance_id).
    crate::node_identity::stamp(&cfg.key_id, &cfg.home);

    // ── The node's EDGE signer, for the chat plane (CIRISServer#524) ──────────
    //
    // Edge's chat surface signs with `ciris_edge::identity::LocalSigner`, which
    // is edge's own type — the Engine holds persist's, and neither converts to
    // the other. This wraps the SAME two halves the edge transport signer wraps
    // further down (`EdgeSigner::new(cfg.key_id, signer, Some(pqc))`), built
    // here because the HTTP router is composed long before the replication
    // runtime is, and the chat routes need it at mount time.
    //
    // AFTER `cfg.key_id` becomes the ENGINE's derived id, and that placement is
    // the whole point: `signed_pair_community` stamps `authority_key_id` from
    // the signer's `key_id` verbatim, and persist verifies a federation-tier row
    // against the attester's REGISTERED key — which is the derived id, never the
    // bare alias (CIRISPersist#247's floor). Built before this line it carried
    // `ciris-server` and every room was refused: "attesting_key_id ciris-server
    // is not registered". Exactly the phantom-identity fork the comment above
    // describes, one surface further on.
    //
    // BOTH halves, always: from edge v20.0.0 `sign_bound_hybrid` refuses a
    // signer without its ML-DSA-65 half, so a classical-only signer here would
    // not degrade — it would fail every room record and every message.
    // 0.6 rev1: edge 47 has no `LocalSigner`; the chat/drive routers still take
    // one, so they get the placeholder until the mesh port brings the node's
    // room signer back (FSD/SERVER_0_6_REV1_PARKED.md).
    let chat_node_signer = Arc::new(EdgeSigner::default());
    tracing::info!(
        key_id = %cfg.key_id,
        keystore_alias = %cfg.keystore_alias,
        // #410: a subprocess launcher that owns this stdout can scrape the
        // instance_id here and later match it against a port probe's answer.
        instance_id = %crate::node_identity::instance_id(),
        "resolved node federation key_id from the engine signer (one identity; FSD-003, #315)"
    );
    // ── ONE IDENTITY, HYBRID, OR WE DO NOT BOOT (CIRISServer#380) ─────────────
    // See `crate::identity_gate` for why this is a boot error rather than a
    // warning, and why the comparison is on public-key bytes rather than key_ids.
    crate::compose_status::phase("identity_gate");
    // 0.6 rev1: the identity gate probed `Engine::sign_hybrid`, which persist
    // v62 removed. Port the probe to the v62 composite signer; until then the
    // gate does not run.
    tracing::warn!("identity gate SKIPPED (0.6 rev1: Engine::sign_hybrid is gone)");

    // ── The ADAPTER SEAM's shared-core handle (mirror of the agent adapter's
    //    `runtime`). Built ONCE the Engine exists; captured by clone into both
    //    the read-API router closure (adapter.routers) and the lifecycle task. ─
    let adapter_ctx = AdapterContext {
        engine: Arc::clone(&engine),
        key_id: cfg.key_id.clone(),
        cfg: cfg.clone(),
    };

    crate::compose_status::phase("self_register_key");
    // ── Self-register Node A's own signing key in the federation directory ────
    // Required BEFORE any attestation Node A authors will be admitted:
    // `put_attestation` enforces that BOTH the attesting and attested keys exist
    // as `federation_keys` rows. Node A is a fabric NODE (infrastructure, NO
    // agency — CC 1.13.5), so it registers itself as identity_type "node"
    // (corrected from "steward") through the v8.8.0 canonical
    // admission gate (`Engine::register_federation_key`, CIRISPersist#234 / CEG
    // 1.0-RC29 §5.6.8.15): self-signed proof-of-possession, hybrid-verified
    // fail-secure BEFORE store. Idempotent: a matching row returns Ok; a Conflict
    // (differing row) is benign and logged at debug. This also LOGS A's own
    // self-signed SignedKeyRecord as JSON (info) so an operator can hand it to
    // peer B as CIRIS_PEER_B_KEY_RECORD (the symmetric cross-repo contract).
    register_self_key(&engine, &cfg).await?;

    // ── CC 3.4.7.3: the node's identity must not be an ACTOR's ────────────────
    //
    // `register_self_key` above asserts `identity_type = node` for `cfg.key_id`
    // and CANNOT make it true when an actor row already occupies that id: persist
    // refuses with a typed `Conflict`, and we log it at debug as benign. Benign is
    // right when the differing row is an identical trust-root row. It is exactly
    // wrong when the differing row says `agent`, which is how a node ran on the
    // brain's key with every gate reporting green.
    //
    // So classify it, and mint the node its own `<alias>-node` key when the
    // configured one belongs to an actor. Unattended by design — see
    // `node_key::move_owner_binding_to_node_key` for why the ownership half needs
    // no operator either.
    let node_resolution = crate::node_key::resolve_node_identity(
        &engine,
        &cfg.key_id,
        &cfg.keystore_alias,
        &cfg.identity_dir,
    )
    .await?;
    // Every transport-plane caller reads this rather than `cfg.key_id`, which is
    // the ACTOR on a split node (CIRISEdge#541 review: one binding, several jobs,
    // coinciding only until the identities diverge).
    crate::node_key::set_wire_identity(&node_resolution.node_key_id);
    // THE CHAT PLANE'S NODE IS THE NODE (Eric, 2026-10-28: the agent never
    // signs as the node). Built above from the engine's key, which on a split
    // home is the AGENT; every row it signs for peers — a room row's co-scrub,
    // the room's MLS identity — must be lifted by a peer through the node's
    // owner-binding, and an agent has none. Rebound here, once the split
    // resolved, so every consumer below takes the node.
    // THIS NODE's key id, for every "who is this node / is it owned" question
    // below (`node_key`'s "which key signs what"). `cfg.key_id` stays the
    // ENGINE's key — the AGENT on a split home — and is used only where the
    // engine itself signs.
    let this_node: String = node_resolution.node_key_id.clone();
    // Re-stamp the health `node` block with the NODE now that the split has
    // resolved (it was stamped with the engine's key before the split).
    crate::node_identity::stamp(&this_node, &cfg.home);
    // THE NODE'S ONE MLS STORE (CIRISServer#630, CIRISEdge#676). Opened HERE,
    // before any route or loop can touch a room, and registered under the key
    // id every room reads it by (the chat and self-room drives look it up by
    // the chat signer's key id). Durable under persist's hardware-rooted key
    // when the host can seal it; ephemeral, and saying so, when it cannot.
    //
    // AFTER the wire identity resolves (Codex, #689): a host that registered
    // its store under the wire NODE must be found there, not opened over by a
    // second store. Since 0.5.241 the chat signer IS the wire node on a split
    // home (rebound above), so the two ids agree.
    let mls_posture = crate::mls_state::open_for_node(
        &engine,
        &node_resolution.node_key_id,
        &node_resolution.node_key_id,
        &cfg.data_dir.join("mls-state.kv"),
    )
    .await;
    // Released when this serve returns, cleanly or from a failed boot (Codex,
    // #689): the embedded restart flow can serve another identity in-process.
    let _mls_registration = crate::mls_state::Registration::new(&[
        &node_resolution.node_key_id,
        &node_resolution.node_key_id,
    ]);
    // The serve path performs its OWN split, so it must record the actor too —
    // `set_actor_identity` was only ever called by `provision_node_identity` (the
    // embedded path), leaving a node that split HERE reporting `actor_key_id: null`
    // while its own resolution had just established it carries one
    // (Codex, PR #508).
    // ONLY an actor-bearing verdict. `split_from` is also set for
    // `OtherInfrastructure` — a `witness` or `substrate_persist` key — and
    // recording one of those as "the actor" would make /v1/identity advertise a
    // false `actor_key_id`, and would let `startup_gate` hold a BRAINLESS
    // infrastructure node as though it carried an agent (Codex, PR #510).
    // `OtherInfrastructure` exists precisely because it is a third thing.
    if let (Some(actor), true) = (
        node_resolution.split_from.as_deref(),
        matches!(
            node_resolution.verdict,
            crate::node_key::IdentityVerdict::Actor { .. }
                | crate::node_key::IdentityVerdict::Fused { .. }
        ),
    ) {
        crate::node_key::set_actor_identity(actor);
    }
    // Where the OWNER's pen lives, for every consent path that has no HTTP owner
    // session — the fold's author door, the migration below (CIRISServer#599).
    crate::node_key::set_user_seed_dir(
        crate::user_seed_dir(&cfg),
        format!("{}-user", cfg.keystore_alias),
    );
    // Where the OWNER's pen lives, for every consent path that has no HTTP owner
    // session — the fold's author door, the migration below (CIRISServer#599).
    crate::node_key::set_user_seed_dir(
        crate::user_seed_dir(&cfg),
        format!("{}-user", cfg.keystore_alias),
    );
    if node_resolution.did_split() {
        // The owner-binding named the ACTOR key. Re-subject it to the node key
        // using the owner's own signer, which a claimed node holds — installing
        // the app IS the claim. Same owner, same infra scopes; and an owner who had
        // ANNOUNCED stays announced (`carry_announce_to_node_key`).
        let actor_key_id = node_resolution
            .split_from
            .clone()
            .expect("did_split() implies split_from");
        // The owner's alias, resolved the way every other caller does: the
        // active-alias pointer the mint wrote, falling back to the boot default.
        let user_seed_dir = crate::user_seed_dir(&cfg);
        let owner_alias =
            crate::active_user_alias(&user_seed_dir, &format!("{}-user", cfg.keystore_alias));
        match resolve_user_signer(
            &engine,
            FedIdUse::OwnerSession,
            &owner_alias,
            user_seed_dir.clone(),
        )
        .await
        {
            Ok(Some(owner_signer)) => {
                crate::node_key::follow_owner_across_split(
                    &engine,
                    &owner_signer,
                    &actor_key_id,
                    &node_resolution.node_key_id,
                )
                .await?;
            }
            Ok(None) => tracing::warn!(
                node_key_id = %node_resolution.node_key_id,
                "the node key was minted but no owner signer is on disk, so its \
                 owner-binding could not follow. `owner_of(node)` does not resolve and \
                 CC 3.4.7.3 Clause D is fail-closed: nothing may act through this node \
                 until ownership is established. The OWNED BUT UNBOUND warning names the \
                 remedy when this node already has a ROOT."
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "could not resolve the owner signer to move the owner-binding onto the \
                 node key — the node stays unowned, which is the fail-closed reading"
            ),
        }

        // 0.5.203 re-authored the actor's consent onto the node key here. Gone in
        // 0.5.211 (tracked: CIRISServer#601): every consent read is keyed by the engine's
        // (actor's) key, and persist's by-principals fold does not count a node's
        // row for the agent — the redirect moved rows OFF the key that reads
        // them. The owner's re-sign below (`migrate_consent_to_owner`) is the
        // migration.
    }
    // A ROOT but no owner-binding on the node key: say so, once, with the remedy
    // (CIRISServer#811 — legacy-admin managed agents, remote claims across the split).
    crate::claim_remote::warn_if_owned_but_unbound(
        &engine,
        &node_resolution.node_key_id,
        node_resolution.split_from.as_deref(),
    )
    .await;

    // Consent is by humans: any live grant a machine key authored (the engine key
    // before 0.5.203, the node key 0.5.203–0.5.209, or a provisional pre-claim
    // grant) is re-signed by the owner when the owner's pen is on disk. Unowned
    // nodes and bare harnesses are a no-op here (history: CIRISServer#599).
    match if crate::peer::owner_authored_consent_enabled() {
        crate::node_key::migrate_consent_to_owner(&engine).await
    } else {
        Ok(Vec::new())
    } {
        Ok(moved) if !moved.is_empty() => {
            tracing::info!(peers = ?moved, "boot: machine-authored consent re-signed by the owner")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(
            error = %e,
            "boot: consent re-sign as owner failed — machine-authored grants stay as \
             legacy grantors until the owner's pen is reachable"
        ),
    }
    // Split home: anchor the agent to its human before consent is re-signed —
    // the human's grant names the agent, and the fold finds it only through
    // this anchor (tracked: CIRISServer#601 items 7–8). No-op elsewhere.
    // The owner's registration record must bind its subject or no verify
    // v15.2.0 peer admits it — and it rides the first identity round to every
    // node this owner stewards (history: CIRISServer#606). Healed here, from the
    // owner's own pen, before anything below replicates it.
    // Every outcome is named. The `Ok(_) => {}` arm this replaces swallowed an
    // `Absent` on the production canonical for a whole boot with the owner's pen
    // on disk (history: CIRISServer#606, 2026-09-24): no line, row unchanged.
    match crate::node_key::heal_owner_key_record(&engine).await {
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Rebound)) => {
            tracing::info!("boot: the owner's registration record was rebound (history: #606)")
        }
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Unbound { refusal })) => {
            tracing::warn!(%refusal, "boot: the owner's registration record is UNBOUND and could not be rebound (history: #606)")
        }
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Bound)) => {
            tracing::info!(
                "boot: the owner's registration record already binds its subject (history: #606)"
            )
        }
        Ok(Some(crate::auth::ownership::OwnerKeyRecordState::Absent)) => {
            tracing::warn!("boot: the owner resolved but this node holds no registration record for them — nothing to heal (history: #606)")
        }
        Ok(None) => {
            tracing::info!("boot: no owner pen on this node (unowned, or no user seed registered) — owner record heal skipped (history: #606)")
        }
        Err(e) => tracing::warn!(error = %e, "boot: owner key record heal failed (non-fatal)"),
    }
    // CIRISServer#788 — a seated canonical must be announced by its owner, or no
    // fresh node can reach its KEX keys and signed route (CIRISEdge#682).
    match crate::node_key::ensure_seated_canonical_announced(&engine).await {
        crate::node_key::SeatedAnnounce::NotSeated => {}
        crate::node_key::SeatedAnnounce::Unowned => tracing::info!(
            "boot: seated canonical is unowned — its identity rows reach everyone (tracked: CIRISServer#788)"
        ),
        crate::node_key::SeatedAnnounce::Announced => tracing::info!(
            "boot: seated canonical is ANNOUNCED — its KEX occurrence and route reach every node (tracked: CIRISServer#788)"
        ),
        crate::node_key::SeatedAnnounce::AnnouncedNow { attestation_id } => tracing::warn!(
            attestation_id = ?attestation_id,
            "boot: seated canonical was NOT announced — announced now, signed by its owner; fresh nodes can now reach its KEX occurrence and route (tracked: CIRISServer#788)"
        ),
        crate::node_key::SeatedAnnounce::NotAnnounced { owner } => tracing::error!(
            owner = %owner,
            "boot: this node is SEATED as a canonical but its owner-binding is NOT announced and the owner's pen is not on this node — no fresh node can reach its KEX occurrence or signed route, so key exchange with it never completes (tracked: CIRISServer#788, history: CIRISEdge#682). Fix: place the owner's pen for one boot (the node announces itself) or announce it from the owner's device (POST /v1/self/nodes/{{node}}/announce)"
        ),
        crate::node_key::SeatedAnnounce::CheckFailed(e) => tracing::warn!(
            error = %e,
            "boot: seated canonical announce check could not complete (tracked: CIRISServer#788)"
        ),
    }
    match crate::node_key::anchor_agent_to_owner(&engine).await {
        Ok(Some(pair)) => {
            tracing::info!(bilateral_pair_id = %pair, "boot: agent anchored to owner")
        }
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "boot: agent login ceremony failed (non-fatal)"),
    }
    // Consent is by humans: any live grant a machine key authored (the engine key
    // before 0.5.203, the node key 0.5.203–0.5.209, or a provisional pre-claim
    // grant) is re-signed by the owner when the owner's pen is on disk. Unowned
    // nodes and bare harnesses are a no-op here (history: CIRISServer#599).
    match if crate::peer::owner_authored_consent_enabled() {
        crate::node_key::migrate_consent_to_owner(&engine).await
    } else {
        Ok(Vec::new())
    } {
        Ok(moved) if !moved.is_empty() => {
            tracing::info!(peers = ?moved, "boot: machine-authored consent re-signed by the owner")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(
            error = %e,
            "boot: consent re-sign as owner failed — machine-authored grants stay as \
             legacy grantors until the owner's pen is reachable"
        ),
    }
    // STAGE 1 (FSD/GENESIS_TO_SCORE.md) — install the baked trust root and accept
    // it. Two acts on purpose: installing records makes the root KNOWN; accepting
    // it is this node's own signed `trust:accepts` edge, and the one row an
    // operator deletes to un-trust. A bundle may seed records; it may never assign
    // a stranger a trust root.
    //
    // Non-fatal: an unminted mesh ships a bundle-shaped seed with no charter, and
    // a node booting against that is a legitimate state — it simply cannot serve
    // traces yet. `install_baked_trust_root` says so once, loudly, at boot rather
    // than leaving it to be inferred from withheld frames later.
    if let Err(e) = crate::mesh_genesis::install_baked_trust_root(&engine).await {
        tracing::debug!(error = %e, "baked trust root did not install");
    }
    // THE OWNER ACCEPTS THE ROOT (CIRISServer#632 step 2; CIRISEdge#659 walk).
    // Trust lives on the owner: edge's `Rooted(P)` at node N is
    // `∃R ∈ roots_of(owner_of(N)) ∩ roots_of(owner_of(P))`, and `roots_of(k)`
    // is the live `delegates_to(k → R, infra:*)` at federation — keyed on the
    // OWNER. The node→R edge above is bootstrap default trust; the owner's own
    // signed acceptance is what makes this node placeable in the mesh. Written
    // wherever the owner's pen exists: here at boot (the already-claimed
    // fleet, and the production canonical on its one boot with the pen), at
    // claim, and at import. Idempotent; every outcome named.
    match crate::node_key::accept_roots_as_owner(&engine).await {
        Ok(Some(newly)) if !newly.is_empty() => tracing::info!(
            roots = ?newly,
            "boot: the OWNER accepted this node's trust root(s) — delegates_to(owner → root, \
             infra:*) at federation; peers sharing a valid root now read this node Rooted"
        ),
        Ok(Some(_)) => tracing::info!(
            "boot: the owner's acceptance of every trust root this node accepted is already on \
             record (nothing written)"
        ),
        Ok(None) => tracing::info!(
            "boot: no owner pen on this node (unowned, or claimed remotely) — the owner's root \
             acceptance is FILED AS AN OWNER REQUEST on an owned node (GET \
             /v1/self/owner-requests, signed on the owner's own device); until it is applied \
             this node is not Rooted by any peer (CIRISEdge#659)"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "boot: the owner's root acceptance FAILED (non-fatal) — this node stays un-Rooted \
             by every peer until it is written"
        ),
    }
    // WHAT STATE IS THIS NODE ACTUALLY IN? Ask persist, do not infer it from
    // whether the install returned Err (history: CIRISServer#400, persist v31.0.0).
    //
    // Before this, a failed install logged `stage 1 FAILED` — which reads as a
    // fault and is wrong twice over. A node that has not had its ceremony yet is
    // not broken, it is PRE-GENESIS; and an install can partially succeed, which
    // is worse than either outcome the old message could express. The v31 seed
    // installs the KEY plane cleanly and its DELEGATION rows are refused (#598:
    // the charter carries no signed `asserted_at`), so the node looked ROOTED —
    // family present, `entrenched: true` — while its conferral rows could never
    // install. persist added a fourth posture leg precisely to catch that.
    //
    // Re-derived per call, never cached: the pre-genesis → entrenched transition
    // happens WHILE THE PROCESS RUNS, because the operator runs the ceremony
    // against a live node and it becomes rooted without a restart.
    match engine.genesis_posture().await {
        p if p.entrenched() => {
            tracing::info!("trust root entrenched — this node is rooted and serves normally");
        }
        // persist v53 (CIRISPersist#973, FSD/FINAL_GENESIS.md §3 item 7): the
        // bake this binary carries was not adopted, but the PREVIOUS root still
        // stands. Not "no trust root" — that would send an operator to import a
        // root the node already has (Codex on #725). persist words it.
        p => {
            let detail = p
                .banner()
                .unwrap_or_else(|| "posture unavailable".to_string());
            tracing::warn!(
                posture = ?p,
                "NO TRUST ROOT CONFIGURED — import one or create one (run a genesis ceremony). \
                 The node runs and reports; every root-requiring gate refuses and trace:* rows \
                 are withheld until it is rooted. Detail: {detail}"
            );
            crate::mesh_genesis::announce_no_trust_root(&detail);
        }
    }

    // CIRISPersist#543 AV-77 (v22.0.0) — ARM the in-band peer de-admission gate.
    // Until this node declares its OWN key id to persist, the gate is DORMANT:
    // the `revocation:peer_admission:v1` refusal has no "me" to evaluate
    // `attesting_key_id == self` against, so a de-admitted peer keeps writing.
    // Called from BOTH composition entry points through one helper — see
    // `arm_peer_deadmission_gate`.
    arm_peer_deadmission_gate(&engine).await?;
    // TEST-ANCHOR-ONLY (CIRISServer#258): in a `test-anchor` build with
    // CIRIS_TESTING_MODE=true, self-bless with the SW test trust root so the
    // local harness canonical roots with no operator YubiKeys. No-op in prod.
    #[cfg(feature = "test-anchor")]
    crate::test_bless::maybe_test_bless_self(&engine, &cfg).await?;

    crate::compose_status::phase("substrate_identity");
    // ── The node-scoped `substrate_persist` producer identity (CIRISServer#181) ─
    // A SEPARATE hybrid key (identity_type = substrate_persist) the node uses to
    // author substrate-RESERVED rows — today the CC 4.5.13 `content_class:*`
    // infohazard flag (POST /v1/safety/flag). The node's OWN key is `node`-typed
    // (infrastructure, CC 1.13.5) and CANNOT emit a reserved prefix
    // (`federation_reserved_prefix_emitter_mismatch`); a federation_keys row is
    // one identity_type per key_id, so the reserved-flag authority lives in this
    // second, dedicated key. Minted+sealed at boot, registered through the same
    // canonical admission gate as the node key. The duty-HOLDER authorizes the
    // flag at the HTTP layer; THIS key SIGNS it.
    let (substrate_signer, substrate_identity) = substrate_persist_signer(&cfg).await?;
    let substrate_key_id = register_substrate_key(&engine, &substrate_identity).await?;
    tracing::info!(
        substrate_key_id = %substrate_key_id,
        "registered node substrate_persist identity (content_class flag producer; \
         CIRISServer#181)"
    );

    // Seed the node's federation identity into the graph so the client's Graph page
    // is never empty on a fresh install (mirrors the agent's agent/identity seed).
    // No key id is passed: the identity written into the graph is resolved from
    // the ENGINE that will sign as it (CIRISServer#372 Level 2). `cfg.key_id` is
    // that same value on this path — it was re-derived above — but a value that
    // *happens* to agree is not the same fact as a value that *cannot* disagree.

    // Project persist's rich CEG state (owner-binding, owned nodes, the humanity
    // accord family + holders, canonical servers, every config:* value, and the
    // node's authored attestations) into the memory graph as typed, CEG-native
    // nodes + edges — so the client's Graph page is a contextual mesh of
    // AttestationCards, not a single lonely identity node (CIRISServer#127++).
    // Idempotent, version-safe, fail-secure (a projection error only logs).

    crate::compose_status::phase("config_resolution");
    // ── CONFIG-AS-CEG resolution (Server 0.5 Phase 2) ─────────────────────────
    // Resolve the migrated runtime-tunable knobs from the corpus's signed
    // `config:*` objects (baked default per absent key) into the initial snapshot,
    // and publish it on a `watch` channel. Consumers read the LIVE snapshot: the
    // scorer reads it HOT each cycle (cadence/window/gate/target retune with no
    // restart); the replication reconciler sources its cadence from it (hot); the
    // edge transport + posture (`transport.*`, `mode`) are boot-structural — built
    // once from this snapshot, reconcile on next boot (the value now lives in CEG,
    // not env). The config reconciler (spawned below) re-resolves + republishes on
    // its cadence + a `POST /v1/config` nudge.
    let initial_config = crate::config_reconcile::resolve(&engine).await;
    tracing::info!(
        ?initial_config,
        "resolved initial config:* snapshot (Server 0.5 — knobs now live in CEG, not env)"
    );

    // Apply the boot-structural NETWORK knobs from the resolved snapshot onto the
    // node config BEFORE the edge is built. `net.listen_addr` / `net.bootstrap_peers`
    // were env (CIRIS_SERVER_LISTEN_ADDR / CIRIS_SERVER_BOOTSTRAP_PEERS); they are
    // now config:* objects with baked defaults. A malformed listen_addr falls back
    // to the value `from_home` already baked in (never wedge boot on a bad row).
    let mut cfg = cfg;
    match initial_config.listen_addr.parse::<std::net::SocketAddr>() {
        Ok(addr) => cfg.listen_addr = addr,
        Err(e) => tracing::warn!(
            value = %initial_config.listen_addr,
            error = %e,
            "config:* net.listen_addr is not a valid host:port — keeping the baked default"
        ),
    }
    // Reachability = the BAKED canonical servers' signed envelope transport hints
    // (CIRISPersist#381), unioned with the optional `net.bootstrap_peers` override.
    // The baked hints are the primary source (self-describing seed, no compiled-in
    // IP); config is the break-glass. Returns empty until persist bakes the hints,
    // so this is a no-op on a substrate without the field (forward-compatible).
    {
        let mut peers = canonical_bootstrap_addrs(&engine).await;
        let n_canonical = peers.len();
        peers.extend(crate::config::parse_bootstrap_peers(
            initial_config.bootstrap_peers.iter().cloned(),
        ));
        peers.sort();
        peers.dedup();
        tracing::info!(
            canonical_hints = n_canonical,
            total = peers.len(),
            "bootstrap dial set resolved (baked canonical envelope hints + net.bootstrap_peers override)"
        );
        cfg.bootstrap_peers = peers;
    }
    let cfg = cfg;

    let (config_tx, config_rx) = watch::channel(initial_config.clone());

    crate::compose_status::phase("root_bootstrap");
    // ── ROOT-user bootstrap (CIRISServer#19) ──────────────────────────────────
    // Server 0.5 (zero env): a fresh node has NO baked root — it trusts
    // ciris-canonical (per the constitution) and the FOUNDER claims ROOT via the
    // first-run POST /v1/setup/root (NodeCode + one-time PIN) flow. The prior
    // env-seed pre-seed branch (CIRIS_ROOT_*) is deleted, so this is always a clean
    // no-op-then-claim: `bootstrap_if_needed` returns NoSeedAvailable and the
    // serve-only-until-owned floor + the require_owner_bound gate stay EXACTLY as-is.
    // On a successful claim the founder's identity becomes WaRole::Root →
    // UserRole::SystemAdmin, which is what the owner-gated peering requires. Idempotent.
    let bootstrap_outcome =
        match crate::auth::bootstrap::bootstrap_if_needed(&engine, &this_node).await {
            Ok(outcome) => {
                tracing::info!(?outcome, "root-user bootstrap evaluated");
                outcome
            }
            // A bad seed must not silently downgrade owner-claim to "open forever"; fail boot.
            Err(e) => return Err(anyhow::anyhow!("root-user bootstrap: {e}")),
        };

    // The node's OWN self-signed SignedKeyRecord as JSON — built ONCE at boot
    // (stable for the node's lifetime), served verbatim by
    // GET /v1/federation/self-key-record and the public record a peer registers
    // to admit this node's replicated rows.
    //
    // On a SPLIT node the engine's record names the ACTOR; the peer that
    // registers it would then refuse every node-signed row as an unknown
    // attester. The record served is the one for the key that signs this
    // node's rows — the held node key record (CIRISServer#563, Codex on #564).
    let minted_self_record = match crate::node_key::held_node_key_record_json() {
        Some(node_record) => node_record,
        None => self_key_record_json(&engine, &cfg).await?,
    };
    // SERVE THE REGISTERED RECORD, not a fresh mint. `build_self_key_record`
    // stamps `valid_from = now` on every call, and registration is first-seen:
    // a reboot (or the seconds between the register and this line) leaves the
    // directory holding one version while the route handed peers another. A
    // peer that admitted the served copy then refused the canonical's relay of
    // the registered one as `conflicting_version` (terminal) — every peering
    // forked the record the rest of the mesh carries (CIRISEdge, 2026-10-21).
    let self_key_record_json = registered_self_record_json(&engine, &minted_self_record)
        .await
        .unwrap_or(minted_self_record);

    // THIS node's own NodeCode (the QR-able federation-key bootstrap handle, CEG
    // §0.10) — built ONCE at boot from the node's steward key_id + the raw Ed25519
    // pubkey of its federation signing key + the config:* node.alias hint.
    // Served (unauthenticated) by GET /v1/federation/node-code and used to
    // identity-pin the first-run ROOT claim (POST /v1/setup/root). Stable for the
    // node's lifetime.
    // The node alias hint comes from the resolved config:* `node.alias` (Server
    // 0.5 — no CIRIS_NODE_ALIAS env); falls back to the node key_id when unset.
    let node_alias = if initial_config.node_alias.trim().is_empty() {
        this_node.clone()
    } else {
        initial_config.node_alias.clone()
    };
    let node_code = node_self_code(&engine, &cfg, Some(node_alias)).await?;
    let node_code_response_json = crate::federation_nodecode::render_response_json(&node_code)
        .map_err(|e| anyhow::anyhow!("render this node's NodeCode response: {e}"))?;

    crate::compose_status::phase("claim_pin");
    // ── One-time CLAIM PIN — the operator-presence secret for the first-run
    //    ownership claim (CIRISServer first-run-PIN). On a FRESH, UNCLAIMED boot
    //    (no ROOT WaCert, no seed → BootstrapOutcome::NoSeedAvailable) mint a
    //    cryptographically-random, operator-typable PIN, print it in an unmissable
    //    banner ALONGSIDE the NodeCode, and arm the POST /v1/setup/root route with
    //    it. If a ROOT already exists (AlreadyBootstrapped / SeededRoot) NO PIN is
    //    minted — the route is 409-closed anyway. The PIN closes the hole that the
    //    NodeCode alone is a freely-shareable PUBLIC handle; it is printed ONLY to
    //    the console/log (and ALSO to the conventional `home/claim_pin` file for
    //    headless ops) and is NEVER served over any HTTP route.
    let claim_pin: Option<String> =
        if bootstrap_outcome == crate::auth::bootstrap::BootstrapOutcome::NoSeedAvailable {
            let pin = crate::auth::bootstrap::generate_claim_pin();
            let node_code_str = crate::nodecode::encode(&node_code).map_err(|e| {
                anyhow::anyhow!("encode this node's NodeCode for the claim banner: {e}")
            })?;
            crate::auth::bootstrap::announce_ownership_unclaimed(
                &node_code_str,
                &pin,
                Some(cfg.claim_pin_file()),
            );
            // Raw-stderr breadcrumb (CIRISServer#277). On the embedded/Chaquopy
            // topology the tracing file sink can be 0-byte at compose, so the
            // mint DECISION is otherwise unobservable on-device. stderr reaches
            // logcat; the PIN itself stays off this line (in-process accessor +
            // banner only) — this just proves the mint path was taken.
            eprintln!(
                "[ciris-server] first-run claim PIN MINTED (node unclaimed) — \
                 retrieve in-process via first_run_claim_pin() [#277]"
            );
            Some(pin)
        } else {
            tracing::info!(
            "node already has a ROOT owner — no first-run claim PIN minted (setup/root is closed)"
        );
            // Same breadcrumb for the skip branch: answers the #277 question of
            // whether an UNCONFIGURED embedded first-run wrongly reports a ROOT
            // owner (which would suppress the mint on this topology).
            eprintln!(
                "[ciris-server] no first-run claim PIN minted — node already has a \
                 ROOT owner (bootstrap outcome={bootstrap_outcome:?}) [#277]"
            );
            None
        };

    // 0.6 rev1: no edge runtime. Edge 47 rev 1 has no `Edge`; the mesh
    // (`ciris_edge::mesh::{Mesh, MeshConfig, MeshHandle}`) returns in a later
    // rev, and with it transport binding, peering, replication, the mesh relay
    // and the mesh-config consumers. The node serves its HTTP surface alone.
    let identity_actor: Option<String> = crate::node_key::actor_identity().map(str::to_owned);
    let identity_json = local_identity_json(
        &engine,
        None,
        &node_resolution.node_key_id,
        identity_actor.as_deref(),
    )
    .await
    .context("assemble /v1/identity aggregate")?;
    crate::mesh_genesis::carry_allegiance_from_canonicals(&engine, &[]).await;
    let config_notify = Arc::new(tokio::sync::Notify::new());

    crate::compose_status::phase("read_api_bind");
    // ── Lens read API (the 7 frozen endpoints) + the FULL fabric surface over
    //    the shared Engine. ALWAYS served (CIRISServer#279): this one listener
    //    also carries /v1/identity, auth, setup/claim, config, ingest — the
    //    node's entire HTTP interface. It was previously gated on
    //    `caps.lens_store` (free disk ≥ 5 GiB), which was meant to protect the
    //    GROWING lens corpus — but on a low-disk host (a stock Android emulator
    //    has ~2-4 GiB free) the gate silently produced a node with NO port 4243
    //    at all: no bind, no error, no panic — the embedded app could never
    //    claim/login, and the only witness was one INFO line on a dark sink.
    //    The read surface is read-only and corpus-safe; the corpus-GROWTH tiers
    //    (scorer, replication) stay gated on `caps.lens_store`
    //    below. ──────────────────────────────────────────────────────────────
    if !caps.lens_store {
        tracing::warn!(
            disk_free_gib = caps.disk_free_gib(),
            min_gib = cfg.lens_store_min_gib,
            "lens-store capability OFF (low disk) — corpus-growth tiers (scorer/\
             holonomic/replication) disabled, but the read API + fabric surface \
             still serve on the read-API port [history: #279]"
        );
    }
    // The serve marker goes down BEFORE the bind: lens-core binds and exposes
    // the accept loop inside the call below, so a marker written after it
    // returns would leave a window with a live listener and no marker
    // (CIRISServer#568, Codex on #569). Withheld when a previous serve is
    // still running — its marker is not ours to overwrite, and the bind is
    // about to fail against it anyway. A bind failure clears ours again.
    let marker_written = if crate::serve_marker::previous_still_running(&previous_serve) {
        tracing::warn!(
            "serve marker withheld — the previous serve on this home is still running; \
             its marker stands until it stops (history: CIRISServer#568)"
        );
        false
    } else {
        match crate::serve_marker::write(&cfg.data_dir, cfg.read_api_addr(), &this_node) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "could not write the serve marker");
                false
            }
        }
    };
    // THE PAIR-ROOM DRIVER (edge v38 / persist v52, CIRISPersist#955): the chat
    // router and its driver share ONE room state, so a read and a tick never
    // key a room twice. A person asks for a chat once and waits — the driver
    // completes the two-step join and the MLS handshake with nobody reading
    // (`contacts_chat::PairRoomDriver`). Supervised like the session claims.
    let (pair_rooms_sd_tx, pair_rooms_sd_rx) = watch::channel(false);
    let (chat_router, pair_room_driver) = crate::contacts_chat::router_with_driver(
        Arc::clone(&engine),
        Arc::clone(&chat_node_signer),
        crate::user_seed_dir(&cfg),
        // The live transport, so the contact ladder can run its `discover`
        // rung — "is there somewhere to send" — through edge's own `RouteLens`
        // instead of this module deciding what reachable means.
        None,
        // CIRISEdge#499 — the host drives the scope-address plane it armed: a
        // keyed room is installed, advanced on every epoch, sealed on the
        // cadence loop below.
        None,
    );
    let pair_rooms_join = pair_room_driver.spawn(pair_rooms_sd_rx);
    let read = {
        let router: axum::Router = {
                // 0.6 rev1: persist v62 has no `HybridPolicy`; the routers keep the
                // placeholder until their auth is ported.
                let strict = crate::gone::persist::prelude::HybridPolicy::default();
                // Capture the adapter + its shared-core handle for the move
                // closure (the seam: fold the adapter's routers in below).
                let adapter = Arc::clone(&adapter);
                let adapter_ctx = adapter_ctx.clone();
                // The accord peer base URLs (self excluded) — the shared gossip set for
                // BOTH the kill-switch (accord::router_with_halt) and the co-scrub partial
                // fan-out (accord_provision::build). Same discipline as the halt: never
                // gossip back to self.
                let accord_peers: Vec<String> = cfg
                    .bootstrap_peers
                    .iter()
                    .filter(|a| **a != cfg.listen_addr)
                    .map(|a| format!("http://{a}"))
                    .collect();
                let provision = crate::accord_provision::build(
                    Arc::clone(&engine),
                    accord_peers.clone(),
                    cfg.home.clone(),
                );
                crate::compose_status::mark("provision_built");
                let r = identity_router(identity_json)
                    // Server health — the node's OWN liveness (/health, /v1/health,
                    // /v1/system/health). Mandatory base; the agent enriches the
                    // /v1/system/health endpoint with optional cognitive health.
                    .merge(crate::health::router_with_brain(adapter.brain_upstream()))
                    // The wire vocabularies, so no picker hardcodes a member
                    // (CIRISPersist#625). Ungated: public value sets, not node state.
                    .merge(crate::vocabulary_surface::router())
                    // The graded-act ladder, so the UI renders tiers, scopes and
                    // reversals from one table instead of re-deriving them.
                    .merge(crate::operations_catalogue::router())
                    // GET /v1/system/verify-status — read-only CIRISVerify status
                    // (loaded + the node's derived key_id + custody class) for the
                    // client's Trust & Security display. The verify family is in the
                    // node substrate, so this is node-valid. TODO(verify-status):
                    // report the real custody class from the federation signer's
                    // attestation; SOFTWARE_ONLY is the honest floor until then.
                    .merge(crate::health::verify_status_router(
                        Arc::clone(&engine),
                        "SOFTWARE_ONLY".to_string(),
                    ))
                    // login ceremony (self-at-login → user-managed consent). The
                    // admin-eligibility allowlist is the boot-resolved config:*
                    // auth.admin_key_ids (Server 0.5 — replaces CIRIS_ADMIN_KEY_IDS).
                    .merge(crate::auth::self_login::router(
                        Arc::clone(&engine),
                        strict,
                        initial_config.admin_key_ids.clone(),
                    ))
                    // self-occurrence enrollment (CIRISServer#76): add a second
                    // device (phone) as an occurrence of the self + revoke a
                    // lost/stolen one + list the device roster. Signed by an
                    // existing active occurrence / the identity root (the
                    // signature is the gate — same posture as self/login).
                    .merge(crate::auth::occurrence::router(Arc::clone(&engine), strict))
                    // first-run ROOT claim (CIRISServer#19): POST /v1/setup/root —
                    // founder claims ROOT (→ SYSTEM_ADMIN) on a fresh, seedless node.
                    // Identity-pinned to THIS node's NodeCode (CEG §0.10): the claim
                    // must carry the node's own key_id+pubkey (the out-of-band code),
                    // proving the founder reached the intended node, not a spoof.
                    // Setup/apex routes (bootstrap, claim-remote, self/identity)
                    // open during first-run WITHOUT an owner session, so they are
                    // additionally restricted to LOOPBACK peers (the read API binds
                    // 0.0.0.0; federation reads stay public, these do not).
                    // bootstrap::router self-guards now (v0.5.37): /v1/setup/root is
                    // PIN + signed-owner-binding gated and network-reachable (no
                    // tunnel needed for a remote/delegated claim); the no-PIN setup
                    // reads (status, owned-nodes) keep their own loopback layer
                    // INSIDE the router. So no blanket loopback layer here.
                    .merge(crate::auth::bootstrap::router(
                        Arc::clone(&engine),
                        strict,
                        node_code.key_id.clone(),
                        node_code.pubkey_ed25519_base64.clone(),
                        claim_pin.clone(),
                        // The durable PIN file to delete on a successful claim
                        // (the same conventional path announce_ownership_unclaimed
                        // writes). Only meaningful when a PIN was minted.
                        claim_pin.as_ref().map(|_| cfg.claim_pin_file()),
                    ))
                    // TRUST ROOT: import / list / delete (CIRISServer#400).
                    // CREATE already existed (the genesis ceremony); these are the
                    // other three verbs. Loopback-gated inside the router — a
                    // node's trust root is the operator's decision, made at the
                    // operator's own machine.
                    .merge(crate::trust_root_api::router(
                        Arc::clone(&engine),
                        node_code.key_id.clone(),
                    ))
                    // ...and the one PUBLIC trust-root read: the bundle this node
                    // runs on (FSD/FINAL_GENESIS.md §3 item 8).
                    .merge(crate::trust_root_api::public_router(
                        Arc::clone(&engine),
                        node_code.key_id.clone(),
                    ))
                    // claim REMOTE ownership (substrate-native, node-to-node):
                    // POST /v1/setup/claim-remote — the LOCAL node decodes the
                    // target NodeCode, builds + hybrid-signs the owner-binding
                    // with the responsible USER's key, and POSTs it to the
                    // target's POST /v1/setup/root. Owner-gated once owned; open on
                    // first-run + loopback. The user signer is resolved at request
                    // time (see below) so a fed-ID minted during this same wizard is
                    // available to the self-claim that follows it.
                    .merge(
                        crate::claim_remote::router(
                            Arc::clone(&engine),
                            node_code.key_id.clone(),
                            // Resolve the responsible-user signer at REQUEST time from
                            // these inputs (the fed-ID is minted during the wizard, after
                            // boot), so the automated self-claim that follows the mint
                            // finds it. Was a boot-resolved Option (always None on a fresh
                            // node) — which left claim-remote permanently disabled.
                            format!("{}-user", cfg.keystore_alias),
                            crate::user_seed_dir(&cfg),
                            // SELF-claim loopback fallback: this node's own read-API URL,
                            // used when a loopback node's NodeCode carries no transport.
                            format!("http://127.0.0.1:{}", cfg.read_api_addr().port()),
                            // Hybrid-verify policy for the local upgrade-owner apply.
                            strict,
                            // The record every claimed target admits, so the
                            // device that claimed it is known there (#678).
                            Some(self_key_record_json.clone()),
                        )
                        .layer(axum::middleware::from_fn(
                            crate::auth::loopback::require_loopback,
                        )),
                    )
                    // ADD A DEVICE (CIRISServer#177, FSD/ADD_DEVICE.md): B's
                    // loopback first-run routes + A's owner-session routes. The
                    // device-join answerer and the send handle are wired on the
                    // edge below.
                    .merge(crate::add_device::router(
                        crate::add_device::AddDeviceState {
                            engine: Arc::clone(&engine),
                            node_key_id: node_code.key_id.clone(),
                            node_code: crate::nodecode::encode(&node_code).unwrap_or_default(),
                            self_key_record: serde_json::from_str::<
                                crate::gone::persist::federation::types::SignedKeyRecord,
                            >(&self_key_record_json)
                            .ok(),
                            user_key_id: format!("{}-user", cfg.keystore_alias),
                            user_seed_dir: crate::user_seed_dir(&cfg),
                            identity_dir: cfg.identity_dir.clone(),
                            local_self_url: format!(
                                "http://127.0.0.1:{}",
                                cfg.read_api_addr().port()
                            ),
                            claim_pin_file: cfg.claim_pin_file(),
                            policy: strict,
                        },
                    ))
                    // MESH CONTROL RELAY (#128 Phase D — C1): POST /v1/mesh/relay.
                    // The owner (or an `owner:act-on-behalf` dgrant whose
                    // constraints permit `mesh_relay`) drives an allow-listed
                    // owner-op on an owned REMOTE node addressed purely by
                    // key_id: the endpoint hybrid-signs the control envelope
                    // with the owner fed-ID (same request-time signer inputs as
                    // claim-remote above) and ships it over the mesh seam as
                    // opaque kind 0x0000_0001 (FSD/RNS_CONTROL_RELAY.md §6).
                    // provision/ensure the local node's USER federation identity
                    // (CIRISServer#21): POST /v1/self/identity — mints a hardware-
                    // rooted (YubiKey / TPM-SE / software) user identity + returns
                    // its key_id + fedcode. Owner-gated; the federation-ID wizard
                    // in the app drives it.
                    .merge(
                        crate::identity::router(
                            Arc::clone(&engine),
                            // The user-identity mint alias is `<keystore_alias>-user`
                            // (a KEYSTORE blob) — pass the RAW label so the minted
                            // blob matches what `user_identity_signer` re-opens.
                            cfg.keystore_alias.clone(),
                            crate::user_seed_dir(&cfg),
                        )
                        .layer(axum::middleware::from_fn(
                            crate::auth::loopback::require_loopback,
                        )),
                    )
                    // PORTABLE software identity occurrence (bootstrap): POST
                    // /v1/self/occurrence/portable mints a fresh *software* hybrid
                    // keyset into a chosen USB dir + binds it as a primary-authorized
                    // occurrence of the owner's self; POST /v1/self/associate installs
                    // a portable keyset as THIS device's user fed-ID. Owner-gated
                    // per-handler + loopback-only (the node does all the file I/O; no
                    // key material crosses the wire). The owner accepts that a software
                    // keyset is inherently insecure — the labeled trade-off.
                    .merge(
                        crate::auth::portable_occurrence::router(
                            Arc::clone(&engine),
                            Arc::new(cfg.clone()),
                        )
                        .layer(axum::middleware::from_fn(
                            crate::auth::loopback::require_loopback,
                        )),
                    )
                    // sessions/tokens: login / logout / me / refresh / owner-hint
                    .merge(crate::auth::session::router(Arc::clone(&engine)))
                    // OAuth front-door + native google/apple. The callback base
                    // is the boot-resolved config:* auth.oauth_callback_base_url
                    // (Server 0.5). Its default is EMPTY, and the router treats
                    // empty as "nothing stored" — falling back to
                    // OAUTH_CALLBACK_BASE_URL in the environment before the
                    // loopback default. Not a reversal of the config-as-graph
                    // move: writing this key needs an owner session, which needs
                    // a sign-in, which is what the key configures, so a fresh
                    // deployment could never write it (CIRISServer#435).
                    .merge(crate::auth::oauth::router(
                        Arc::clone(&engine),
                        initial_config.oauth_callback_base_url.clone(),
                    ))
                    // Link an OAuth identity onto an EXISTING certificate — the
                    // port of the agent's `link_oauth_identity`. Sign-in could
                    // resolve a pair but nothing could establish one except the
                    // claim, so an owner who set the node up with a portable
                    // fed-ID and then signed in with Google became a second
                    // identity on their own node. This is "join your existing
                    // self".
                    .merge(crate::auth::oauth_link::router(Arc::clone(&engine)))
                    // API keys + service-token revocation
                    .merge(crate::auth::api_keys::router(Arc::clone(&engine)))
                    // device-authorization grant (RFC 8628 shape): authorize an
                    // external client/agent to act on the OWNER's behalf via the
                    // node API. code → owner-approve (hardware fed-ID session) →
                    // poll → DELEGATED token (owner authority + actor attribution).
                    .merge(crate::auth::device_grant::router(
                        Arc::clone(&engine),
                        // The LOCAL responsible-owner's fed-ID (the delegates_to
                        // issuer) + where its signer re-opens (hardware presence
                        // prompted on approve/revoke).
                        format!("{}-user", cfg.keystore_alias),
                        crate::user_seed_dir(&cfg),
                    ))
                    // attestation / consent / erasure (CEG-native)
                    .merge(crate::auth::attestation::router(
                        Arc::clone(&engine),
                        strict,
                    ))
                    .merge(crate::auth::consent::router(Arc::clone(&engine), strict))
                    .merge(crate::auth::erasure::router(Arc::clone(&engine), strict))
                    // device-auth setup (scaffold). The session file lives under
                    // the node home (Server 0.5 — no CIRIS_HOME/$HOME env).
                    .merge(crate::auth::device_auth::router(
                        Arc::clone(&engine),
                        cfg.home.clone(),
                    ))
                    // owner-directed federation peering: GET self-key-record +
                    // POST peering (each node authors its OWN consent grant).
                    .merge(crate::federation_admin::router(
                        Arc::clone(&engine),
                        // The NODE's identity: the wire identity the split
                        // established, else the configured key (which then IS
                        // the node). `cfg.key_id` is the ACTOR on a split node,
                        // and the owner-binding and consent both live on the
                        // node key (CC 3.4.7.3, CIRISServer#563).
                        crate::node_key::wire_identity()
                            .map(str::to_owned)
                            .unwrap_or_else(|| cfg.key_id.clone()),
                        self_key_record_json.clone(),
                        // Nudge the reconciler after a consent write (CEG changed)
                        // — but ONLY when a runtime exists to converge. The handler
                        // itself never touches the runtime; this is just a signal.
                        None,
                    ))
                    // The graded admin-op ladder (CIRISServer#346, tiers 0–4):
                    // preview → annotate / throttle / quarantine / descend /
                    // de-admit, each committing the hash its preview returned.
                    // Owner-gated on the same spine as peering, and gated a
                    // second time on a persist-side delegation scope
                    // (`review` / `moderate` / `slash`) re-walked from this
                    // node's own verified state.
                    //
                    // Plus the two rungs that do not act on someone else
                    // (CIRISServer#345): tier S — /v1/admin/self, the three
                    // self-directed standings and the six acts that move them,
                    // the only rung reachable under partition — and tier R —
                    // /v1/admin/reader/*, this reader's own accept/refuse
                    // policy over other parties' judgements. Both take the
                    // OWNER's own `infra:serve` grant, not a third party's.
                    //
                    // #372: takes no key id. The surface resolves the identity
                    // its own signer uses; a CLI label cannot disagree with it.
                    // THE MESH CONFIGURATION SURFACE (CIRISServer#346, the
                    // fourth tab): GET /v1/mesh-config (effective values,
                    // provenance, counting-down TTLs, the closed key registry)
                    // + GET /v1/mesh-config/history + the two write paths,
                    // POST /v1/mesh-config/durable and
                    // POST /v1/mesh-config/relief. The key registry, the
                    // emergency TTL bound and the durability ruling are all
                    // read from persist; this node restates none of them, so a
                    // substrate reversal needs no edit here. Reads are gated on
                    // the delegatable `read_node_state` verb; writes on the
                    // never-delegatable `wipe` verb, as the graded ladder is.
                    // THE COMMONS SURFACE (CIRISServer#367): GET
                    // /v1/commons/standing + POST /v1/commons/{objections,
                    // ballots,dismissals}. Consent protects the private plane
                    // structurally and gives the commons nothing, because in
                    // the commons everyone has already consented to look — so
                    // the commons polices itself by reverse quorum. ONE
                    // objection raises the brake; the cohort's own m-of-n
                    // lifts it; silence past the steward deadline escalates to
                    // a quorum of RESPONDENTS rather than of the roster, which
                    // is what lets a quiet community still resolve. Every
                    // threshold, window and verdict is persist's
                    // `resolve_reverse_quorum`, folded at read time; this node
                    // encodes none of them. Reads on the delegatable
                    // `read_node_state` verb, writes on the never-delegatable
                    // `wipe` verb — a session gate, never a second threshold.
                    // CONFIG-AS-CEG (Server 0.5): the owner-gated /v1/config
                    // surface over the signed GraphConfig store. A write is gated
                    // the SAME way peering is (serve-only floor + SYSTEM_ADMIN owner
                    // session). Phase 2 wires the config loop's OWN notify: a
                    // successful write nudges the config reconciler so the live
                    // ResolvedConfig snapshot converges promptly (the API never
                    // touches the runtime — it writes CEG + nudges this loop).
                    .merge(crate::config_api::router(
                        Arc::clone(&engine),
                        Some(Arc::clone(&config_notify)),
                    ))
                    // THIS node's public NodeCode (CEG §0.10): GET
                    // /v1/federation/node-code — the QR-able bootstrap handle an
                    // operator reads off the node and hands to a founder's app.
                    .merge(crate::federation_nodecode::router(
                        node_code_response_json.clone(),
                    ))
                    // The SAFETY FOUNDATION (CIRISServer#20): the /v1/safety/*
                    // surface the client safety cards drive — age-assurance +
                    // the protective age-gate, moderation as a delegable DUTY
                    // (the §11.10 admit-iff gate, composed from persist v9.0.0),
                    // the CC 4.5.4 named-moderator existence invariant
                    // (fail-secure + merit auto-promotion), and the opt-in
                    // per-group watchlist config (the matcher defers to the
                    // NodeCore content seam). Built AHEAD of media/social content.
                    // HUMANITY_ACCORD surface (CIRISServer#41): accord-holder
                    // registry (owner-gated register + cold-start GET
                    // /v1/accord-holders) + the server-canonical 2-of-3 invocation
                    // kill-switch (CC 4.2.1 / §9.2.1) + the OPERATIONAL halt — POST
                    // /v1/accord/message replicates an authentic accord message to
                    // all known peers and, for a 2-of-3 CONSTITUTIONAL, replicates
                    // FIRST then latches the disk halt (HUMANITY_ACCORD_HALT under
                    // home, gating all future startups) and terminates. The
                    // safe-mesh floor.
                    .merge(crate::accord::router_with_halt(
                        Arc::clone(&engine),
                        crate::accord::AccordHalt {
                            home: Some(cfg.home.clone()),
                            // Replicate accord messages to known peers — EXCLUDING
                            // self (an operator who lists this node in bootstrap_peers
                            // must not make it gossip/halt-loop back to itself).
                            peers: accord_peers.clone(),
                            // #347: the latch's release binding names THIS node,
                            // so an offline release token is not replayable
                            // against any other node in the mesh — the NODE key,
                            // never the agent on a split home.
                            node_id: Some(this_node.clone()),
                        },
                    ))
                    // ACCORD-HOLDER PROVISIONING (CIRISServer#41, the safe-mesh
                    // floor): POST /v1/accord/provision-holder — the loopback-only
                    // setup route behind the guided desktop "Provision Accord
                    // Holder" flow. Drives accord_custody::provision_portable_holder
                    // from the holder's already-FIPS-approved YubiKey + the chosen
                    // ML-DSA USB path. LOOPBACK-only (a holder-device op run on the
                    // node's own host; the OWNER gate is downstream at POST
                    // /v1/accord/holder). pkcs11-feature-gated (NotSupported
                    // without it). Mirrors the other setup routers' loopback guard.
                    .merge(provision.loopback.layer(axum::middleware::from_fn(
                        crate::auth::loopback::require_loopback,
                    )))
                    // DUTY CONFERRAL (CIRISServer#392): POST /v1/accord/duty/propose
                    // + /cosign — the accord grants `slash` / `moderate` / `review` to
                    // a subject, adopted at the family's own 2-of-3. This is the row
                    // every tier-2/3/4 enforcement act walks for, and nothing could
                    // write it before: the trust-root card confers CEREMONY-plane roles
                    // (canonical / infra:serve), while the moderation gate reads the
                    // DELEGATION plane (`trust:confers:v1`). Loopback-only, like every
                    // other holder-custody act — the holder's YubiKey is on this host.
                    .merge(crate::accord_duty::router(Arc::clone(&engine)).layer(
                        axum::middleware::from_fn(crate::auth::loopback::require_loopback),
                    ))
                    // Co-scrub gossip receive — the OPEN counterpart. A remote accord
                    // peer POSTs a gossiped co-scrub partial here (A1's box → B1's box),
                    // so this ONE endpoint must NOT be loopback-gated. Shares the pending
                    // store with the loopback `GET /pending` the client reads. Structural
                    // validation + bounded; the security gate stays at persist's m-of-n.
                    .merge(provision.gossip)
                    // FEDERATION PEERS (agent-compat Network card): GET
                    // /v1/federation/peers + GET /v1/federation/peers/{key_id}
                    // — projects the federation_directory `federation_keys`
                    // rows onto the client's LocalPeerState wire contract so
                    // the desktop/mobile Network card works in server mode (the
                    // data was there; the route was missing → 404). Read-only,
                    // unauthenticated like the other directory read surfaces;
                    // excludes the node's own self key.
                    .merge(crate::federation_peers::router(Arc::clone(&engine)))
                    // CONTACTS + USER CHAT: GET/POST /v1/contacts, POST /v1/chat,
                    // GET/POST /v1/chat/{community_id}/messages. Owner-gated on
                    // every arm. It shares the peers projection above (a contact
                    // IS a peer, rendered by the same card) and adds nothing to
                    // the substrate: a contact is a `consent:replication:v1`
                    // grant, a chat is a two-member `Community` under a derived
                    // id, and a message is a `chat:message:v1` attestation at
                    // `cohort_scope: community`. See `crate::contacts_chat`.
                    // (built above with its pair-room driver)
                    .merge(chat_router)
                    // FILES, THE DRIVE AND NOTES (CIRISServer#622/#615): one
                    // door for a file at any cohort, the drive that lists what
                    // this identity can reach with `row held, bytes absent` as
                    // a first-class state, and notes — self-chat, which is the
                    // same row in the same room, so note-taking needs no new
                    // object.
                    .merge(crate::drive::router(
                        Arc::clone(&engine),
                        Arc::clone(&chat_node_signer),
                        crate::user_seed_dir(&cfg),
                        // The scope-address plane, so a cohort write can report
                        // whether the room it seals into is addressable at all.
                        None,
                    ))
                    // HOUSEHOLDS (CIRISServer#627, FSD/ROSTER_AND_DRIVE_CRUD.md §3):
                    // create / list / read / add / remove / leave / role /
                    // dissolve, and envelope → cosign → assemble for a quorum
                    // family. Owner-gated; every row signed by the owner's fed-ID.
                    .merge(crate::family_api::router(
                        Arc::clone(&engine),
                        crate::user_seed_dir(&cfg),
                    ))
                    // THE INVITE INBOX (0.5.218, CIRISPersist#955,
                    // FSD/MEMBERSHIP_INVITES.md): the invitee's half of
                    // consent-to-join — `GET /v1/self/invites`, and accept /
                    // decline signed with the owner's own pen. The group's
                    // half lives on the family and community routes.
                    .merge(crate::membership_invites::router(
                        Arc::clone(&engine),
                        crate::user_seed_dir(&cfg),
                    ))
                    // THE OWNER'S DEVICES (FSD §2): release a node, relabel a key.
                    .merge(crate::self_devices::router(
                        Arc::clone(&engine),
                        crate::user_seed_dir(&cfg),
                    ))
                    // WHICH DEVICE IS ANSWERING (CC 3.1.3.1, FSD/SESSION_CLAIMS.md):
                    // `GET /v1/self/sessions` — every exchange of the person's a
                    // device holds, and which one, for "answering on <device>".
                    .merge(crate::session_claims::router(Arc::clone(&engine)))
                    // THE AGENT-COMPAT FEDERATION EDGE SURFACE (CIRISServer#261):
                    // GET /v1/federation/identity + /metrics, POST
                    // /v1/federation/content/{content_id}, and the SSE bridge
                    // GET /v1/federation/events/{channel} over the shared edge
                    // event bus — the four routes the CIRISAgent wave-2 DRY
                    // purge deletes from Python that need the live Arc<Edge>
                    // (the peers sideband rides federation_peers above). The
                    // deleted agent route files are the wire spec; the vendored
                    // KMP client consumes these shapes. identity/metrics/events
                    // are unauthenticated reads (agent OBSERVER+ ≈ the node's
                    // open read posture); content POST is owner-gated like the
                    // agent's SYSTEM_ADMIN gate.
                    // QA call routes (0.5.245): mounted only under
                    // CIRIS_QA_CALLS=1, owner-gated — the cross-NAT A/V step's
                    // HTTP door onto edge's call API.
                    // MEMBER CALLS (CIRISServer#859, 0.5.246): join as the
                    // person, the frames socket, call state, receive caps.
                    // The receipt's canonical door (CIRISServer#369's other half):
                    // a producer asks what this node holds for one agent hash.
                    // THE OPERATOR SURFACE (CIRISServer#356): GET /v1/node/state
                    // — one owner-gated read composing persist's node-state
                    // signals (trust root + drill freshness, key standing,
                    // quarantine, consent SLA, peer quota) with edge's carriage
                    // counters (the withhold ledger, apply refusals). Both
                    // sources already existed and nothing called them. Every
                    // zero on it names its own cause: an idle node and a
                    // withholding one do not render alike, and "could not read"
                    // is never "nothing to report". Read-only on every arm —
                    // persist's fold uses the read-only overdue query, so a
                    // dashboard may poll it at any rate without writing a row.
                    // CIRISServer#369/#370 — the two 2026-08-05 detection gaps
                    // ride the same read: `trace_plane` bands when a trace was
                    // last ADMITTED (the one thing this node exists to do, and
                    // the one thing that was unwatched when the plane died for
                    // two days), and `ingest` reads the refusal rate + the
                    // DISTINCT refused signers off the very ledger the ingest
                    // route below counts into. Same handle both sides — a
                    // second ledger would be a second answer to one question,
                    // which is why the two are no longer mounted separately:
                    // `trace_plane_router` MINTS the ledger and hands it to
                    // both halves, so a composition cannot give them different
                    // ones. It also mounts the HTTP TRACE INGEST routes:
                    // POST /lens-api/api/v1/accord/events (legacy path,
                    // forwarded verbatim by the Caddy bridge) + POST
                    // /v1/ingest/accord-events (canonical alias). The agent's
                    // CIRIS-AccordMetrics/1.0 emitter ships a signed
                    // AccordEventsBatch JSON; this feeds it to the SAME
                    // Engine::receive_and_persist verify-before-persist path
                    // the Reticulum relay uses (LensCoreHandler).
                    // Unauthenticated like the relay — the per-trace CEG
                    // signature IS the auth.
                    //
                    // CIRISServer#365: the ingest half carries the live
                    // mesh-config reading, so a trust root that sets
                    // `feature.trace_replication = 0` pauses this node's
                    // heaviest inbound plane — refused before verification,
                    // nothing persisted, lifting itself when the relief's TTL
                    // closes.
                    // MEMORY READ SURFACE (agent-compat Memory + GraphMemory cards):
                    // GET /v1/memory/stats, GET /v1/memory/timeline, POST /v1/memory/query,
                    // GET /v1/memory/{node_id}, GET /v1/memory/{node_id}/edges. Projects
                    // the cirisgraph_nodes / cirisgraph_edges SQLite tables onto the
                    // client's wire contract so both cards work in server mode.
                    // For the node's host or its owner (`auth::operator_gate`), not
                    // the network: on a node with an agent this is private. Was public,
                    // same posture as
                    // federation_peers and the health endpoint).
                    // GET /v1/telemetry/logs — the node's own logs for the client
                    // Logs screen (tails <home>/logs/ciris-server.log*). Read-only.
                    .merge(crate::telemetry_logs::router(
                        Arc::clone(&engine),
                        cfg.home.join("logs"),
                    ))
                    // GET /v1/telemetry/otlp/metrics — edge's telemetry as OTLP
                    // JSON, operator-gated like the logs (the client's call "?"
                    // panel reads the per-leg series from here).
                    // Data page: owner-gated data wipe (reset-account = data-only;
                    // wipe-signing-key = data+keys) + GET /v1/my-data/lens-identifier.
                    .merge(crate::system_data::router(Arc::clone(&engine), cfg.clone()));
                // ── ADAPTER SEAM (get_services_to_register) ──────────────────
                // Fold the downstream adapter's HTTP surface onto the SAME
                // read-API listener, AFTER all built-in routers. NoopAdapter
                // contributes none, so the default merged Router is unchanged.
                let mut r = r;
                for ar in adapter.routers(&adapter_ctx) {
                    r = r.merge(ar);
                }
                // "Never guess" — log every 4xx/5xx (method + path + status + FULL
                // body) to the node log file, so a failed request always leaves a
                // complete server-side trace even when the client truncates it.
                let r = r
                    // WORKLOAD ATTRIBUTION (FSD/WORKLOAD_ATTRIBUTION.md A1/A2): each
                    // handler's persist reads are credited to its route group, and its
                    // response is counted against its matched route template. On
                    // `Router::layer`, where `MatchedPath` is set.
                    .layer(axum::middleware::from_fn(
                        crate::workload::attribute_request,
                    ))
                    .layer(axum::middleware::from_fn(
                        crate::http_log::log_error_responses,
                    ));
                // #128 Phase D (C3 dispatch): hand the mesh control responder the
                // SAME merged v1 router HTTP serves — the RNS path and the HTTP
                // path execute identical handler code (RNS_CONTROL_RELAY.md §5.4
                // "reuse, do not fork"). The responder's closed allow-list is
                // enforced BEFORE any dispatch, so mounting the full surface here
                // widens nothing.
                // CIRISServer#369 follow-on — THE PERIODIC READER.
                //
                // #369 built the trace-plane liveness band and #370 the refusal
                // reading, and `GET /v1/node/state` renders both. But that
                // surface is PULL. This process runs seven periodic loops —
                // retention, scorer, config reconcile, replication reconcile,
                // federation delivery, equivocation, mesh-config refresh — and
                // not one of them asks whether the plane this node exists to
                // receive on is alive. A node running only those would hold a
                // correct red band that nobody requested, which is the
                // 2026-08-05 outage moved up one level: the signal exists and
                // has no reader.
                //
                // Spawned HERE, after the router chain, because
                // `ingest_http::router` publishes the ledger to `held()` at
                // construction — asking earlier would hand the watch `None` and
                // degrade an honest reading into `unreadable`.
                // Operator diagnostics (CIRISServer#549/#550), behind the setup
                // routes' loopback guard. The memory READ is always mounted
                // (FSD/UNIFIED_TELEMETRY.md: reading a node's heap must not need
                // the restart that erases what is being read); the trim door,
                // which acts, only when asked (`--diagnostics` /
                // `CIRIS_DIAGNOSTICS=1`) and is a 404 otherwise.
                let r = if cfg.diagnostics {
                    r.merge(crate::diag::router())
                } else {
                    r.merge(crate::diag::read_router())
                };
                // The desktop app stops the node before it wipes the home
                // (loopback, direct, never on a server; `local_shutdown`).
                let r = r.merge(crate::local_shutdown::router());
                crate::compose_status::mark("router_built");
                r
            };
        // 0.6 rev1: lens-core served this listener; it is axum directly now.
        let read = ReadApi::bind(cfg.read_api_addr(), router)
            .await
            .context("start read API");
        // CIRISServer#410 — a failed read-API start used to surface as ONE
        // opaque line ("start read API: Address already in use") and the
        // operator guessed who held the port. Ask the port itself before
        // giving up: if a CIRIS node answers `/health` there, its `node` block
        // names the holder. Enriched on ANY start error (the error is
        // anyhow-wrapped by lens-core, so matching EADDRINUSE would be a
        // downcast fight; a probe on a non-bind failure is harmless — it finds
        // nothing and reports `unverifiable`). Probe AFTER the failure only —
        // probing before the bind would race the very listener this node is
        // about to start.
        let read = match read {
            Ok(read) => read,
            Err(err) => {
                // No listener ever existed: the marker written above must not
                // read as an unclean stop at the next boot.
                if marker_written {
                    crate::serve_marker::clear(&cfg.data_dir);
                }
                return Err(enrich_read_api_bind_error(err, cfg.read_api_addr().port()).await);
            }
        };
        crate::compose_status::mark("listener_bound");
        tracing::info!(read_api = %read.listen_addr(), "read API up — GET /lens/api/v1/* + GET /v1/identity");
        // #279: the listener is now guaranteed BOUND here (lens-core binds
        // synchronously before spawning the accept loop and a bind failure is
        // the `?` above). Stamp the milestone so compose_status distinguishes
        // "binding" from "bound and serving".
        crate::compose_status::phase("read_api_serving");
        crate::diag::trim_after("boot: serving");
        // #276: record the bound addr so an in-process shutdown_node() can stop
        // this node and wait for the port to free on a fold restart.
        crate::node_control::arm(read.listen_addr());
        Some(read)
    };

    // ── The three corpus-growth LOOPS start AFTER the listener is bound (#549).
    //    They used to start three phases before it. Nothing in the router build
    //    reads them — it holds the edge, the replication runtime, the config
    //    receiver and the mesh-config fold, all of which exist by now — but on a
    //    2-vCPU canonical their first ticks (announce verification, the first
    //    anti-entropy rounds, the config re-resolve) landed on the same two
    //    workers as the router build, and `read_api_bind` measured 23 s with 19
    //    of them silent. The bind now happens first and the loops start on the
    //    next lines, so the client-visible boot (`:4243` answering, CIRISServer
    //    #548) no longer waits behind work that was never on its path. The edge
    //    runtime itself, its slices, the transport binding and peer priming are
    //    unchanged and still precede the bind; only the run loops move.
    {
        let seed_dir = crate::user_seed_dir(&cfg);
        let alias = crate::active_user_alias(&seed_dir, &format!("{}-user", cfg.keystore_alias));
        let roster_key = resolve_user_signer(&engine, FedIdUse::OwnerSession, &alias, seed_dir)
            .await
            .ok()
            .flatten()
            .map(|s| s.key_id().to_owned());
        crate::device_release::spawn_release_watch(
            Arc::clone(&engine),
            cfg.home.clone(),
            roster_key,
        );
    }
    {
        let engine = Arc::clone(&engine);
        let node = this_node.clone();
        let config = config_rx.clone();
        crate::workload::spawn_loop("announce_consent", async move {
            let mut cadence = crate::loop_cadence::Cadence::new(
                "announce_consent",
                // 0.6 rev1: announced_relay is deleted; its five-minute refresh.
                std::time::Duration::from_secs(300),
            );
            let mut consented = std::collections::BTreeSet::new();
            let mut traces_consented = std::collections::BTreeSet::new();
            let mut sharing_traces = None;
            loop {
                cadence.tick().await;
                let capture = engine.community_trust_consent_for(&node).await;
                if let Ok(capture) = capture {
                    let now = capture.is_some();
                    if sharing_traces == Some(true) && !now {
                        crate::peer::traces_turned_off(&engine, &node).await;
                        traces_consented.clear();
                    }
                    sharing_traces = Some(now);
                }
                if sharing_traces == Some(true) {
                    let before = traces_consented.len();
                    crate::peer::consent_to_share_traces(&engine, &node, &mut traces_consented)
                        .await;
                    if traces_consented.len() != before {
                    }
                }
                let announced = config.borrow().announce_ownership;
                if announced {
                    let before = consented.len();
                    crate::peer::consent_to_be_found(&engine, &node, &mut consented).await;
                    if consented.len() != before {
                    }
                }
            }
        });
    }

    crate::compose_status::phase("config_reconcile_loop");
    // ── The CEG-driven CONFIG reconcile loop (Server 0.5 Phase 2) ─────────────
    // Re-resolves the migrated knobs from the corpus's `config:*` objects on its
    // own cadence + its OWN `config_notify` the config API fires after a write,
    // and republishes the live `ResolvedConfig` on `config_tx`. Consumers (scorer,
    // replication reconciler) read the receiver: scorer knobs are hot; transport /
    // mode are boot-structural. ONE Notify is shared by config_api + this loop.
    let (config_sd_tx, config_sd_rx) = watch::channel(false);
    let config_reconcile_join = crate::config_reconcile::spawn(
        Arc::clone(&engine),
        config_tx,
        Arc::clone(&config_notify),
        config_sd_rx,
    );

    // ── Capacity scorer — the score→emit pipeline (periodic, NOT in the ingest
    //    hot path). Derives per-agent N_eff from ingested traces and emits
    //    federation-tier `capacity:*` attestations to Node A's own corpus. Only
    //    when the host carries the local corpus (no corpus ⇒ nothing to score).
    //    Cadence + window + gates are config-driven (config:* scorer.*) and HOT:
    //    the scorer reads the LIVE ResolvedConfig snapshot (config_rx) each cycle,
    //    so a POST /v1/config retunes the next pass with no restart (Phase 2). ──

    // ── Retention / eviction loop (CIRISServer#348) — the periodic pass that
    //    enforces `config:* retention.*` against the local store. lens-core has
    //    shipped `plan_eviction` / `execute_plan` / `evict_per_retention_policy`
    //    since v0.4 and nothing has ever called them, so the store's only bound
    //    was the disk (a production canonical reached 9,811 rows of one dimension
    //    in a 21 MB DB with a 9.5 MB WAL).
    //
    //    UNGATED by `caps.lens_store`, unlike the scorer/holonomic/replication
    //    tiers above. Those are corpus-GROWTH tiers and it is right to switch
    //    them off on a low-disk host. This is the opposite: it is the thing that
    //    SHRINKS the corpus, and a low-disk host is precisely where it earns its
    //    keep. Gating the disk-protector on having enough disk would disable it
    //    exactly when it matters — the shape of gate that produced #279's
    //    silently-absent listener. ────────────────────────────────────────────
    // The mesh-status cache is a process-global and the in-process restart is
    // supported, so a node coming back on a different home/identity must not serve
    // the previous node's observer id and counts (Codex, PR #502).
    crate::mesh_status::invalidate();

    // Resolve the conferred capability set ONCE. Doing it per request turned the
    // peer-facing declaration into three DB round-trips on a shared connection and
    // made it the only route timing out on the canonical (0.5.193 regression).
    crate::conformance::prime_capabilities(&engine).await;

    let (self_room_sd_tx, mut self_room_sd_rx) = watch::channel(false);

    // RE-ADDRESS EVERY PERSISTED ROOM, ONCE (CIRISEdge#676 §5): after the
    // transport and the scope lifecycle are armed, before the first round. A
    // room this node held before a restart is listening again on its derived
    // address without waiting for a local operation to revisit it (#623).
    // Nothing to do on an ephemeral store; logged either way.
    let self_room_join = {
        let drive_state = crate::self_room_drive::SelfRoomState {
            engine: Arc::clone(&engine),
            node_signer: Arc::clone(&chat_node_signer),
            user_seed_dir: crate::user_seed_dir(&cfg),
            lifecycle: None,
            held: Arc::new(tokio::sync::Mutex::new(None)),
            pending: Arc::new(tokio::sync::Mutex::new(None)),
        };
        // SUPERVISED, like the reconcile and retention loops. An unsupervised
        // spawn survives `shutdown_node()` — the embedded restart flow keeps
        // the Tokio runtime alive — so the old driver would keep polling a
        // torn-down engine while the next serve starts a second one, and two
        // drivers would contend over the same person's room (Codex,
        // CIRISServer#628).
        let engine_for_roster = Arc::clone(&engine);
        let room_escape_node = node_code.key_id.clone();
        let room_escape_seeds = crate::user_seed_dir(&cfg);
        crate::workload::spawn_loop("self_room", async move {
            let period = std::time::Duration::from_secs(30);
            let mut schedule = crate::loop_cadence::Cadence::new("self_room", period);
            let mut last = None;
            let mut rooms_escaped = false;
            let mut contacts_widened = false;
            loop {
                if *self_room_sd_rx.borrow() {
                    break;
                }
                tokio::select! {
                    () = schedule.tick() => {}
                    _ = self_room_sd_rx.changed() => {
                        if *self_room_sd_rx.borrow() { break; }
                        continue;
                    }
                }
                // A WATCHDOG, because a tick that never returns is a loop that
                // is gone. `drive_once` awaits an MLS commit, a directory read
                // and a placement; if any of them wedges, the loop stops
                // forever with NOTHING in the log — it looks exactly like a
                // healthy quiet node. That cost a full ladder run to tell
                // apart from a working steady state, so it is now impossible:
                // a tick either finishes or says it did not.
                // A PANIC in a tick must not end the loop either. openmls can
                // panic on a peer's malformed KeyPackage (RUSTSEC-2026-0330/
                // 0331, no isolation in edge before v40.0.9), and a panic in
                // this spawned task would silently stop self-room key
                // distribution for the rest of the process. The add itself is
                // guarded per member (`mls_guard`: the package is poisoned and
                // skipped, so it can't panic every tick); this outer catch is
                // the backstop for anything else in the tick.
                // THE SELF-ROSTER SWEEP (CIRISServer#794, CC 3.3.6.3): a held
                // roster change lands by the lone path only when SOMETHING asks
                // after its window closes — persist executes on an answer's
                // arrival, never on the clock. Every node holding a self decides
                // it, so every node sweeps; one indexed read when nothing is open.
                // Here rather than a loop of its own: the self plane's tick, and
                // `loop_cadence::LOOPS` is full at the shortest cadence.
                match engine_for_roster.execute_self_roster_due().await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(
                        landed = n,
                        "self roster: held change(s) LANDED (CC 3.3.6.3 two-path)"
                    ),
                    Err(e) => tracing::warn!(
                        error = %format!("{e:#}"),
                        "self roster: the sweep could not run — held changes wait for the next tick"
                    ),
                }
                // Contacts' grants widened to the current families (0.5.246:
                // room moderation). Once per process, after the owner exists.
                if !contacts_widened {
                    let node = crate::node_key::wire_identity()
                        .map_or_else(|| room_escape_node.clone(), str::to_owned);
                    match crate::contacts_chat::widen_contact_grants(&engine_for_roster, &node)
                        .await
                    {
                        Ok(n) => {
                            contacts_widened = true;
                            if n > 0 {
                                tracing::info!(
                                    widened = n,
                                    "contacts: grants widened to carry room moderation"
                                );
                                crate::compose::kick_replication("contact grants widened");
                            }
                        }
                        Err(e) => tracing::debug!(error = %e, "contacts: grants not widened yet"),
                    }
                }
                // Rooms stored under founder_only (CC 4.5.13). Once clean, one
                // process never needs to look again: nothing can create another.
                if !rooms_escaped {
                    let node = crate::node_key::wire_identity()
                        .map_or_else(|| room_escape_node.clone(), str::to_owned);
                    match crate::communities::escape_founder_only_rooms(
                        &engine_for_roster,
                        &node,
                        room_escape_seeds.clone(),
                    )
                    .await
                    {
                        Ok(moved) => {
                            rooms_escaped = true;
                            if moved > 0 {
                                crate::compose::kick_replication("rooms left founder_only");
                            }
                        }
                        Err(e) => tracing::debug!(error = %e, "founder_only rooms: not yet"),
                    }
                }
                // THE ROOMS' TAKEDOWNS (CC 4.5.3): a moderator's notice
                // replicates like any signed row, and edge carries no purge
                // plane, so every member's node applies the notices about its
                // rooms itself (re-verified against its own state, idempotent),
                // then hard-deletes what a closed window settles.
                let guarded = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(
                    crate::self_room_drive::drive_once(&drive_state),
                ));
                let tick = match tokio::time::timeout(period * 4, guarded).await {
                    Ok(Ok(t)) => t,
                    Ok(Err(_panic)) => {
                        tracing::error!(
                            "self room: a drive tick PANICKED and was abandoned — the next \
                             tick starts fresh (edge before v40.0.9 does not isolate openmls \
                             panics; history: CIRISEdge#823)"
                        );
                        continue;
                    }
                    Err(_) => {
                        tracing::warn!(
                            after_secs = (period * 4).as_secs(),
                            "self room: a drive tick did not finish and was abandoned — the \
                             next tick starts fresh. Self-scoped BYTES stay unfetchable while \
                             this repeats (rows still cross)"
                        );
                        continue;
                    }
                };
                // Transition-only logging for the QUIET states, which are the
                // steady state and not news. Everything else is logged EVERY
                // time: `Created`/`Added`/`Removed`/`Failed` are one-time
                // events by their nature, so a repeat is a loop that is not
                // converging, and suppressing it as "unchanged" is how a node
                // re-creating its room every 30s reads as silence.
                let quiet = matches!(
                    tick,
                    crate::self_room_drive::SelfRoomTick::Idle
                        | crate::self_room_drive::SelfRoomTick::SoleDevice
                        | crate::self_room_drive::SelfRoomTick::NotInRoster
                        | crate::self_room_drive::SelfRoomTick::NoOwner
                        | crate::self_room_drive::SelfRoomTick::PublishedKeyPackage
                        | crate::self_room_drive::SelfRoomTick::NotHandledHere { .. }
                );
                if !quiet || last.as_ref() != Some(&tick) {
                    match &tick {
                        crate::self_room_drive::SelfRoomTick::Failed(why) => tracing::warn!(
                            detail = %why,
                            "self room: the drive could not complete this tick — self-scoped \
                             BYTES stay unfetchable until it does (rows still cross)"
                        ),
                        other => tracing::info!(
                            tick = ?other,
                            "self room drive"
                        ),
                    }
                    last = Some(tick);
                }
            }
            tracing::info!("self room drive stopped");
        })
    };

    // ONE DEVICE HANDLES EACH EXCHANGE (CC 3.1.3.1, CIRISPersist#782). The
    // gate at each ACT site claims on demand while the person is here; this
    // loop keeps a held claim renewed while they stay and lets it lapse when
    // they go, so their other device can take the exchange. SUPERVISED like
    // the self-room drive, whose Add/Remove it gates: an unsupervised renewer
    // would keep claiming for a torn-down engine across an embedded restart.
    let (session_claims_sd_tx, session_claims_sd_rx) = watch::channel(false);
    let session_claims_join =
        crate::session_claims::spawn(Arc::clone(&engine), session_claims_sd_rx);

    adapter
        .start(&adapter_ctx)
        .await
        .context("adapter start()")?;
    let (adapter_sd_tx, adapter_sd_rx) = watch::channel(false);
    crate::compose_status::phase("adapter_start");
    let adapter_join = tokio::spawn({
        let a = Arc::clone(&adapter);
        let ctx = adapter_ctx.clone();
        async move {
            if let Err(e) = a.run_lifecycle(&ctx, adapter_sd_rx).await {
                tracing::error!(error = %e, "adapter lifecycle ended with error");
            }
        }
    });

    tracing::info!(
        ret = %cfg.listen_addr,
        mode = %initial_config.mode,
        "CIRISServer up as a Reticulum node — SIGINT (ctrl-c), SIGTERM or shutdown_node() to stop"
    );
    crate::compose_status::complete();
    // Wait for a stop trigger: SIGINT (ctrl-c), SIGTERM (`docker stop`, systemd,
    // a launcher's kill — CIRISServer#555: until 0.5.201 only SIGINT was
    // handled and SIGTERM killed the process abruptly, ports and WAL included;
    // the broker installed at the top of this fn owns the receiver for the
    // process lifetime, so a SIGTERM that arrived during boot resolves here at
    // once) OR an in-process shutdown_node() request (the embedded fold's
    // clean restart, #276). The read-API addr was armed in node_control when
    // the listener bound, so shutdown_node() can wait for :4243 to actually
    // free after teardown below.
    let mut stopped_by_sigterm = false;
    tokio::select! {
        r = tokio::signal::ctrl_c() => {
            r.context("await ctrl_c")?;
            tracing::info!("SIGINT — stopping the node cleanly (releasing :4243)");
        }
        _ = crate::node_control::terminated() => {
            tracing::info!("SIGTERM — stopping the node cleanly (releasing :4243)");
            stopped_by_sigterm = true;
        }
        _ = crate::node_control::shutdown_requested() => {
            tracing::info!("node shutdown requested (shutdown_node) — releasing :4243");
        }
    }

    if let Some(read) = read {
        // Drains: every request already inside completes and its response is
        // written before the listener closes; the handle logs the count.
        read.shutdown().await;
    }
    // The listener is closed and nothing is in flight: this stop went through
    // the door. Clear the marker so the next boot reads a clean home.
    crate::serve_marker::clear(&cfg.data_dir);
    // #276: read.shutdown() joined the accept task, so :4243 is released here.
    // Clear the recorded addr — shutdown_node() is now a no-op until the next
    // serve arms it, and its port-free probe will already be succeeding.
    crate::node_control::disarm();
    // ── ADAPTER SEAM teardown (stop) ──────────────────────────────────────────
    // Signal the lifecycle to return, run the adapter's `stop()`, and join the
    // lifecycle task — around the edge teardown so the adapter unwinds with the
    // rest of the shared core.
    let stop_began = std::time::Instant::now();
    let _ = adapter_sd_tx.send(true);
    stop_step("adapter.stop", adapter.stop()).await;
    stop_step("adapter lifecycle", adapter_join).await;
    // Tear down the CEG-driven reconcile loop (if it was spawned).
    // Tear down the self-room driver BEFORE the edge: it drives the
    // scope-address lifecycle and holds an MLS group, so a tick landing after
    // the edge is gone would install destinations nothing can answer for.
    let _ = self_room_sd_tx.send(true);
    stop_step("self room drive", self_room_join).await;
    let _ = session_claims_sd_tx.send(true);
    stop_step("session claims", session_claims_join).await;
    let _ = pair_rooms_sd_tx.send(true);
    stop_step("pair-room driver", pair_rooms_join).await;
    // Tear down the retention loop (CIRISServer#348). Before the config
    // reconciler: the loop selects on the config watch, and dropping the sender
    // first would race its shutdown branch against a `changed()` error break.
    // Tear down the mesh-config consumer refresh loop (CIRISServer#365). Its
    // readers (the read API, the ingest router) are already gone by here.
    // Tear down the CEG-driven config reconcile loop (Server 0.5 Phase 2).
    let _ = config_sd_tx.send(true);
    stop_step("config reconciler", config_reconcile_join).await;
    tracing::info!(
        stopped_by_sigterm,
        sigterm_latched = crate::node_control::terminated_now(),
        took_ms = stop_began.elapsed().as_millis() as u64,
        "node stopped — every teardown step above ran or was left behind by name; the \
         process exits now (a SIGTERM is re-raised with the default action, any other \
         stop returns to the host)"
    );
    // A SIGTERM asked for the PROCESS to end, not only this serve. Now that
    // the node has unwound cleanly, finish what the signal asked for unless an
    // embedding host owns SIGTERM and decides for itself (#556 review): an
    // embedded fold has no `main` to return to, and a host left alive with a
    // stopped node inside it is what turns `docker stop` into SIGKILL.
    // The LATCH decides, not the arm that won: a SIGTERM that landed during a
    // teardown that SIGINT or shutdown_node() started is answered the same way.
    if stopped_by_sigterm || crate::node_control::terminated_now() {
        crate::node_control::propagate_terminate();
    }
    Ok(())
}

/// Assemble the node's `LocalIdentityAggregate` (CEG §5.6.8.8.2) as JSON for
/// `GET /v1/identity` — the migration's identity-continuity check (same `key_id`).
///
/// Sourced directly from persist's `Engine::local_identity_aggregate`
/// (CIRISPersist#223 + #224), so all SIX keys are populated:
///   - **signing** role — a FULL HYBRID, Ed25519 (hardware-sealed) + ML-DSA-65,
///     because the Engine is built with `with_hardware_signer_hybrid` and its
///     `local_signer` carries both halves;
///   - **content-KEM** pair (x25519 + ML-KEM-768) — persist-minted/sealed and now
///     reachable for a hardware-signed Engine (#223 closed the `null` gap);
///   - **RET-transport** role (x25519 ‖ ed25519, RNS `get_public_key` order),
///     supplied here from the Reticulum transport identity.
/// The read-API listener (0.6 rev1). lens-core bound and served it before; it
/// is axum directly now. Shutdown is bounded: a connection that never ends
/// cannot hold the stop past [`STOP_STEP_BUDGET`].
struct ReadApi {
    addr: std::net::SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl ReadApi {
    async fn bind(addr: std::net::SocketAddr, router: axum::Router) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind the read API on {addr}"))?;
        let addr = listener.local_addr().context("read the read API's bound address")?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            let served = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await;
            if let Err(e) = served {
                tracing::error!(error = %e, "read API: the listener ended with an error");
            }
        });
        Ok(Self { addr, stop: Some(stop), join })
    }

    fn listen_addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let abort = self.join.abort_handle();
        if tokio::time::timeout(STOP_STEP_BUDGET, &mut self.join).await.is_err() {
            tracing::warn!("read API: drain exceeded its budget; the listener was aborted");
            abort.abort();
        }
    }
}

pub async fn local_identity_json(
    engine: &Engine,
    transport_pubkey: Option<[u8; 64]>,
    node_key_id: &str,
    actor_key_id: Option<&str>,
) -> Result<String> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (ret_x25519_b64, ret_ed25519_b64) = match transport_pubkey {
        Some(tp) => (Some(b64.encode(&tp[..32])), Some(b64.encode(&tp[32..]))),
        None => (None, None),
    };
    let aggregate = engine
        .local_identity_aggregate(ret_x25519_b64, ret_ed25519_b64)
        .await
        .map_err(|e| anyhow::anyhow!("persist local_identity_aggregate: {e}"))?;

    // **`key_id` IS THE NODE'S ADDRESS — that is the established contract.**
    //
    // `app/fabric-client/.../LocalIdentityAggregate.kt` says it in terms: "[keyId]
    // is THE federation address peers / lens / registry use to reach this node",
    // and its parser sets `ignoreUnknownKeys`, so a new field does NOT migrate it.
    // Making `key_id` the engine's would hand every such consumer the ACTOR key as
    // the node's address (Codex, PR #510).
    //
    // But the aggregate's signing and content-KEM pubkeys come from the ENGINE's
    // signer, which on a split node is the actor's. 0.5.195 left that disagreement
    // SILENT, so a consumer verifying a fingerprint against `key_id` used the wrong
    // key. The fix is not to move `key_id` — it is to NAME whose key material this
    // is, so the difference is legible instead of hidden.
    //
    // A fully node-shaped aggregate is not constructible here: `node_signer` mints
    // Ed25519 + ML-DSA-65 only, and the node has no content-KEM pair of its own.
    // Until it does, the honest surface states both identities and which one the
    // bytes belong to.
    let engine_key_id = engine
        .local_derived_key_id()
        .await
        .map_err(|e| anyhow::anyhow!("resolve the engine's derived key_id: {e}"))?;

    let mut v = serde_json::to_value(&aggregate).context("serialize LocalIdentityAggregate")?;
    if let Some(obj) = v.as_object_mut() {
        // The node's address, as every consumer already reads it. persist reports
        // the keystore alias here rather than the derived federation identity, so
        // this override also keeps the aggregate agreeing with `federation_keys`
        // and the `SignedKeyRecord` (CIRISServer#34).
        obj.insert(
            "key_id".into(),
            serde_json::Value::String(node_key_id.to_owned()),
        );
        if obj.get("pqc_key_id").is_some_and(|p| !p.is_null()) {
            obj.insert(
                "pqc_key_id".into(),
                serde_json::Value::String(node_key_id.to_owned()),
            );
        }

        // WHOSE KEY MATERIAL the pubkeys above are. Equal to `key_id` on an
        // unsplit node; the ACTOR on a split one. A consumer verifying a
        // fingerprint or sealing to this identity must use THIS, not `key_id` —
        // and silence here is what made 0.5.195 dangerous rather than merely
        // untidy.
        obj.insert(
            "key_material_key_id".into(),
            serde_json::Value::String(engine_key_id.clone()),
        );

        // The NODE's key, stated rather than substituted. On an unsplit node this
        // equals `key_id`; on a split one it is the separately minted node key, and
        // a consumer that needs the node identity reads it HERE instead of trusting
        // that `key_id` means whichever of the two it happened to want.
        obj.insert(
            "node_key_id".into(),
            serde_json::Value::String(node_key_id.to_owned()),
        );

        // ── STATE THE KIND; do not make a consumer infer it (CIRISServer#507) ──
        //
        // Without this a consumer reads `key_id` and guesses from the NAME — and
        // the name is the sealed-keystore alias the host chose, which defaults to
        // an agent-shaped string on a node that is not an agent. A guess from a
        // label is not a fact, and the fact already exists inside this node:
        // `provision_node_identity` registered this key `identity_type = node`.
        // It simply was not on the wire.
        //
        // Read from the DIRECTORY, never restated: the row is what admission and
        // every peer's agency gate actually consult, so a value derived any other
        // way could disagree with the one that binds (CC 3.4.7.3).
        // The kind of the NODE key — the one a peer routes to and the one whose
        // `identity_type` the agency gate consults.
        let kind = crate::node_key::identity_type_of(engine, node_key_id).await;
        obj.insert(
            "identity_type".into(),
            kind.map_or(serde_json::Value::Null, serde_json::Value::String),
        );

        // The ACTOR key, named separately and only when one exists. Two distinct
        // facts, two fields — a consumer that needs "which key does the brain
        // author under" must never have to derive it by subtraction, and a node
        // carrying no agent says so with `null` rather than by omission.
        obj.insert(
            "actor_key_id".into(),
            actor_key_id.map_or(serde_json::Value::Null, |a| {
                serde_json::Value::String(a.to_owned())
            }),
        );

        // CIRISServer#410 — the desktop launcher already probes /v1/identity,
        // so the per-process instance identity rides here too: `key_id` alone
        // cannot distinguish "my node, restarted" from "my node's PREVIOUS
        // process still holding the port".
        obj.insert(
            "instance_id".into(),
            serde_json::Value::String(crate::node_identity::instance_id().to_string()),
        );
        obj.insert(
            "started_at".into(),
            serde_json::Value::String(crate::node_identity::started_at_rfc3339()),
        );
    }
    serde_json::to_string(&v).context("serialize identity aggregate JSON")
}

/// CIRISServer#410 — turn an opaque read-API start failure into a named
/// culprit, best-effort: probe `GET /health` on the port this node wanted and
/// classify whoever answers with [`crate::node_identity::port_holder_verdict`].
/// The ORIGINAL error is always what returns — the probe can only ADD context,
/// never mask the cause — and a dead/foreign/non-CIRIS port simply reads
/// `unverifiable`.
async fn enrich_read_api_bind_error(err: anyhow::Error, port: u16) -> anyhow::Error {
    use crate::node_identity::PortHolderVerdict;
    let probed: Option<serde_json::Value> = async {
        reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}/health"))
            .timeout(std::time::Duration::from_secs(2))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()
    }
    .await;
    let our_key = crate::node_identity::resolved_key_id();
    let verdict = crate::node_identity::port_holder_verdict(
        crate::node_identity::instance_id(),
        our_key.as_deref(),
        probed.as_ref(),
    );
    // The holder's own `node` block (top-level on /health; tolerate the
    // `data` envelope like the verdict does), for the log + the error text.
    let node = probed
        .as_ref()
        .and_then(|b| {
            b.get("node")
                .or_else(|| b.get("data").and_then(|d| d.get("node")))
        })
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let field = |k: &str| {
        node.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("null")
            .to_string()
    };
    let holder = if node.is_null() {
        "no CIRIS `node` block answered on the port".to_string()
    } else {
        format!(
            "the port answered as key_id={} instance_id={} started_at={}",
            field("key_id"),
            field("instance_id"),
            field("started_at"),
        )
    };
    let remedy = match verdict {
        PortHolderVerdict::Match => {
            "the probe reached THIS process's own listener, so the failure is \
             not a port collision — read the underlying error"
        }
        PortHolderVerdict::MismatchSameKey => {
            "a PRIOR serve of this same node still holds the port — stop it \
             (ciris_server.shutdown_node(), or kill the old process) and retry"
        }
        PortHolderVerdict::MismatchForeign => {
            "a DIFFERENT CIRIS node owns this port — point this node at another \
             read-API port, or stop the other node if it is not meant to run here"
        }
        PortHolderVerdict::Unverifiable => {
            "whatever holds the port did not identify itself (not a CIRIS node, \
             or one predating the `node` health block) — `ss -ltnp` names the \
             process"
        }
    };
    tracing::error!(
        port,
        verdict = verdict.as_str(),
        holder = %holder,
        "read API failed to start — probed the port for a CIRIS `node` block [history: #410]"
    );
    err.context(format!(
        "read API could not start on port {port}. Port probe verdict: \
         {verdict} ({holder}). {remedy}.",
        verdict = verdict.as_str(),
    ))
}

/// Truncate an instant to whole milliseconds — the precision every signed
/// `asserted_at` in this file is rendered at, and the precision persist's
/// signed identity-occurrence door requires of the TYPED value too.
pub(crate) fn ms_exact(t: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(t.timestamp_millis()).unwrap_or(t)
}

/// **Boot self-publish of THIS node's SIGNED identity occurrence** — the sealability
/// twin of [`publish_self_transport_destination`] (history: CIRISServer#227 S1, occurrence-KEX
/// arc 4/4). The transport binding says *how to reach me*; the occurrence says *how to
/// SEAL to me*: it carries the content-tier `encryption_pubkeys` (x25519 + ML-KEM-768)
/// that a peer's `resolve_peer_kex_pubkeys` reads before `FederationSession::initiate`.
///
/// Custody-agnostic by construction (history: CIRISVerify#183): the enc pubkeys come from
/// [`ciris_keyring::self_enc_keys::SelfEncKeys`] — derived INSIDE the keyring from the
/// same sealed Ed25519 seed the federation signer uses (retrieve → HKDF → scrub; no
/// private half ever crosses an API). Deterministic, so every boot and every restore
/// republishes the identical keypair (the #151 restore property).
///
/// The occurrence is SIGNED (history: CIRISPersist#418, v14): the envelope — byte-matching what
/// `verify_transport_binding` JCS-canonicalizes, including the REQUIRED
/// `transport_destination` member (edge's transport identity + dest-hash, which the
/// gate recomputes per §5.6.8.8.1.1, and which satisfies C4 since the content-KEM
/// x25519 is HKDF-derived, distinct from the transport x25519) — is signed by the
/// node's own hybrid signer via `produce_signed_identity_occurrence` and admitted
/// through the ONE fail-secure gate (`put_identity_occurrence`). Signed-put rows are
/// exactly what `list_signed_identity_occurrences_for` re-publishes byte-exact on the
/// replication plane (edge v9.8.0 #305), so peers verify the SAME signature this
/// node's persist verified.
///
/// Idempotent every boot: a re-assert carries a fresh `asserted_at` and supersedes
/// under persist's last-signed-wins upsert; a stale replay elsewhere is a no-op.
/// Best-effort (mirrors the transport publish): no Reticulum transport → debug no-op.
/// THE AGENT DOES NOTHING — the node self-publishes its sealability, deleting the
/// agent-side publish step entirely.
/// **The ONE self-occurrence envelope builder** (history: CIRISServer#454).
///
/// Extracted because the producer and the end-to-end test each had their own,
/// and they disagreed. `tests/occurrence_kex_e2e.rs` built an envelope carrying
/// `attesting_key_id`, asserted the whole signed round trip, and passed —
/// beside a producer that omitted it and was refused on EVERY boot with "signed
/// bytes do not carry `attesting_key_id`". The test's own comment said it did
/// "what compose::publish_self_identity_occurrence does at boot". It did not.
///
/// A re-implementation that happens to be correct proves the re-implementation.
/// Both callers now go through here, so the test cannot be right while
/// production is wrong — that difference is the only thing worth testing.
///
/// `attesting_key_id` is inside the signed bytes deliberately, not merely
/// present: verify refuses an absent binding because "an absent binding is
/// skippable by omission" — a value the signature does not cover can be
/// stripped by whoever relays the row. Equal to `identity_key_id` for a
/// self-occurrence, and equal is not the same as SIGNED.
pub(crate) fn self_occurrence_envelope(
    key_id: &str,
    transport_destination: &serde_json::Value,
    enc_x25519_base64: &str,
    enc_ml_kem_768_base64: &str,
    asserted_at: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    debug_assert!(
        asserted_at.timestamp_subsec_nanos() % 1_000_000 == 0,
        "self_occurrence_envelope: pass an ms_exact() instant — the typed row must match this envelope"
    );
    serde_json::json!({
        "attesting_key_id": key_id,
        "identity_key_id": key_id,
        "occurrence_key_id": key_id,
        "transport_destination": transport_destination,
        "encryption_pubkeys": {
            "x25519_base64": enc_x25519_base64,
            "ml_kem_768_base64": enc_ml_kem_768_base64,
        },
        "asserted_at": asserted_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
}


/// **CEG-native trusted-peer boot prime.** Root — via edge's out-of-band
/// `prime_peer` (edge v43.1.0's production prime) — every peer the persisted CEG
/// state marks TRUSTED, i.e. every `transport_destinations` row with
/// [`BindingProvenance::Rooted`](ciris_persist::federation::self_at_login::BindingProvenance::Rooted).
///
/// **No hardcoded canonical list** — the trust set is loaded from the directory:
/// - `Rooted` = authoritative (a federation-key-signed occurrence / `root_binding`
///   verified it / this node or a peer self-published it) → an outbound trust target.
/// - `Advisory` (CIRISEdge#301) = a self-consistent announce, a routing hint only,
///   NOT an outbound authorization → skipped.
/// - An operator who **untrusts** a canonical/community withdraws it (the row is
///   removed or downgraded), so it is simply absent from the Rooted set → not primed.
///
/// On first boot the Rooted set IS the baked canonicals (which cannot announce, so
/// prime is their only rooting path); as the mesh grows it is whatever the corpus
/// trusts. Mirrors `start_federation_delivery`'s prime, but driven by the FULL
/// directory rather than a delivery-controller target list — so the node-composed
/// runtime (the agent fold) roots its trusted peers too. Best-effort: a
/// missing/undecodable binding or a transport-less build warns + skips, never fatal.
/// Peers primed between scheduler yields.
///
/// Small enough that a saturated worker frees up promptly, large enough that the
/// yields themselves are not the cost. The loop is O(directory), so this is what
/// keeps a growing directory from turning into a growing starvation window.
const PRIME_YIELD_EVERY: usize = 16;

/// The key ids that are THIS node, for the boot primes to skip (CIRISServer#607).
///
/// A node must never hold itself in its edge peers map. Edge attributes an
/// inbound link by matching the link's DESTINATION against that map (Branch B
/// of `resolve_link_attribution`), and every link a peer dials to us carries
/// our own announced destination — so a self-entry makes every inbound round
/// resolve to us, fail `Rooted∧owns_key`, and (for bootstrap kinds) build a
/// responder that sends its reply to our own key: "no route to peer". The
/// production canonical served ZERO anti-entropy rounds from 0.5.107 to
/// 0.5.211 because `prime_canonical_bootstrap_peers` primed its own key under
/// a comment that called the self-entry benign — true for the SEND side it was
/// written against, false for the attribution side added later.
///
/// Both of the node's identities are excluded: the wire identity (the Reticulum
/// signer — the node key on a three-key install) and the actor identity (the
/// engine's key, distinct from the node key on such an install).
pub(crate) fn own_key_ids(edge: &Edge) -> Vec<String> {
    todo!("0.6 rev1: own_key_ids used a substrate API that is gone ([E0599] no method named signer_key_id found for reference &edge::Edge in the current scope: method not found in &edge::Edge)")
}



/// `GET /v1/identity` → the cached identity-aggregate JSON (stable for the
/// node's lifetime), merged onto the read-API listener.
fn identity_router(identity_json: String) -> axum::Router {
    let body = std::sync::Arc::new(identity_json);
    axum::Router::new().route(
        "/v1/identity",
        axum::routing::get(move || {
            let body = std::sync::Arc::clone(&body);
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    (*body).clone(),
                )
            }
        }),
    )
}

/// The responsible **USER's** hybrid signer used by `POST /v1/setup/claim-remote`
/// to sign the `delegates_to(user → target, infra:*)` owner-binding — NOT the
/// node's steward signer (the owner-binding asserts an accountable *human* is
/// responsible).
///
/// Authorization to wield the owner's fed-ID — the most powerful key on the node (it
/// signs owner-bindings + delegations + age, and re-roots ownership). [`resolve_user_signer`]
/// is the ENFORCED choke point: it releases the signer ONLY for one of these, so the
/// fed-ID is "bound to the login" — no live owner session (or first-run bootstrap), no
/// fed-ID. A future caller can't reach the signer without declaring its authority.
pub(crate) enum FedIdUse {
    /// **Owner authority, already established.** The post-claim path, reached
    /// two ways — and both are authorizations, not conveniences:
    ///
    /// 1. a VERIFIED owner session (the caller passed `require_owner`:
    ///    SystemAdmin + FullAccess via `resolve_bearer`, delegates refused);
    /// 2. the node's OWNER BINDING, for a background loop that has no caller
    ///    to verify (`owner_signer_capsule::for_owned_node`,
    ///    `peer::owner_consent_pen`). The binding is the standing statement
    ///    that this human owns this machine, and the arm that uses it checks
    ///    the resolved signer actually derives the key `owner_of` named.
    ///
    /// Naming (2) here because this variant used to say "the caller already
    /// passed require_owner", which stopped being the whole truth the moment a
    /// daemon needed the owner's pen — and a loop that trusted that sentence
    /// passed `bearer: None` into the session door and refused on every tick.
    OwnerSession,
    /// First-run BOOTSTRAP: no owner exists yet, so the fed-ID is minted + used to
    /// CREATE the owner. `resolve_user_signer` RE-VERIFIES `is_first_run` for this
    /// arm, so it can never wield the fed-ID once the node is owned.
    FirstRunBootstrap,
}

/// Resolve the responsible-user (owner) fed-ID signer from its on-disk seed, **only
/// when authorized** ([`FedIdUse`]). Pulled out of [`user_identity_signer`] so
/// `claim-remote` can resolve it **at request time** (the fed-ID is minted DURING the
/// first-run wizard, after boot). Returns `None` (not an error) when no user seed
/// exists yet; `Err` when the use is unauthorized (bootstrap on an owned node).
/// [`resolve_user_signer`], keeping edge's signer as well.
///
/// The owner-signer capsule needs both types for one identity; built here from a
/// single open of the backend so they cannot disagree about the derived key_id.
pub(crate) async fn resolve_user_signers(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<
    Option<(
        Arc<crate::gone::persist::prelude::LocalSigner>,
        Arc<crate::gone::edge::identity::LocalSigner>,
    )>,
> {
    resolve_user_signer_inner(engine, auth, user_key_id, seed_dir).await
}

pub(crate) async fn resolve_user_signer(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<Option<Arc<crate::gone::persist::prelude::LocalSigner>>> {
    Ok(
        resolve_user_signer_inner(engine, auth, user_key_id, seed_dir)
            .await?
            .map(|(persist, _edge)| persist),
    )
}

/// The quiet-repeat site of the owner-pen lookup (`crate::workload::say_on_change`).
const OWNER_PEN_SITE: &str = "owner_pen";

async fn resolve_user_signer_inner(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<
    Option<(
        Arc<crate::gone::persist::prelude::LocalSigner>,
        Arc<crate::gone::edge::identity::LocalSigner>,
    )>,
> {
    // CHOKE POINT — the fed-ID is bound to the login: release it only to a verified
    // owner session, or during the first-run bootstrap window (which CREATES the
    // owner). The bootstrap arm is re-checked here, so it can never wield the fed-ID
    // on an already-owned node (defense-in-depth — even if a caller forgot its gate).
    if matches!(auth, FedIdUse::FirstRunBootstrap)
        && !crate::auth::bootstrap::is_first_run(engine).await
    {
        anyhow::bail!(
            "fed-ID use refused — this node is already owned, so the responsible-user \
             identity may be wielded only under a live owner session (login)"
        );
    }

    // Determine WHICH custody backend minted the identity, so we re-open it the
    // SAME way (software seed / TPM-sealed / YubiKey). The mint records a marker
    // (`<seed_dir>/<alias>.backend`); fall back to the software seed file for
    // identities minted before the marker existed. Absent both ⇒ no fed-ID yet.
    let software_seed = seed_dir.join(format!("{user_key_id}.ed25519.seed"));
    // Which identity the quiet-repeat state is about (never exported; the site is).
    let owner_pen_key = format!("{}#{user_key_id}", seed_dir.display());
    let backend = match crate::identity::read_user_backend_marker(&seed_dir, user_key_id) {
        Some(label) => crate::identity::user_backend_from_label(&label),
        None if software_seed.exists() => crate::identity::UserIdentityBackend::Software,
        None => {
            // Loops ask for the owner's pen on every tick (the self room, the pair
            // rooms, consent), and a remote-claimed node never holds it: this line
            // ran 48 times an hour on the canonical. Said once per change; the
            // repeats are counted (`ciris.server.log.suppressed_repeats{site=owner_pen}`,
            // FSD/WORKLOAD_ATTRIBUTION.md A6).
            if crate::workload::say_on_change(OWNER_PEN_SITE, &owner_pen_key, "absent") {
                tracing::info!(
                    seed_dir = %seed_dir.display(),
                    "no responsible-user identity at the conventional path yet — create your \
                     federation ID (POST /v1/self/identity) to enable POST /v1/setup/claim-remote \
                     (said once; repeats are counted, not logged)"
                );
            }
            return Ok(None);
        }
    };

    // Re-open the user identity under user_key_id with its recorded backend (the
    // Ed25519 half per backend; the ML-DSA-65 half is the sealed PQC signer).
    let (signer, edge) =
        crate::identity::hardware_user_signers(backend, user_key_id, seed_dir).await?;
    if crate::workload::say_on_change(OWNER_PEN_SITE, &owner_pen_key, "resolved") {
        tracing::info!(
            user_key_id = %user_key_id,
            "responsible-user signer resolved for claim-remote (minted user identity at \
             the conventional path — Server 0.5, no env; said once per change)"
        );
    }
    Ok(Some((Arc::new(signer), Arc::new(edge))))
}

/// The node's **post-quantum** federation signing half — ML-DSA-65 — so the
/// federation signature is a FULL HYBRID (Ed25519 + ML-DSA-65), per CEG.
///
/// Custody caveat: the keyring has no sealed/TPM ML-DSA backend (a TPM can't do
/// ML-DSA), so this is a **software** signer over a seed at `ml_dsa_65.seed`
/// (minted on first boot, `0600`; **adopted** byte-identically on takeover — the
/// PQC half of a migrating steward/lens/registry identity). The classical half
/// stays hardware-sealed ([`federation_signer`]); together they hybrid-sign.
pub(crate) fn federation_pqc_signer(cfg: &ServerConfig) -> Result<Arc<dyn PqcSigner>> {
    let path = cfg.identity_dir.join("ml_dsa_65.seed");
    // KEYSTORE alias (the PQC keystore blob) — RAW label, NOT the derived key_id.
    let alias = format!("{}-pqc", cfg.keystore_alias);
    let signer = if path.exists() {
        // Adopt an existing ML-DSA-65 seed (migration: the steward/lens PQC half).
        let s = MlDsa65SoftwareSigner::from_seed_file(&path, alias)
            .map_err(|e| anyhow::anyhow!("adopt ML-DSA-65 seed {}: {e}", path.display()))?;
        tracing::info!(seed = %path.display(), "adopted existing ML-DSA-65 federation seed (hybrid PQC)");
        s
    } else {
        // Mint a fresh 32-byte ML-DSA-65 seed on first boot.
        let mut seed = [0u8; 32];
        ciris_crypto::random::fill(&mut seed)
            .map_err(|e| anyhow::anyhow!("mint ML-DSA-65 seed: {e}"))?;
        std::fs::write(&path, seed).with_context(|| format!("write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let s = MlDsa65SoftwareSigner::from_seed_bytes(&seed, alias)
            .map_err(|e| anyhow::anyhow!("load minted ML-DSA-65 seed: {e}"))?;
        tracing::info!(seed = %path.display(), "minted ML-DSA-65 federation seed (hybrid PQC; software-at-rest)");
        s
    };
    Ok(Arc::new(signer))
}

/// The node's federation signing identity, hardware-custodied.
///
/// **Migrates an existing key.** If a plaintext `ed25519.seed` is present at
/// `identity_dir` (an agent/lens/registry takeover — see
/// FSD/LENS_TO_SERVER_MIGRATION.md), it is **adopted byte-identically** into the
/// sealed keystore (`SealedEd25519Signer::adopt`) — the `key_id` is preserved (no
/// re-key) and the plaintext is archived off the live path. Otherwise the
/// already-sealed seed is loaded, or a fresh one is generated + sealed
/// (`get_platform_ed25519_signer`). Either way the seed is TPM/SE/StrongBox-sealed
/// at rest with software-encrypted fallback; the pubkey stays 32-byte Ed25519.
pub(crate) fn federation_signer(cfg: &ServerConfig) -> Result<Box<dyn HardwareSigner>> {
    let seed_path = cfg.seed_path(); // identity_dir/ed25519.seed — the takeover source
    if seed_path.exists() {
        let bytes =
            std::fs::read(&seed_path).with_context(|| format!("read {}", seed_path.display()))?;
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "{} must be a 32-byte ed25519 seed (got {} bytes)",
                seed_path.display(),
                bytes.len()
            )
        })?;
        let signer =
            SealedEd25519Signer::adopt(cfg.keystore_alias.clone(), cfg.identity_dir.clone(), &seed)
                .map_err(|e| {
                    anyhow::anyhow!("adopt existing federation seed into the keystore: {e}")
                })?;
        // The sealed copy is now load-bearing; move the plaintext off the live path.
        let archived = seed_path.with_file_name("ed25519.seed.migrated");
        std::fs::rename(&seed_path, &archived).with_context(|| {
            format!("archive {} -> {}", seed_path.display(), archived.display())
        })?;
        tracing::info!(
            archived = %archived.display(),
            "adopted existing federation seed into the sealed keystore (key_id preserved)"
        );
        Ok(Box::new(signer))
    } else {
        // Open the sealed seed, or MINT a fresh one if absent — first-boot mint,
        // mirroring federation_pqc_signer's mint-if-absent (CIRISServer 0.5.58). The
        // old `get_platform_ed25519_signer` was open-ONLY (SealedEd25519Signer::open),
        // so a fresh OR wiped home (e.g. after POST /v1/system/data/wipe-signing-key)
        // bricked the node with "Key not found: ed25519.seed" instead of coming back
        // up to first-run. `open_or_create(.., None)` mints a random sealed seed when
        // none exists, so the node self-bootstraps its federation identity.
        // Tier from the files on disk — a software-tier key is never re-opened
        // through the TPM factory, which would supersede it (CIRISServer#783).
        // A surviving Ed25519 key whose ML-DSA-65 half is gone is half an
        // identity: keep it aside and mint a whole new one (0.5.249).
        crate::node_key::set_aside_half_identity(&cfg.keystore_alias, &cfg.identity_dir)?;
        crate::key_tier::ed25519_open_or_create(&cfg.keystore_alias, &cfg.identity_dir)
            .map_err(|e| anyhow::anyhow!("open-or-mint sealed-Ed25519 federation signer: {e}"))
    }
}

/// The node-scoped **`substrate_persist`** signing identity (CIRISServer#181) — a
/// SEPARATE hybrid keypair from the node's own federation key, minted + sealed at
/// boot under the `<keystore_alias>-substrate` alias.
///
/// ## Why a distinct key
///
/// `content_class:*` (the CC 4.5.13 infohazard flag), `system:*`, `audit_chain:*`
/// are **substrate-reserved** prefixes: persist's `default_reserved_prefix_rules`
/// admit them ONLY from an emitter whose `federation_keys` row is `identity_type =
/// substrate_persist`. The node's own key is `identity_type = node`
/// (infrastructure, CC 1.13.5) — it CANNOT author a reserved flag
/// (`federation_reserved_prefix_emitter_mismatch`), and a federation_keys row is
/// keyed by key_id (one identity_type per key). So the node holds this second,
/// dedicated identity purely to author the reserved rows the fabric attributes to
/// "the substrate": the duty-holder authorizes at the HTTP layer; THIS key signs.
///
/// The Ed25519 half is hardware-sealed (open-or-mint under the keystore — stable
/// across restarts, so a later CLEAR by the same key resolves); the ML-DSA-65 half
/// is a software seed at `substrate_ml_dsa_65.seed` (no sealed-ML-DSA backend
/// exists), mirroring [`federation_pqc_signer`]. `from_hardware_parts` receives the
/// ALIAS as its key_id (the `derive_key_id` input), so the signer's
/// `derived_key_id()` — the value [`Engine::emit_attestation`] FKs against — is
/// `derive_key_id(alias, ed_pub)`, exactly what [`register_substrate_key`] registers.
pub(crate) async fn substrate_persist_signer(
    cfg: &ServerConfig,
) -> Result<(
    Arc<crate::gone::persist::prelude::LocalSigner>,
    crate::gone::verify::self_at_login::HardwareRootedIdentity,
)> {
    let alias = format!("{}-substrate", cfg.keystore_alias);
    // Ed25519 half — sealed keystore, open-or-mint (stable seed across restarts).
    let ed: Arc<dyn HardwareSigner> = Arc::from(
        crate::key_tier::ed25519_open_or_create(&alias, &cfg.identity_dir)
            .map_err(|e| anyhow::anyhow!("open-or-mint substrate Ed25519 signer: {e}"))?,
    );
    // ML-DSA-65 half — software seed at substrate_ml_dsa_65.seed (mint-if-absent).
    let pqc_alias = format!("{alias}-pqc");
    let pqc_path = cfg.identity_dir.join("substrate_ml_dsa_65.seed");
    let pqc = if pqc_path.exists() {
        MlDsa65SoftwareSigner::from_seed_file(&pqc_path, pqc_alias.clone())
            .map_err(|e| anyhow::anyhow!("adopt substrate ML-DSA-65 seed: {e}"))?
    } else {
        let mut seed = [0u8; 32];
        ciris_crypto::random::fill(&mut seed)
            .map_err(|e| anyhow::anyhow!("mint substrate ML-DSA-65 seed: {e}"))?;
        std::fs::write(&pqc_path, seed).with_context(|| format!("write {}", pqc_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&pqc_path, std::fs::Permissions::from_mode(0o600));
        }
        MlDsa65SoftwareSigner::from_seed_bytes(&seed, pqc_alias.clone())
            .map_err(|e| anyhow::anyhow!("load minted substrate ML-DSA-65 seed: {e}"))?
    };
    let pqc: Arc<dyn PqcSigner> = Arc::new(pqc);
    // Compose the persist emit-signer AND a verify `HardwareRootedIdentity` (a
    // `SelfSigner`) from the SAME hybrid halves — the latter feeds
    // `produce_self_key_record` so the registration envelope is the RICH,
    // replay-resistant shape (binds pubkeys + identity_type), identical to the node
    // key's `build_self_key_record` path (DRY audit H1 — no hand-rolled minimal
    // `{key_id}` envelope on the highest-trust key).
    let signer = Arc::new(
        crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
            ed.clone(),
            alias.clone(),
            Some(pqc.clone()),
            Some(pqc_alias),
        )
        .await
        .map_err(|e| anyhow::anyhow!("compose substrate_persist LocalSigner: {e}"))?,
    );
    let identity = crate::gone::verify::self_at_login::HardwareRootedIdentity::new(
        signer.derived_key_id(),
        ed,
        pqc,
    )
    .map_err(|e| anyhow::anyhow!("build substrate_persist self-signer identity: {e}"))?;
    Ok((signer, identity))
}

/// Register the node's `substrate_persist` identity ([`substrate_persist_signer`])
/// in the federation directory as `identity_type = substrate_persist`, so the
/// reserved-prefix admission rule admits the `content_class:*` flags it authors.
///
/// Self-signed proof-of-possession through the canonical `register_federation_key`
/// gate (the same fail-secure hybrid-verify path [`register_self_key`] uses — the
/// signer proves possession of its OWN keys, `scrub_key_id == key_id`). Idempotent:
/// a matching row → `Ok`; a benign `Conflict` (row already present) → `Ok`.
/// Returns the registered (derived) key_id.
async fn register_substrate_key(
    engine: &Engine,
    identity: &crate::gone::verify::self_at_login::HardwareRootedIdentity,
) -> Result<String> {
    use crate::gone::persist::federation::types::identity_type;
    use crate::gone::persist::federation::{Error as FederationError, SignedKeyRecord};
    use crate::gone::verify::federation_self_record::produce_self_key_record;

    // The RICH self-signed record (verify's canonical producer) — the envelope binds
    // key_id + BOTH pubkeys + identity_type, so a captured record can't be replayed
    // with those fields flipped (the minimal `{key_id}` envelope did not). Same path
    // the node key uses (`build_self_key_record`), bridged verify→persist by the
    // structurally-identical JSON shape.
    let valid_from = chrono::Utc::now().to_rfc3339();
    let v_rec = produce_self_key_record(
        identity,
        identity_type::SUBSTRATE_PERSIST,
        &valid_from,
        crate::identity_ttl::valid_until_str().as_deref(),
        &[],
    )
    .await
    .map_err(|e| anyhow::anyhow!("produce substrate_persist self key record: {e}"))?;
    let signed: SignedKeyRecord = serde_json::from_value(serde_json::to_value(&v_rec)?)
        .map_err(|e| anyhow::anyhow!("bridge verify→persist substrate SignedKeyRecord: {e}"))?;
    let key_id = signed.record.key_id.clone();
    // CC 4.2.2.1 (CIRISServer#159) — through the hardware-class chokepoint like every
    // other admission (this self-record claims no class → `SoftwareUnattested`).
    match crate::hardware_attestation::register_attested_federation_key(engine, signed).await {
        Ok(()) | Err(FederationError::Conflict(_)) => Ok(key_id),
        Err(e) => Err(anyhow::anyhow!("register substrate_persist key: {e}")),
    }
}

/// TEST-ANCHOR ONLY (`FSD/FINAL_GENESIS.md` §3 "Dry run") — boot on a bundle
/// the ceremony routes minted, as if it were the baked genesis.
/// `CIRIS_TEST_GENESIS_BUNDLE=<path to canonical_seed.json>` under
/// `CIRIS_TESTING_MODE=true` hands it to persist's
/// `install_test_ceremony_outputs_json` BEFORE the Engine exists, so the boot
/// seed runs every production leg against it (persist honours it only while
/// the test anchor is live). Compiled out of production builds.
///
/// Called from TWO places, because the embedded node has two births: the
/// server's own [`build_engine`] (the binary, `serve`), and the PyO3 module's
/// init (`ciris_server._native`), which runs at `import ciris_server` — BEFORE
/// an embedding agent constructs its persist `Engine` in Python and hands it
/// to `serve_with_python_adapter` as `current_rust_engine()`. On that path
/// `build_engine` never runs, so without the import-time install the agent's
/// node seeded NOTHING past the family under a test anchor and
/// `canonical_bootstrap_hints()` came back empty (`canonical_targets=[]`, CSD-129
/// agent step, 2026-10-15). A second call re-installs the same file (persist
/// replaces); harmless.
#[cfg(feature = "test-anchor")]
pub(crate) fn install_test_genesis_bundle() -> Result<()> {
    // EMPTY is unset: the Docker mesh passes `${CIRIS_TEST_GENESIS_BUNDLE:-}`
    // to every node, so its ceremony host boots before any bundle exists.
    let path = match std::env::var("CIRIS_TEST_GENESIS_BUNDLE") {
        Ok(p) if !p.trim().is_empty() => p,
        _ => return Ok(()),
    };
    if std::env::var("CIRIS_TESTING_MODE").ok().as_deref() != Some("true") {
        anyhow::bail!("CIRIS_TEST_GENESIS_BUNDLE is set but CIRIS_TESTING_MODE is not true");
    }
    let json = std::fs::read_to_string(&path)
        .with_context(|| format!("read CIRIS_TEST_GENESIS_BUNDLE {path}"))?;
    crate::gone::persist::federation::genesis::install_test_ceremony_outputs_json(&json)
        .map_err(|e| anyhow::anyhow!("install the test genesis bundle {path}: {e}"))?;
    tracing::warn!(
        path,
        "TEST-ANCHOR: booting on a ceremony-minted genesis bundle in place of the baked one"
    );
    Ok(())
}

/// The one shared persist `Engine` (SQLite-backed; builds + migrates), keyed by
/// the node's **hybrid hardware** federation signer.
///
/// Hard cut to hybrid (CIRISVerify#75 — no classical-only anywhere): the
/// storage-tier scrub signature is a FULL HYBRID (sealed Ed25519 + ML-DSA-65) via
/// `Engine::with_hardware_signer_hybrid` (CIRISPersist#224). The Ed25519 half
/// stays hardware-sealed (never unsealed); the ML-DSA-65 half is the software PQC
/// signer. This also lets `local_identity_aggregate` surface the ML-DSA + the
/// persist-minted content-KEM halves for `/v1/identity` (#223).
async fn build_engine(
    cfg: &ServerConfig,
    signer: Arc<dyn HardwareSigner>,
    pqc: Arc<dyn PqcSigner>,
) -> Result<Arc<Engine>> {
    // The PQC signer's KEYSTORE alias — must match `federation_pqc_signer`'s
    // `{keystore_alias}-pqc`, so it is the RAW label, NOT the derived key_id.
    let pqc_key_id = format!("{}-pqc", cfg.keystore_alias);
    #[cfg(feature = "test-anchor")]
    install_test_genesis_bundle()?;
    let engine =
        Engine::with_hardware_signer_hybrid(signer, Some(pqc), Some(pqc_key_id), &cfg.dsn())
            .await
            .context("build shared persist Engine (hybrid hardware signer)")?;
    Ok(Arc::new(engine))
}

/// Register Node A's own federation signing key in the federation directory as
/// identity_type **"node"** (a fabric node — infrastructure, NO agency per
/// CC 1.13.5 / CC 3.4.7.1; corrected from the prior "steward") through the
/// **single canonical admission gate** — `Engine::register_federation_key`
/// (persist v8.8.0, CIRISPersist#234, CEG 1.0-RC29 §5.6.8.15).
///
/// We no longer hand-roll `put_public_key`: the gate is fail-secure — it
/// `verify_key_registration`s the row (hybrid Ed25519+ML-DSA-65, Strict,
/// proof-of-possession over `ceg_produce_canonicalize(registration_envelope)`
/// against `scrub_key_id`'s pubkeys, cross-checking `original_content_hash`)
/// BEFORE any store. For self-registration `scrub_key_id == key_id`, so A proves
/// possession of its OWN private keys and the verifier reads the pubkeys straight
/// off the submitted record. The hybrid Engine signs both halves, so the row
/// lands PQC-complete.
///
/// **Canonicalization MUST be `ceg_produce_canonicalize` (V2/JCS)** — the exact
/// form `verify_key_registration` re-canonicalizes and hashes against. (The older
/// `canonicalize_envelope_for_signing` is the Python-compat/strip-signature
/// writer; it would fail the gate's `original_content_hash` cross-check.)
///
/// Idempotent like the agent's bootstrap (edge_runtime.py:148): a row that
/// already matches returns `Ok(())`; an `Err(Conflict(..))` (a *differing* row
/// already holds this key_id) is benign here (logged at debug) — re-registering
/// our own stable identity should never legitimately conflict, and we must not
/// fail boot over a directory race.
///
/// This MUST happen before the scorer (or any other Node-A-authored attestation)
/// can be admitted: `put_attestation` requires the attesting key to exist as a
/// `federation_keys` row.
///
/// **Arm the CIRISPersist#543 AV-77 in-band peer de-admission gate (persist
/// v22.0.0), and PROVE it is armed.**
///
/// Before v22 there was nothing between "ignore a hostile peer" and "halt the
/// node": `moderation:*` records an event not a sanction, `slashing:*` has a
/// verdict shape with no act, and `consent:*` withdrawal is send-side so it
/// cannot stop inbound injection (the mesh receive plane is peer-blind by
/// design — CIRISEdge#426). AV-77 supplies the missing middle: a revocable,
/// third-party-scoped `scores` row at `revocation:peer_admission:v1` that
/// persist's put-gates then refuse writes against.
///
/// It is inert until the node tells persist which key is "me", because the
/// refusal predicate compares the writer against `self_key_id()`. persist
/// shipped this wired on all three backends with a full `{gate} × {backend}`
/// witness matrix — and **no host could turn it on**, because every witness
/// configured the backend directly instead of going through the `Engine`. Their
/// generalizable rule, which this function exists to honour: *a mitigation is
/// shipped when a host can reach it AND observe that it is on.*
///
/// So this does not merely call the setter — it **reads the value back and
/// fails boot on mismatch**, and logs the armed key id at `info` so a harness
/// run can prove the gate is live from the log alone rather than by inference.
/// Called from BOTH composition entry points (`serve_with_adapter` and
/// `federation_delivery::start_and_hold`), because the embedded agent reaches
/// delivery WITHOUT `serve_with_adapter` — wiring only the composed path would
/// reproduce persist's own bug one layer up, leaving every agent node's gate
/// dormant while the composed node's looked fine.
/// Is this announce-event message the "not one of ours" case — a neighbour on the
/// shared Reticulum interface whose app-data is not a CIRIS attestation?
///
/// Matched on the message because the event carries no structured outcome. A false
/// negative just logs at INFO as before, which is the safe direction.
fn is_ignored_announce(message: &str) -> bool {
    message.contains("announce ignored") || message.contains("is not a CIRIS attestation")
}

pub(crate) async fn arm_peer_deadmission_gate(engine: &Arc<Engine>) -> Result<()> {
    // Both boot paths (compose, and the agent-embedded delivery controller)
    // pass through here, so the backend learns its own key on both.
    arm_backend_node_key(engine).await?;
    // THE WIRE IDENTITY, not the engine's signer (CIRISEdge#541 review).
    //
    // The de-admission self is a TRANSPORT-plane fact: the refusal predicate
    // compares an inbound writer against `self_key_id()`, and the writer arrives
    // over a link whose identity is the NODE key on a split node. Arming the
    // ACTOR here would leave this node advertising an identity a sanction can
    // name while being un-de-admittable through it — a gate that reports armed
    // and refuses nothing, which is worse than one that is plainly off.
    //
    // Falls back to the engine's derived id when no split has happened, which is
    // every standalone node and every pre-split boot — byte-identical to the
    // previous behaviour there.
    let key_id = match crate::node_key::wire_identity() {
        Some(id) => id.to_owned(),
        None => engine
            .local_derived_key_id()
            .await
            .context("resolve the node's derived federation key_id to arm the AV-77 gate")?,
    };
    engine.set_self_key_id(Some(key_id.clone()));
    // Prove it, do not assume it — this readback is the whole point.
    match engine.self_key_id() {
        Some(live) if live == key_id => {
            tracing::info!(
                self_key_id = %key_id,
                "AV-77 peer de-admission gate ARMED (CIRISPersist#543) — a \
                 `revocation:peer_admission:v1` row authored by this node now refuses \
                 that peer's writes; readback confirms the gate is live"
            );
            Ok(())
        }
        other => {
            // Loud and fatal: a silently-dormant sanction gate is strictly worse
            // than no gate, because operators will believe de-admission works.
            tracing::error!(
                expected = %key_id,
                readback = ?other,
                "AV-77 peer de-admission gate FAILED TO ARM — set_self_key_id did not \
                 stick, so de-admission is DORMANT and a de-admitted peer would keep \
                 writing. Refusing to boot rather than serve with a sanction gate that \
                 silently does nothing (history: CIRISPersist#543)"
            );
            anyhow::bail!("AV-77 arm failed: set_self_key_id({key_id}) read back as {other:?}")
        }
    }
}

/// **Tell the backend which key is THIS node** (edge v38.1.0, CIRISEdge#768 /
/// #774; persist #607 / #916 / CIRISPersist#966).
///
/// persist's node-relative doors read the backend's `node_key_id`: the #916
/// member-device RE-WRAP compares an epoch's minter against it (a room this
/// node minted is re-wrapped to a member's device that arrives late), and the
/// #607 "does THIS NODE trust that root" gates ask on its behalf. persist sets
/// it only inside `Engine::register_self_federation_key`, which this server
/// never calls — it registers its key through `attest::register_key` — so on
/// every server node the field was unset, the re-wrap skipped every epoch this
/// node minted ("no node key set on this backend … (#916)"), and a member
/// device that reached this node after a room's epoch was minted read the
/// room `NotGranted` for good: edge's #768 bug, on the server's side of it.
/// Edge's own fix (#774) sets it in `PersistGroupContentStore::from_shared_hybrid`;
/// the server builds its stores with `PersistGroupContentStore::new` over the
/// compose engine, which sets nothing, so the server sets it here, once, at
/// boot.
///
/// WHICH KEY: the SEALING engine's signer — the MINTER the re-wrap compares,
/// as edge's fix uses. On a split home that is the node key, never the agent:
/// every epoch is minted by `node_key::node_engine` (2026-10-28 — an
/// agent-minted epoch is refused on the far side, `signer_not_active_member`).
/// Read back through the directory, like the AV-77 arm: a node key that did
/// not stick is refused at boot rather than shipped silent.
async fn arm_backend_node_key(engine: &Arc<Engine>) -> Result<()> {
    let key_id = crate::node_key::node_engine(engine)
        .local_derived_key_id()
        .await
        .context("resolve the engine's derived key id for the backend's node key")?;
    if let Some(b) = engine.sqlite_backend() {
        b.set_node_key_id(key_id.clone());
    }
    #[cfg(target_os = "linux")]
    if let Some(b) = engine.postgres_backend() {
        b.set_node_key_id(key_id.clone());
    }
    match engine.federation_directory().node_key_id() {
        Some(live) if live == key_id => {
            tracing::info!(
                node_key_id = %key_id,
                "backend node key SET (CIRISEdge#768 / persist #916): epochs this node \
                 minted are re-wrapped to a member's device that arrives late"
            );
            Ok(())
        }
        other => {
            anyhow::bail!(
                "backend node key did not stick: set {key_id}, read back {other:?} — the #916 \
                 re-wrap would skip every epoch this node minted"
            )
        }
    }
}

/// On success the (verified) record is **logged at info as JSON** so an operator
/// can hand A's self-signed `SignedKeyRecord` to peer B — see [`build_self_key_record`].
async fn register_self_key(engine: &Arc<Engine>, cfg: &ServerConfig) -> Result<()> {
    use crate::gone::persist::federation::Error as FederationError;
    use crate::gone::persist::federation::SignedKeyRecord;

    let record = build_self_key_record(engine, cfg).await?;

    // Export A's own signed record for the operator to hand to peer B (the
    // cross-repo peering contract: CIRIS_PEER_B_KEY_RECORD = the peer's
    // SignedKeyRecord as serde_json). Both nodes on persist v8.8.0, so the serde
    // shape matches byte-for-byte. Logged BEFORE the (idempotent) register so it
    // is emitted even when the directory row already exists.
    match serde_json::to_string(&SignedKeyRecord {
        record: record.clone(),
    }) {
        Ok(json) => tracing::info!(
            key_id = %cfg.key_id,
            self_key_record = %json,
            "Node A's self-signed SignedKeyRecord (hand this JSON to peer B as CIRIS_PEER_B_KEY_RECORD)"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "could not serialize Node A's self key record for export")
        }
    }

    // CC 4.2.2.1 (CIRISServer#159) — the node's OWN key goes through the same
    // hardware-class chokepoint as a peer's: a node does not get to believe its own
    // unproven class claim either (today it makes none → `SoftwareUnattested`).
    match crate::hardware_attestation::register_attested_federation_key(
        engine,
        SignedKeyRecord { record },
    )
    .await
    {
        Ok(()) => {
            tracing::info!(
                key_id = %cfg.key_id,
                "registered Node A's own node key via register_federation_key \
                 (fail-secure admission gate; hybrid, PQC-complete)"
            );
            Ok(())
        }
        // Conflict = a differing row already holds this key_id. Benign on a
        // trust-root self-registration (edge_runtime.py:148 treats it the same):
        // do not fail boot.
        Err(FederationError::Conflict(msg)) => {
            tracing::debug!(
                key_id = %cfg.key_id,
                conflict = %msg,
                "self-registration is a benign conflict (key already present) — continuing"
            );
            Ok(())
        }
        Err(e) => Err(anyhow::anyhow!("self-register Node A federation key: {e}")),
    }
}

/// Serialize THIS node's own self-signed `SignedKeyRecord` to JSON — the public
/// record `GET /v1/federation/self-key-record` serves and a peer registers (via
/// its own `POST /v1/federation/peering`) to admit this node's replicated rows.
/// Built from the SAME [`build_self_key_record`] assembly `register_self_key`
/// uses, so the GET output round-trips byte-identically through a peer's
/// `register_federation_key`.
/// The directory's REGISTERED record for the key `minted_json` names, as the
/// `SignedKeyRecord` JSON the self-key-record route serves — `None` when the key
/// is not (yet) registered or the read fails, so the caller keeps the mint.
async fn registered_self_record_json(engine: &Arc<Engine>, minted_json: &str) -> Option<String> {
    use crate::gone::persist::federation::SignedKeyRecord;
    let key_id = serde_json::from_str::<SignedKeyRecord>(minted_json)
        .ok()?
        .record
        .key_id;
    match engine
        .federation_directory()
        .lookup_public_key(&key_id)
        .await
    {
        Ok(Some(record)) => serde_json::to_string(&SignedKeyRecord { record }).ok(),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(key_id = %key_id, error = %format!("{e:#}"),
                "self-key-record: could not read the registered record — serving the fresh mint");
            None
        }
    }
}

async fn self_key_record_json(engine: &Arc<Engine>, cfg: &ServerConfig) -> Result<String> {
    use crate::gone::persist::federation::SignedKeyRecord;
    let record = build_self_key_record(engine, cfg).await?;
    serde_json::to_string(&SignedKeyRecord { record })
        .context("serialize this node's self-signed SignedKeyRecord")
}

/// Build THIS node's own [`NodeCode`](crate::nodecode::NodeCode) (CEG §0.10).
/// Sourced from the SAME [`build_self_key_record`] assembly the self-key-record +
/// steward registration use, so the embedded Ed25519 pubkey is exactly this node's
/// federation signing-key pubkey. The alias hint is the resolved config:*
/// `node.alias` (Server 0.5 — no env). Built once at boot.
async fn node_self_code(
    engine: &Arc<Engine>,
    cfg: &ServerConfig,
    alias_hint: Option<String>,
) -> Result<crate::nodecode::NodeCode> {
    // Same rule as the self-key-record: on a split node the code carries the
    // NODE's key (the transport identity peers dial), not the actor's.
    let record = match crate::node_key::held_node_key_record_json() {
        Some(json) => {
            serde_json::from_str::<crate::gone::persist::federation::SignedKeyRecord>(&json)
                .context("parse the held node SignedKeyRecord")?
                .record
        }
        None => build_self_key_record(engine, cfg).await?,
    };
    Ok(crate::federation_nodecode::build_node_code(
        &record.key_id,
        &record.pubkey_ed25519_base64,
        alias_hint,
        // No transport hint on the zero-env boot path (the prior CIRIS_TRANSPORT_HINT
        // / CIRIS_PUBLIC_BASE_URL envs are deleted; Edge resolves real transports
        // via its own discovery). A future config:* key can carry it if needed.
        None,
    ))
}

/// Build Node A's self-signed [`KeyRecord`](ciris_persist::federation::types::KeyRecord)
/// — `scrub_key_id == key_id`, a bound-hybrid proof-of-possession over the
/// JCS-canonicalized registration envelope. This is the exact record the admission
/// gate verifies and that A exports for peer B to register.
///
/// Produced by verify's single-source [`produce_self_key_record`] over this node's
/// own hardware/sealed federation signers wrapped as a [`HardwareRootedIdentity`]
/// (a verify `SelfSigner`) — the SAME producer identity.rs / accord.rs /
/// accord_provision.rs use, whose JCS canonicalization + bound-hybrid signature are
/// byte-exact to what persist's `register_federation_key` recanonicalizes and
/// verifies. (verify's `ceg_produce_canonicalize` **is** its own JCS, so the row
/// round-trips the gate by construction.) The signed envelope binds the pubkeys +
/// identity_type + validity, not just `{key_id}` — a strictly richer, harder-to-
/// replay PoP than the prior hand-rolled minimal envelope.
/// A verify [`SelfSigner`](ciris_verify_core::self_at_login::SelfSigner) backed by
/// the running [`Engine`]'s OWN composed signer — the SAME key
/// [`Engine::emit_attestation_self`] stamps as the attester on every CEG row this
/// node authors.
///
/// CIRISServer#315 residual fork: [`build_self_key_record`] used to re-open
/// `federation_signer(cfg)` (the compose-path seed) to sign the node's own
/// self-key-record, stamping `cfg.key_id` (the engine identity) onto a record
/// signed by a DIFFERENT key whenever the embedded fold's `cfg.identity_dir`
/// didn't resolve to the agent engine's `ed25519.seed` — a silently-minted
/// phantom key (or a boot-rejecting admission failure). Signing through the
/// engine removes the seed-sameness deployment invariant entirely: the record is
/// signed by, and carries the pubkeys of, the node's ONE identity, by
/// construction, on every path.
///
/// `sign_bound` maps directly onto [`Engine::sign_hybrid`], whose `LocalSigner`
/// produces the identical bound construction the trait specifies (Ed25519 over
/// `bytes`, ML-DSA-65 over `bytes ‖ ed25519_sig`). The pubkeys are captured once
/// from a probe signature so they are exactly the keys that sign.
struct EngineSelfSigner {
    engine: Arc<Engine>,
    key_id: String,
    ed_pub: Vec<u8>,
    pqc_pub: Vec<u8>,
}

impl EngineSelfSigner {
    async fn new(engine: &Arc<Engine>) -> Result<Self> {
    todo!("0.6 rev1: new used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &Arc<ciris_persist::Engine> in the current scope: method not found in &Arc<ciris_per)")
}
}

#[async_trait::async_trait]
impl crate::gone::verify::self_at_login::SelfSigner for EngineSelfSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }
    async fn ed25519_public_key(&self) -> Result<Vec<u8>, crate::gone::verify::VerifyError> {
        Ok(self.ed_pub.clone())
    }
    async fn mldsa65_public_key(&self) -> Result<Vec<u8>, crate::gone::verify::VerifyError> {
        Ok(self.pqc_pub.clone())
    }
    async fn sign_bound(
        &self,
        bytes: &[u8],
    ) -> Result<(String, String), crate::gone::verify::VerifyError> {
    todo!("0.6 rev1: sign_bound used a substrate API that is gone ([E0599] no method named sign_hybrid found for struct Arc<ciris_persist::Engine> in the current scope: method not found in Arc<ciris_persist:)")
}
}

/// The `identity_type` the configured key registers under: `node`. A
/// test-anchor build under `CIRIS_TESTING_MODE=true` reads
/// `CIRIS_TEST_CONFIGURED_KEY_TYPE=agent` instead, so the configured key
/// registers as an AGENT the way an agent install's engine key does, and
/// [`crate::node_key::resolve_node_identity`] splits the home through its
/// production branch (a minted node key, the actor key kept). The native mesh's
/// split-home runs (`SPLIT_HOME=1`) use it to test calls and chat on the
/// topology every agent install has (Eric's laptop, 2026-11-18). A production
/// build has no such reader: the `cfg` removes it.
fn configured_key_identity_type() -> &'static str {
    use crate::gone::persist::federation::types::identity_type;
    #[cfg(feature = "test-anchor")]
    {
        if std::env::var("CIRIS_TESTING_MODE").as_deref() == Ok("true")
            && std::env::var("CIRIS_TEST_CONFIGURED_KEY_TYPE").as_deref() == Ok("agent")
        {
            return identity_type::AGENT;
        }
    }
    identity_type::NODE
}

pub(crate) async fn build_self_key_record(
    engine: &Arc<Engine>,
    _cfg: &ServerConfig,
) -> Result<crate::gone::persist::federation::types::KeyRecord> {
    use crate::gone::verify::federation_self_record::produce_self_key_record;

    // Sign the node's own self-key-record with the ENGINE's identity (#315
    // residual-fork fix) — NOT a re-opened compose-path seed. `key_id`, both
    // pubkeys, and the PoP signature therefore all come from the ONE identity the
    // node authors everything else under, with no seed-sameness dependency.
    let identity = EngineSelfSigner::new(engine).await?;

    // CC 1.13.5 / CC 3.4.7.1: a fabric node is `node`-role (infrastructure, NO
    // agency) — NOT a trust-root steward. No transport hints in the node's own
    // self record (Edge discovers real transports); `&[]` keeps the pre-#172
    // envelope shape.
    let valid_from = chrono::Utc::now().to_rfc3339();
    let v_rec = produce_self_key_record(
        &identity,
        configured_key_identity_type(),
        &valid_from,
        crate::identity_ttl::valid_until_str().as_deref(),
        &[],
    )
    .await
    .map_err(|e| anyhow::anyhow!("produce node self-signed key record: {e}"))?;

    // Bridge the verify `SignedKeyRecord` into persist's `SignedKeyRecord` via the
    // structurally-identical JSON shape (the exact bridge the portable-mint path in
    // identity.rs uses), then hand back the inner persist `KeyRecord`.
    let signed: crate::gone::persist::federation::SignedKeyRecord =
        serde_json::from_value(serde_json::to_value(&v_rec)?)
            .map_err(|e| anyhow::anyhow!("bridge verify→persist self SignedKeyRecord: {e}"))?;
    let mut record = signed.record;
    // Row metadata, NOT part of the signed envelope (as accord.rs attaches real
    // custody evidence): under a live TEST anchor this node may be a root's
    // charter holder, and persist v47.3.0 reads a holder with no evidence as
    // an invalid root (CIRISPersist#901). Honest about what it is.
    if crate::test_anchor_marker_active() {
        record.attestation_evidence = Some(crate::software_only_test_marker());
        tracing::info!(
            key_id = %record.key_id,
            "self key record carries the SoftwareOnly_TEST custody marker — a TEST trust \
             anchor is live (test-anchor build + CIRIS_TEST_TRUST_ROOT); never in production"
        );
    }
    Ok(record)
}


/// Assemble the per-peer [`ReplicationPeer`] coordinator set from a set of
/// admitted peer `key_id`s: one coordinator per `(peer, kind)` for every kind in
/// [`REPLICATED_KINDS`], peer-major, in that list's order.
///
/// Pure (no I/O) so the compose boot path, the agent-embedded delivery
/// controller and `replication_reconcile`'s hot-add share ONE assembly, and it
/// is unit-testable without an engine.
pub(crate) fn build_replication_peers(
    desired: &[String],
) -> Vec<crate::gone::edge::replication::ReplicationPeer> {
    todo!("0.6 rev1: build_replication_peers used a substrate API that is gone ([E0560] struct ReplicationPeer has no field named peer_key_id: ReplicationPeer does not have this field)")
}

/// The ONE `ReplicationRuntime` for this process (CIRISServer#312). Hoisted to
/// module scope so callers outside composition — notably the receive-axis pull
/// (CIRISEdge#462) — reach the SAME runtime rather than composing a second one.
static RUNTIME: tokio::sync::OnceCell<Arc<crate::gone::edge::replication::ReplicationRuntime>> =
    tokio::sync::OnceCell::const_new();


/// CIRISEdge#858 (edge v40.0.12) — release every row edge PARKED waiting on
/// `key_id`, and re-ask the peers that offered them.
///
/// Edge parks a replicated row whose signer this node has never met, and
/// releases it itself when that signer's Key or binding arrives THROUGH
/// replication. A key this node writes LOCALLY (a claim's owner Key, the
/// owner-binding's node, any `register_attested_federation_key`) bypasses that
/// choke; without this call the parked rows wait out their window (1–6 h)
/// although they would now admit. Measured on Eric's fresh laptop: the old
/// node's owner rows refused every round after the claim.
///
/// Every local registration path calls this after its write succeeds.
/// Idempotent and cheap; before the runtime starts (boot, tests) it does
/// nothing, and the boot path's rows have not been offered yet.
pub(crate) fn release_parked_on(key_id: &str, why: &'static str) {
    // 0.6 rev1: no replication runtime, so nothing is parked.
    let _ = (key_id, why);
}

/// CIRISEdge#636 (edge v26.1.0) — the publish-side KICK. A caller that just
/// authored rows the federation should see (the claim/announce bundle, a
/// consent grant, an owner-binding, a chat KeyPackage / Welcome / message)
/// calls this so they cross on the next round-trip instead of the next 30 s
/// cadence tick: the first v26.0.0 ladder measured node-b's rows landing at
/// +30.8 s / +61 s, and every one of those seconds was a tick, not a byte.
///
/// Fire-and-forget by design: the caller is an HTTP handler or a boot step
/// and must not wait on a round. `round_now_all` is coalesced per coordinator
/// in edge's scheduler, so a burst of kicks is at most one round per
/// (peer, kind). No runtime (no Reticulum transport) is not an error — the
/// row is held locally and there is nothing to kick; a stopped scheduler is
/// logged at debug because the shutdown path already said so.
/// The process-wide publish-own set and what it takes to refresh it (see
/// `start_replication_runtime`). `None` until replication has been composed.
///
/// The ENGINE is held beside the set so [`kick_replication`] can admit the
/// owner ITSELF. Requiring each caller to admit first was correct and
/// unkeepable: the announce handler did it, the fold's post-claim author door
/// did not, and there is no way to tell from a call site whether the rows it
/// just authored are owner-attested. One kick, one ordering, no call site to
/// forget it.
struct PublishOwn {
    keys: Arc<std::sync::RwLock<Vec<String>>>,
    engine: Arc<Engine>,
    /// EVERY key that is "us" — `own_key_ids(edge)`: the edge signer, the actor
    /// identity, and the minted node signer. Not one key.
    ///
    /// On the actor/node split (CC 3.4.7.3 Clause A) these are DIFFERENT keys
    /// and the owner-binding is moved onto the NODE key
    /// (`move_owner_binding_to_node_key`), so `owner_of(edge_signer)` resolves
    /// to nothing and the owner never enters the publish-own set at all
    /// (CIRISServer#629).
    own_key_ids: Vec<String>,
    /// Once the owner is in the set, no kick needs to resolve them again — this
    /// is what keeps "every kick admits the owner" down to one atomic load on
    /// the hot path (a kick fires for every chat row).
    owner_admitted: std::sync::atomic::AtomicBool,
}

static SELF_PUBLISH: std::sync::OnceLock<PublishOwn> = std::sync::OnceLock::new();

/// Resolve this node's owner and add them to the publish-own set.
///
/// Returns whether the set actually GAINED the owner, so a caller can kick on a
/// real transition and stay silent on the no-op — the poll runs every 30s and
/// the announce path calls it too, so "already there" is the common case.
///
/// Why this set matters: edge selects a self-plane row for publication only
/// when its attester is in this provider's set. The owner-binding
/// `delegates_to(user → node)` and the owner's occurrence rows are attested by
/// the OWNER, not by the node — with a node-only set they are held locally and
/// advertised to nobody, and every person→node resolution walk on every other
/// node starves (CIRISServer#472 arc).
async fn refresh_publish_own_set(held: &PublishOwn) -> bool {
    use std::sync::atomic::Ordering;
    if held.owner_admitted.load(Ordering::Relaxed) {
        return false;
    }
    // ASK FOR EVERY IDENTITY WE ARE. A split install binds the owner to the
    // NODE key while the edge signs as the actor, so asking only about the
    // signer answers None and the owner-attested rows — the binding itself,
    // the owner's occurrences — are held locally and advertised to nobody.
    let mut found = None;
    for k in &held.own_key_ids {
        if let Ok(Some(owner)) = held.engine.owner_of(k).await {
            found = Some(owner);
            break;
        }
    }
    let Some(owner) = found else {
        return false;
    };
    let keys = &held.keys;
    // Taken after the last await, so this blocking lock never spans one.
    let mut w = keys.write().expect("self_publish_keys poisoned");
    if w.contains(&owner) {
        held.owner_admitted.store(true, Ordering::Relaxed);
        return false;
    }
    tracing::info!(
        owner = %owner,
        "publish-own set gains this node's OWNER — their self-plane rows \
         (owner-binding, occurrences) now advertise to consent peers \
         (CIRISServer#472 arc)"
    );
    w.push(owner);
    held.owner_admitted.store(true, Ordering::Relaxed);
    true
}

/// **A local write changed who this node's audience is** (a room record, a widening,
/// a binding). Rows parked waiting for that group or owner are re-asked now, rather
/// than after edge's terminal wait: writes this node makes itself skip the apply
/// path that would have released them. `group_or_key` is a group id or owner key.
pub(crate) fn audience_changed(group_or_key: &str) {
    // 0.6 rev1: no replication runtime to tell.
    let _ = group_or_key;
}

/// After a write this node made to persist outside an edge door: tell edge,
/// so peers are offered the row at once rather than at the next feed probe
/// (up to 5 s on edge v45, FEED_PROBE_SPACING). A kick marks edge's feed dirty
/// (CIRISEdge release/45.0.0 bridge.rs:13620). Rows a pending-decision reader
/// must see (consent, membership, family roster) move to
/// `ReplicationRuntime::note_local_write(s)` at the v45 pin.
///
/// Coalesced: the first write schedules ONE kick 250 ms later and later writes
/// inside that window ride it, so a path that writes several rows starts one
/// round, not one per row (`kick_replication` itself does not coalesce).
pub(crate) fn wrote_rows(reason: &'static str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static PENDING: AtomicBool = AtomicBool::new(false);
    if PENDING.swap(true, Ordering::AcqRel) {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        PENDING.store(false, Ordering::Release);
        return;
    };
    handle.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        PENDING.store(false, Ordering::Release);
        let _ = kick_replication(reason);
    });
}

pub(crate) fn kick_replication(reason: &'static str) -> bool {
    // 0.6 rev1: no replication runtime, so there is no round to kick.
    let _ = reason;
    false
}



/// Log EVERY edge event-bus event (`subscribe_all`) at INFO/WARN with its kind,
/// peer, destination and message — the transport's full observable lifecycle
/// (AnnounceSent/Received, Link Established/Dropped, Path Discovered/Lost,
/// SignatureFailure, PolicyBlock, …) in one uniform `edge-event:` stream. The
/// announce logger above stays: it narrates the announce→ROOTING outcome; this
/// tap makes every other transition (esp. whether an announce was even SENT,
/// and link/path churn) impossible to miss. Spawned beside the announce logger
/// wherever the event bus is subscribed.
/// The node's edge event bus, set where the transport builds it and read by
/// the replication runtime (`ReplicationRuntimeConfig::events`).
static HOST_EVENT_BUS: std::sync::OnceLock<Arc<crate::gone::edge::events::EventBus>> =
    std::sync::OnceLock::new();






/// Open the shared Engine for an OFFLINE, console-trusted CLI op (`config set/get`)
/// WITHOUT starting the transport / read API. Mirrors the boot prelude in [`serve`]:
/// open the hybrid federation signer, build the Engine, derive the FSD-003
/// fingerprinted federation `key_id` (so the config rows are authored under — and
/// read back at boot under — the SAME node `key_id`), and self-register the node key
/// (so `put_attestation` admits the node-signed config row). Returns the Engine +
/// the config with `key_id`/`occurrence_id` set to the derived wire identity.
async fn open_engine_for_cli(cfg: &ServerConfig) -> Result<(Arc<Engine>, ServerConfig)> {
    cfg.ensure_dirs()?;
    let signer: Arc<dyn HardwareSigner> = Arc::from(federation_signer(cfg)?);
    let pqc: Arc<dyn PqcSigner> = federation_pqc_signer(cfg)?;
    let engine = build_engine(cfg, Arc::clone(&signer), Arc::clone(&pqc)).await?;
    let mut cfg = cfg.clone();
    // ONE derivation rule (#315): the node identity ALWAYS comes from the engine
    // signer — no second `derive_key_id(keystore_alias, …)` site that could drift
    // from the serve path. Equivalent here (CLI is never the fold), unified so the
    // invariant `cfg.key_id == local_derived_key_id()` has zero exceptions.
    cfg.key_id = engine
        .local_derived_key_id()
        .await
        .context("resolve the engine's derived federation key_id")?;
    cfg.occurrence_id = cfg.key_id.clone();
    // The node key MUST be a federation_keys row before it can author the config
    // attestation (put_attestation FK). Idempotent (benign conflict on re-run).
    register_self_key(&engine, &cfg).await?;
    Ok((engine, cfg))
}

/// Bootstrap dial targets sourced from the BAKED canonical servers' signed envelope
/// transport hints (CIRISPersist#381) — the reachability half of the mesh seed. Each
/// canonical `KeyRecord` carries its transport hint inside the accord-scrubbed
/// `registration_envelope`, so a fresh node learns WHERE to dial from the same object
/// that establishes WHO it trusts — no hardcoded const, no config list to maintain.
///
/// Only `kind == "ip"` hints are dialable TCP entries; a `reticulum` hint is a
/// pubkey-derived overlay address (not an internet bootstrap target) and is skipped.
/// Returns empty on a substrate whose canonical records carry no `transport_hints`
/// yet (forward-compatible: a pre-#381 record simply has no such envelope key).
pub(crate) async fn canonical_bootstrap_addrs(engine: &Engine) -> Vec<std::net::SocketAddr> {
    match engine.canonical_bootstrap_hints().await {
        Ok(hints) => ip_addrs_from_hints(&hints),
        Err(e) => {
            tracing::warn!(error = %e, "canonical_bootstrap_hints failed — using config override only");
            Vec::new()
        }
    }
}

/// Pure extraction of dialable `ip` bootstrap addresses from persist's
/// `canonical_bootstrap_hints()` — the `(key_id, TransportHint)` pairs read from the
/// canonical records' signed envelopes (CIRISPersist#381). Split out so the filter is
/// unit-testable without an engine. Skips non-`ip` kinds (a `reticulum` hint is a
/// pubkey-derived overlay address, not a TCP bootstrap target) + un-parseable dests.
pub(crate) fn ip_addrs_from_hints(
    hints: &[(String, crate::gone::verify::edition2::fedcode::Hint)],
) -> Vec<std::net::SocketAddr> {
    use crate::gone::verify::edition2::fedcode::Hint;
    let mut out = Vec::new();
    for (key_id, h) in hints {
        // 0.6: the bundle's hints are edition-2 `Hint`s; a TCP listener is the
        // v61 `ip` hint.
        let Hint::Tcp { host, port } = h else {
            continue;
        };
        match format!("{host}:{port}").parse::<std::net::SocketAddr>() {
            Ok(addr) => out.push(addr),
            Err(e) => tracing::warn!(
                canonical = %key_id,
                dest = %host,
                error = %e,
                "canonical tcp hint is not an IP literal — skipping"
            ),
        }
    }
    out
}

/// `ciris-server config set <key> <value>` (console-trusted, node-signed). Writes a
/// signed `config:{key}:v1` CEG object — the SAME path the node itself + `POST /v1/config`
/// use — so a HEADLESS node (console-only, no app/session) can set `config:*` knobs
/// like `net.bootstrap_peers`. Returns the freshly-written entry.
pub async fn run_config_set(
    cfg: ServerConfig,
    key: &str,
    value: crate::graph_config::ConfigValue,
    reason: &str,
) -> Result<crate::graph_config::ConfigEntry> {
    let (engine, _cfg) = open_engine_for_cli(&cfg).await?;
    crate::graph_config::set_config(
        &engine,
        key,
        value,
        reason,
        crate::graph_config::ConfigScope::default(),
    )
    .await
}

/// `ciris-server config get <key>` (console). Reads the latest-wins value for `key`
/// from the node's signed `config:{key}:v1` store (`None` if unset/tombstoned).
pub async fn run_config_get(
    cfg: ServerConfig,
    key: &str,
) -> Result<Option<crate::graph_config::ConfigEntry>> {
    let (engine, _cfg) = open_engine_for_cli(&cfg).await?;
    crate::graph_config::get_config(&engine, key).await
}



#[cfg(test)]
mod bootstrap_hint_tests {
    use super::ip_addrs_from_hints;
    use crate::gone::persist::federation::types::TransportHint;

    fn hint(kind: &str, dest: &str) -> TransportHint {
        TransportHint {
            kind: kind.to_string(),
            destination: dest.to_string(),
        }
    }

    #[test]
    fn extracts_ip_hints_skips_reticulum_and_unparseable() {
        let hints = vec![
            ("canonical-1".to_string(), hint("ip", "108.61.242.236:4242")),
            // reticulum: pubkey-derived overlay, not a TCP bootstrap target → skipped
            (
                "canonical-1".to_string(),
                hint("reticulum", "81cabcf78a6ee16f197ba7e530a2f6db"),
            ),
            // malformed ip → skipped (warned)
            ("canonical-1".to_string(), hint("ip", "not-a-socket-addr")),
            ("canonical-3".to_string(), hint("ip", "10.0.0.9:4242")),
        ];
        let addrs = ip_addrs_from_hints(&hints);
        assert_eq!(
            addrs.len(),
            2,
            "only the two well-formed ip hints (reticulum + bad skipped)"
        );
        assert!(addrs.contains(&"108.61.242.236:4242".parse().unwrap()));
        assert!(addrs.contains(&"10.0.0.9:4242".parse().unwrap()));
    }

    #[test]
    fn empty_without_canonical_hints() {
        assert!(ip_addrs_from_hints(&[]).is_empty());
    }
}

#[cfg(test)]
mod self_key_record_identity_tests {
    use super::*;
    use crate::gone::persist::prelude::{Engine, LocalSigner};

    /// Build a software Engine whose signer alias is `alias` — so
    /// `local_derived_key_id()` = `derive_key_id(alias, pubkey)` is a DIFFERENT
    /// string than `alias` (the base-vs-derived gap that IS the fold's seam).
    async fn engine_with_alias(alias: &str) -> Arc<Engine> {
        use ciris_keyring::MlDsa65SoftwareSigner;
        use ed25519_dalek::SigningKey;
        let ed = SigningKey::from_bytes(&[0x5A; 32]);
        let pqc = Arc::new(
            MlDsa65SoftwareSigner::from_seed_bytes(&[0x5B; 32], format!("{alias}-pqc"))
                .expect("pqc seed"),
        );
        let signer = Arc::new(LocalSigner::from_parts(
            ed,
            alias.to_string(),
            Some(pqc),
            Some(format!("{alias}-pqc")),
        ));
        Arc::new(
            Engine::with_signer(signer, "sqlite::memory:")
                .await
                .expect("Engine::with_signer"),
        )
    }

    /// **CIRISServer#315 residual-fork regression.** The node's self-key-record
    /// must be signed by, and carry the pubkeys of, the ENGINE's identity — the
    /// same key `local_derived_key_id()` names — with NO dependency on re-opening a
    /// compose-path seed. Proven by having the REAL admission gate
    /// (`register_federation_key`, the FSD-003 key_id⟷pubkey binding) accept the
    /// record: if the label and the signing pubkey disagreed (the phantom-key
    /// fork), the gate would reject and boot would fail.
    #[tokio::test]
    async fn self_key_record_is_engine_signed_and_admission_passes() {
        let engine = engine_with_alias("qa-fold-node").await;
        let derived = engine.local_derived_key_id().await.expect("derived id");
        assert_ne!(derived, "qa-fold-node", "precondition: alias != derived id");

        let cfg = crate::config::ServerConfig::defaults().expect("cfg");
        let record = build_self_key_record(&engine, &cfg)
            .await
            .expect("build the node self-key-record via the engine");

        // Label == the ONE identity.
        assert_eq!(
            record.key_id, derived,
            "self-record key_id must be local_derived_key_id(), not the alias"
        );
        // The embedded pubkey is the ENGINE's actual ed pubkey — not a re-opened seed.
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let engine_ed = engine
            .signer()
            .public_key()
            .await
            .expect("engine ed pubkey");
        assert_eq!(
            record.pubkey_ed25519_base64,
            B64.encode(&engine_ed),
            "self-record must carry the engine's ed pubkey (the key that signs everything else)"
        );
        // The REAL admission gate accepts it — the FSD-003 binding holds, so a
        // fold node boots (register_self_key would not `?`-fail) AND peers store
        // the correct pubkey (no verify_unknown_key on this node's envelopes).
        engine
            .register_federation_key(crate::gone::persist::federation::SignedKeyRecord {
                record: record.clone(),
            })
            .await
            .expect("the engine-signed self-record passes the admission gate");
    }
}

#[cfg(test)]
mod self_occurrence_instant_tests {
    use super::{ms_exact, self_occurrence_envelope};

    /// persist v44.4.0's signed identity-occurrence door admits a row only when
    /// the TYPED `asserted_at` is millisecond-exact AND agrees to the millisecond
    /// with the envelope string it signed (`same_instant_ms`). Pin both halves
    /// against the builder compose runs at boot, with a nanosecond `now`.
    #[test]
    fn boot_self_occurrence_instant_is_ms_exact_and_matches_its_envelope() {
        let nano_now = chrono::DateTime::from_timestamp(1_800_000_000, 123_456_789).unwrap();
        let now = ms_exact(nano_now);
        assert_eq!(
            now.timestamp_subsec_nanos() % 1_000_000,
            0,
            "typed instant must be ms-exact"
        );
        assert_eq!(
            now.timestamp_millis(),
            nano_now.timestamp_millis(),
            "truncation, not rounding"
        );
        let env = self_occurrence_envelope("k", &serde_json::json!({}), "x", "m", now);
        let rendered = env["asserted_at"]
            .as_str()
            .expect("asserted_at is a string");
        let parsed = chrono::DateTime::parse_from_rfc3339(rendered).expect("rfc3339");
        assert_eq!(parsed.timestamp_millis(), now.timestamp_millis());
        assert_eq!(rendered, "2027-01-15T08:00:00.123Z");
    }
}

#[cfg(test)]
mod own_key_ids_tests {
    /// The two boot primes and the runtime re-prime must all consult the node's
    /// own identities before rooting a hint as a peer (CIRISServer#607). Pinned
    /// by source because the peers map is only reachable through a live
    /// Reticulum transport no in-process fixture builds; the traceflow ladder
    /// asserts the live half (the canonical serves the agent's round).
    #[test]
    fn every_prime_skips_the_nodes_own_keys() {
        let compose = include_str!("compose.rs");
        for f in [
            "async fn prime_trusted_peers(",
            "async fn prime_canonical_bootstrap_peers(",
            // THE PUBLISH-OWN SEED (CIRISServer#629). This one was missed, and
            // the omission was total on an actor/node split: the node's own key
            // record was never offered in a Key round, so the far side refused
            // every row the node attested as "not a registered federation key".
            // Seeding from a single key here is the same defect as rooting a
            // hint without consulting `own_key_ids`, so it is gated in the same
            // loop rather than in a test of its own.
            "pub(crate) async fn start_replication_runtime(",
        ] {
            let start = compose.find(f).unwrap_or_else(|| panic!("{f} exists"));
            // THE WHOLE FUNCTION, not a fixed window. A 4 KiB slice silently
            // stopped short of `start_replication_runtime`'s publish-own seed,
            // which is exactly the statement this gate exists to see — a scan
            // whose reach is shorter than the body it checks reports "absent"
            // for code that is present, and would have reported "present" for a
            // function whose next neighbour happened to contain the needle.
            let body = &compose[start..];
            let end = body.find("\n}\n").map_or(body.len(), |n| n + 2);
            // CODE ONLY. These functions explain in prose WHY they consult
            // `own_key_ids(edge)`, so a scan that cannot tell an explanation
            // from a call passes on the comment alone — verified by deleting
            // the call and watching this gate stay green until it stripped
            // them.
            let body: String = body[..end]
                .lines()
                .filter(|l| {
                    let t = l.trim_start();
                    !t.starts_with("//")
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                body.contains("own_key_ids(edge)"),
                "{f} must consult own_key_ids — every key this node IS has to be in the \
                 set, or a split install never offers its own node key and the far side \
                 refuses every row it attests (#607, #629)"
            );
        }
        let delivery = include_str!("federation_delivery.rs");
        let start = delivery
            .find("for canonical in &canonical_key_ids {")
            .expect("the runtime re-prime loop");
        assert!(
            delivery[start.saturating_sub(600)..start + 400].contains("own_key"),
            "the runtime re-prime must skip the node's own key (#607)"
        );
        // (A negative check on the old "benign" comment cannot live in the file
        // it scrapes — its own needle is a match. The positive checks above are
        // the teeth; the traceflow ladder's `served` stage is the live one.)
    }
}

#[cfg(test)]
mod ret_identity_tests {
    use super::inherit_ret_identity;
    use crate::gone::edge::transport::transit_kex_custody::seed_path as seed;

    /// The hand-off keeps the fold's identity, and leaves the fold's files in
    /// place so turning AI back on boots on the same one.
    #[test]
    fn a_home_the_fold_started_keeps_its_identity_in_both_directions() {
        let dir = std::env::temp_dir().join(format!("ret-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (fold, own) = (dir.join("fold/e.rid"), dir.join("own/e.rid"));
        inherit_ret_identity(&fold, &own).unwrap();
        assert!(!own.exists(), "nothing to inherit: edge mints");
        std::fs::create_dir_all(fold.parent().unwrap()).unwrap();
        std::fs::write(&fold, b"rns").unwrap();
        std::fs::write(seed(&fold), b"kex").unwrap();
        inherit_ret_identity(&fold, &own).unwrap();
        assert_eq!(std::fs::read(&own).unwrap(), b"rns");
        assert_eq!(std::fs::read(seed(&own)).unwrap(), b"kex");
        assert!(fold.exists(), "the fold keeps its own files");
        std::fs::write(&own, b"its own").unwrap();
        inherit_ret_identity(&fold, &own).unwrap();
        assert_eq!(
            std::fs::read(&own).unwrap(),
            b"its own",
            "an existing identity stands"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod routed_kinds_tests {
    /// persist v61 retired these planes' framed carriage; their rows ride the
    /// Attestation plane. Routing one does nothing but log on every reconcile.
    #[test]
    fn no_routed_kind_is_a_retired_plane() {
        let retired: Vec<_> = super::REPLICATED_KINDS
            .iter()
            .filter(|k| k.is_retired_plane())
            .collect();
        assert!(retired.is_empty(), "routed but retired: {retired:?}");
    }
}

#[cfg(test)]
mod direct_link_tests {
    use super::direct_links;

    /// Every server facilitates (CIRISEdge#915): a transport node serves on UDP
    /// beside its own TCP listener, so nodes sharing a host never collide, and
    /// accepts room peers' upgrades. A node that is not a transport node keeps
    /// edge's inert default.
    /// A phone holds no listener: client-only by default on Android/iOS, and
    /// the override wins either way.
    #[test]
    fn a_phone_is_client_only_and_the_override_wins() {
        assert!(
            super::client_only_wanted(None, true),
            "a phone build is client-only"
        );
        assert!(
            !super::client_only_wanted(None, false),
            "a server keeps its listener"
        );
        assert!(super::client_only_wanted(Some("1"), false));
        assert!(!super::client_only_wanted(Some("0"), true));
        assert!(
            super::client_only_wanted(Some("junk"), true),
            "junk falls back to the build"
        );
    }

    #[test]
    fn a_transport_node_facilitates_beside_its_listener() {
        if std::env::var_os("CIRIS_DIRECT_LINK_FACILITATOR_PORT").is_some() {
            return;
        }
        let on = direct_links(true, 4242, &[]);
        assert_eq!(on.serve_facilitator, Some(4242));
        assert_eq!(
            on.facilitator, None,
            "no bootstrap peer, nothing to propose through"
        );
        assert_eq!(
            on.accept,
            crate::gone::edge::transport::direct_path::DirectAccept::RoomPeers
        );
        assert_eq!(direct_links(true, 5301, &[]).serve_facilitator, Some(5301));
        assert_eq!(direct_links(false, 4242, &[]).serve_facilitator, None);
    }

    /// A NAT'd node proposes through its bootstrap peer — without a
    /// facilitator edge never proposes, and no server-hosted node could go
    /// direct (2026-10-31).
    #[test]
    fn a_node_proposes_through_its_bootstrap_peer_by_default() {
        if std::env::var_os("CIRIS_DIRECT_LINK_FACILITATOR").is_some() {
            return;
        }
        let canonical: std::net::SocketAddr = "108.61.242.236:4242".parse().unwrap();
        let on = direct_links(false, 4242, &[canonical]);
        assert!(on.proposes(), "on by default from edge v44");
        assert_eq!(on.facilitator.as_deref(), Some("108.61.242.236:4242"));
        assert_eq!(on.serve_facilitator, None, "a NAT'd node serves none");
        let both = direct_links(true, 4242, &[canonical]);
        assert!(both.proposes());
        assert_eq!(both.serve_facilitator, Some(4242), "serving is unchanged");
    }
}
