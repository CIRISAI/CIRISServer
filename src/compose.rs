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

/// The most a whole stop may take, from the signal to "node stopped"
/// (CIRISServer#1085). Each step gets the smaller of [`STOP_STEP_BUDGET`] and
/// what is left of this, so the steps cannot add up past it: the worst case
/// is the read API's drain ([`DRAIN_BUDGET`] and half a second to cut what is
/// still inside), the mesh ([`crate::mesh_runtime::SHUTDOWN_DEADLINE`]) and
/// the node's own loops, all inside these 25 s. A container or service
/// manager is told to give a node 30 s or more (`README.md`), so a stop that
/// runs to its worst case still ends before the kill. A normal stop takes
/// the drain (milliseconds unless a stream is open), the mesh step (edge
/// 47.6.3: about 5 s, a task of edge's is aborted at the deadline) and well
/// under a second for the rest.
pub const STOP_BUDGET: std::time::Duration = std::time::Duration::from_secs(25);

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
async fn stop_step<T>(
    name: &'static str,
    stop_by: std::time::Instant,
    fut: impl std::future::Future<Output = T>,
) -> Option<T> {
    let t0 = std::time::Instant::now();
    // The step's own budget, or what is left of the whole stop's (#1085).
    let budget = STOP_STEP_BUDGET.min(stop_by.saturating_duration_since(t0));
    match tokio::time::timeout(budget, fut).await {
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
                budget_ms = budget.as_millis() as u64,
                "teardown step did NOT finish within its budget: {name} — proceeding without \
                 it; the process will exit and the runtime takes the straggler with it. This \
                 step is the reason a stop of this node used to hang until SIGKILL \
                 (history: CIRISServer#568)"
            );
            None
        }
    }
}

/// The `--listen` serve flag (0.6: until `config set` is ported).
static LISTEN_OVERRIDE: std::sync::OnceLock<std::net::SocketAddr> = std::sync::OnceLock::new();

/// Set the `--listen` override for this process (first call wins).
pub fn set_listen_override(addr: std::net::SocketAddr) {
    let _ = LISTEN_OVERRIDE.set(addr);
}

/// The `--bootstrap` serve flag (0.6 rev 5): when set, it IS the dial set
/// (the baked canonical hints and `net.bootstrap_peers` are not added), so a
/// harness on loopback never dials a public peer. Empty = dial no one.
static BOOTSTRAP_OVERRIDE: std::sync::OnceLock<Vec<std::net::SocketAddr>> =
    std::sync::OnceLock::new();

/// Set the `--bootstrap` override for this process (first call wins).
pub fn set_bootstrap_override(peers: Vec<std::net::SocketAddr>) {
    let _ = BOOTSTRAP_OVERRIDE.set(peers);
}

/// Whether this node was told its whole dial set (`--bootstrap`): a mesh of its
/// own, which asks nothing of the network around it by itself.
#[must_use]
pub(crate) fn bootstrap_is_overridden() -> bool {
    BOOTSTRAP_OVERRIDE.get().is_some()
}

pub async fn serve_with_adapter(cfg: ServerConfig, adapter: Arc<dyn Adapter>) -> Result<()> {
    // A folded brain's proxy prefixes must sit under no route the node serves
    // itself (CIRISServer#917): checked before anything is opened, so a
    // collision is a named boot error, never a route that silently answers
    // instead of the brain.
    crate::brain_fold::check_prefixes(&adapter.proxy_prefixes()).map_err(|e| anyhow::anyhow!(e))?;
    // A brain in this process ([`crate::adapter::LocalBrain`]) is asked what a
    // brain at an address is asked. One or the other: with both, two brains
    // would answer for one agent.
    let local_brain = adapter.local_brain();
    if local_brain.is_some() && adapter.brain_upstream().is_some() {
        anyhow::bail!(
            "brain fold refused: the adapter names a brain in this process and a brain at an \
             address; a serve has one brain or none"
        );
    }
    // A node its owner's roster released wipes itself here, before any key is
    // opened, and boots as a new node (crate::device_release).
    crate::device_release::wipe_if_released(&cfg)?;
    cfg.ensure_dirs()?;
    // Before ANY key is opened by this crate, edge or persist: a home whose keys
    // are software-tier must not meet a newly loadable TPM plugin (#783).
    crate::key_tier::apply_apple_store_defaults();
    crate::key_tier::pin_process_tier(&cfg.home);
    crate::key_tier::name_sealed_root_dir(&cfg.data_dir);
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        substrate = crate::substrate_line(),
        "ciris-server starting"
    );
    // A test-anchor build's key-open delay says it is set (#1090; nothing in a release build).
    crate::owner_signer_capsule::note_test_hooks();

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
    // ── PRIOR MESH (0.6 first run, FSD/SERVER_0_6_SETUP_API.md §3) ───────────
    // BEFORE persist opens the store: a 0.5 home's data/ (an edition-1 store,
    // which persist v62 would delete at open) is MOVED to
    // <home>/archive/mesh-v1-<YYYYMMDD>/. Never while an earlier serve of this
    // home is still running; never a 0.6 store; never identity/.
    if crate::serve_marker::previous_still_running(&previous_serve) {
        tracing::warn!("prior mesh: an earlier serve of this home is still running; no archive check");
    } else {
        match crate::prior_mesh::archive_earlier_mesh(&cfg.home, &cfg.data_dir, chrono::Utc::now()).await? {
            crate::prior_mesh::ArchiveOutcome::NotTouched(why) => {
                tracing::warn!(why = %why, "prior mesh: the store was not archived");
            }
            crate::prior_mesh::ArchiveOutcome::Nothing
            | crate::prior_mesh::ArchiveOutcome::Archived(_) => {}
        }
    }
    crate::prior_mesh::spawn_sweeper(cfg.home.clone());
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
    let mut pqc: Arc<dyn PqcSigner> = federation_pqc_signer(&cfg)?;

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
    // 0.6 rev 21 (CIRISServer#917): restored for the fold. The agent opens
    // `ciris_server.Engine(...)` before `serve_with_python_adapter`; the node
    // serves on that same process singleton (one pool, one sweeper). With no
    // engine open the node builds its own, as the binary does.
    #[cfg(feature = "python")]
    let embedded_engine: Option<Arc<Engine>> = ciris_persist::ffi::pyo3::current_rust_engine()
        .context("share the in-process persist Engine (ciris_server.Engine) with the node")?;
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
        None => {
            let (e, half) = open_home_engine(&cfg, &signer, pqc).await?;
            pqc = half;
            e
        }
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
    // 0.6.5 (#938): the probe reads the v62 composite signer (persist removed
    // `Engine::sign_hybrid`). A mismatch is LOGGED as an error, not yet a boot
    // refusal: the 0.6 split-home and embedded-fold paths have not run this
    // gate, and a wrong refusal would take a node down. Enforce once the
    // canonical and the agent fold log it passing.
    {
        let compose_ed = signer
            .public_key()
            .await
            .context("read the compose federation signer's Ed25519 public key (CIRISServer#380)")?;
        let compose_pqc = pqc
            .public_key()
            .await
            .context("read the compose federation PQC public key (CIRISServer#380)")?;
        match engine.composite_signer("identity gate") {
            Ok(es) => {
                let engine_ed = {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD
                        .decode(es.public_key_b64())
                        .context("decode the engine signer's Ed25519 public key (CIRISServer#380)")?
                };
                let engine_pqc = match es.pqc_signer() {
                    Some(p) => p.public_key().await.ok(),
                    None => None,
                };
                let seed_path = cfg.seed_path();
                let pqc_seed_path = cfg.identity_dir.join("ml_dsa_65.seed");
                let facts = crate::identity_gate::IdentityFacts {
                    engine_ed: &engine_ed[..],
                    compose_ed: &compose_ed[..],
                    engine_pqc: engine_pqc.as_deref(),
                    compose_pqc: &compose_pqc[..],
                    key_id: &cfg.key_id,
                    seed_path: &seed_path,
                    pqc_seed_path: &pqc_seed_path,
                };
                match crate::identity_gate::check(&facts) {
                    Ok(()) => tracing::info!(key_id = %cfg.key_id, embedded,
                        "identity gate: the engine and this process sign as one hybrid identity"),
                    Err(e) => tracing::error!(key_id = %cfg.key_id, embedded,
                        "identity gate FAILED (logged, not yet a boot refusal in 0.6): {e:#}"),
                }
            }
            Err(e) => tracing::error!(key_id = %cfg.key_id, error = %e, "identity gate: the engine has no composite signer"),
        }
    }

    // ── The ADAPTER SEAM's shared-core handle (mirror of the agent adapter's
    //    `runtime`). Built ONCE the Engine exists; captured by clone into both
    //    the read-API router closure (adapter.routers) and the lifecycle task. ─
    // The adapters this node runs, and the door to them. It reads nothing until
    // it is asked, so it can stand before the node has a key of its own.
    let units = crate::units::NodeDoor::open(Arc::clone(&engine), &cfg.data_dir)?;
    let adapter_ctx = AdapterContext {
        engine: Arc::clone(&engine),
        key_id: cfg.key_id.clone(),
        cfg: cfg.clone(),
        units: units.clone(),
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
    // A serve with a brain in its process runs an AGENT on this home: the
    // configured key is the agent's, as it is when the Python agent registers
    // its engine key before it starts the node. The node then takes a key of
    // its own below (`resolve_node_identity`). Without this a NEW home would
    // be born a plain node, the brain would sign as the node, and the loop
    // that keeps an agent's records in step with its other places would
    // never run.
    let configured_as = if local_brain.is_some() {
        crate::gone::persist::federation::types::identity_type::AGENT
    } else {
        configured_key_identity_type()
    };
    register_self_key_as(&engine, &cfg, configured_as).await?;
    // CIRISServer#1092: the ends of the owner's bindings a reset signed are put
    // in the (cleared) store, and left out of the owner reading, before
    // anything below reads who owns this node.
    crate::owner_binding_ends::apply_at_start(&engine, &cfg.home).await;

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
    // 0.6 rev 18: no MLS on day one (standing ruling). Room keys are edge's
    // room-key store (RoomsWire, installed grants); `mls_state` is retired.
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
        match resolve_user_signer_for_own_work(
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

    // 0.6 rev 16: the 0.5 owner one-shots are not run at boot. Each began with
    // `admission::owner_of` (Unsupported on persist 62) and, past it, reached a
    // rev1 `todo!` inside this serve: `migrate_consent_to_owner` (0.5 consent
    // grants; `peer::emit_grant_row`/`emit_grant_supersedes` are stubs),
    // `heal_owner_key_record` (the 0.5 registration-record rebind of #606; a
    // persist 62 `key:record` is self-signed and binds its subject by
    // construction) and `accept_roots_as_owner` (the 0.5 `delegates_to(owner →
    // root)`; persist 62 roots through the genesis bundle). Obsolete on 62; a
    // claimed node's restart reaches none of them
    // (`tests/claimed_node_restarts.rs`). That the owner owns the split home's
    // agent is stated by its own loop, below (`agent_state`).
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
    // 0.6 rev 16: the owner's root acceptance is not written here (see above).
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
    // 0.7.5: the trust root's later versions ship in the release. A node on
    // version 1 offers its own store version 2 here, before the posture is
    // read; a node on another lineage, or one that already holds it, is left
    // as it is, and a refusal never stops the start (`trust_root_shipped`).
    crate::trust_root_shipped::offer(&engine).await;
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
    // 0.6: its one consumer (the content_class flag, `safety`) was deleted in
    // rev 1, and its registration went through the v39 KeyRecord admission
    // (`register_attested_federation_key`). Neither minted nor registered.
    tracing::info!("0.6: substrate_persist key not ported (no consumer; v39 KeyRecord admission)");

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
    // A process started to capture has the NODE author the switch for itself.
    crate::graph_config::author_capture_from_setting(&engine).await;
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
    let mut serve_nodes: Vec<std::net::SocketAddr> = Vec::new();
    match LISTEN_OVERRIDE
        .get()
        .copied()
        .map_or_else(|| initial_config.listen_addr.parse::<std::net::SocketAddr>(), Ok)
    {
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
    if let Some(peers) = BOOTSTRAP_OVERRIDE.get() {
        tracing::info!(total = peers.len(), "bootstrap dial set = the --bootstrap override (no canonical hints)");
        cfg.bootstrap_peers = peers.clone();
    } else {
        // 0.7.5 (owner, 2026-12-20: "make sure any of the 3 canonicals is
        // tried", "ideally it should randomly pick", "then fall back to
        // another"). The list keeps its order: the serve nodes in an order
        // drawn at this start, then the operator's peers. It was sorted by
        // address until 0.7.5, which made the lowest IPv4 address every
        // node's first peer and direct-link helper.
        let mut peers = canonical_bootstrap_addrs(&engine, &this_node).await;
        let n_canonical = peers.len();
        serve_nodes.clone_from(&peers);
        for a in crate::config::parse_bootstrap_peers(initial_config.bootstrap_peers.iter().cloned()) {
            if !peers.contains(&a) {
                peers.push(a);
            }
        }
        // The first IPv4 peer is the direct-link helper (`direct_settings`).
        // One that does not answer is passed over for the next that does.
        let peers = reachable_first(peers, FIRST_PEER_ANSWERS_WITHIN).await;
        tracing::info!(
            canonical_hints = n_canonical,
            total = peers.len(),
            first = ?peers.first(),
            "bootstrap dial set resolved (every serve node of the trust root held, in an order drawn at this \
             start, a reachable one first; then net.bootstrap_peers)"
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
                // CIRISServer#992: mend a node the old first-run sign-in left
                // with an account of its own holding the owner's sign-in.
                crate::auth::pending_owner::repair_preclaim_account(&engine).await;
                // The owner's acceptance of each root in force, where a claim made
                // before the persist 62 write existed left none.
                crate::mesh_genesis::accept_roots_as_owner_here(&engine).await;
                // From here on a late wake of the process, the runtime or the
                // store leaves a line.
                crate::stall_probe::start(&engine);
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
        None => self_key_record_json_not_ported(),
    };
    let self_key_record_json = minted_self_record;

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
    // 0.6: the allegiance carry fetches rows from the baked canonicals over
    // HTTP and adopts the v39 shapes; rev 2 dials no peer. Not run at boot.
    tracing::info!("0.6: allegiance carry from canonicals not ported (no outbound dial)");
    let config_notify = Arc::new(tokio::sync::Notify::new());

    // ── The mesh (0.6 rev 5, edge 47) ─────────────────────────────────────────
    // The node's key record is held (register_self_key above); mesh_runtime
    // puts its route row (persist publish_bind) and starts edge's Mesh. A start
    // edge refuses is logged by token and the node serves on without a mesh.
    crate::compose_status::phase("mesh_start");
    let rooms_inbox = crate::rooms::Inbox::new();
    // The nodes that carry and hold this node's sealed envelopes (CC 5.4.6):
    // the canonical group by default (the baked seats), plus any the operator
    // names in CIRIS_MAIL_FORWARDERS (comma-separated key ids; the harness,
    // and a deployment with its own trusted relay).
    {
        let mut fw: Vec<String> = match engine.canonical_bootstrap_hints().await {
            Ok(h) => h.into_iter().map(|(k, _)| k).collect(),
            Err(e) => {
                tracing::warn!(error = %e, "mail forwarders: the canonical seats could not be read");
                Vec::new()
            }
        };
        if let Ok(v) = std::env::var("CIRIS_MAIL_FORWARDERS") {
            fw.extend(v.split(',').map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned));
        }
        fw.sort();
        fw.dedup();
        tracing::info!(forwarders = fw.len(), "mail forwarders named (the canonical group and CIRIS_MAIL_FORWARDERS)");
        rooms_inbox.set_forwarders(fw);
    }
    // The mesh is the NODE on the wire: on a split home (an agent's key
    // configured, a node key minted beside it) its route, its Hello and
    // its sessions are the node key's, signed by the node's pen. With the
    // actor's key the route was the agent's occurrence, which no other
    // node resolves at the node's destination: the canonical closed every
    // link (`mesh_peer_no_route_after_hello`, CIRISServer#947).
    let mesh_key = crate::node_key::wire_identity()
        .map(str::to_owned)
        .unwrap_or_else(|| cfg.key_id.clone());
    let mesh_engine = match crate::node_key::node_engine(&engine) {
        Ok(e) => Arc::new(e),
        Err(e) => {
            tracing::error!(error = %e, "mesh: the node-signed engine could not be built; the mesh starts on this engine");
            Arc::clone(&engine)
        }
    };
    if mesh_key != cfg.key_id {
        tracing::info!(node_key_id = %mesh_key, actor_key_id = %cfg.key_id,
            "mesh: runs as the node key (split home); the actor key stays the brain's");
    }
    let mesh = {
        // The first-run choices (GET/POST /v1/setup/options), kept in the home.
        let setup_choices = crate::setup_options::load(&cfg.home);
        let owner = crate::auth::ownership::node_owner(&engine, &mesh_key).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "mesh: owner binding read failed; starting as unowned");
            None
        });
        let owned = owner.is_some();
        // Whoever installs a server reads once per start that it asks for a
        // port, and how to say no: nobody was asked (0.7.7).
        if initial_config.port_mapping.is_none() && crate::host_kind::is_server_install() && !bootstrap_is_overridden() {
            tracing::info!(
                "This server asks your router to open a port, so that other nodes reach it directly. To switch \
                 that off: ciris-server config set {} false, with the --home it runs on; it holds from the next start",
                crate::config_reconcile::KEY_PORT_MAPPING
            );
        }
        let start = crate::mesh_runtime::MeshStart {
            identity_dir: cfg.identity_dir.clone(),
            data_dir: cfg.data_dir.clone(),
            key_id: mesh_key.clone(),
            listen: Some(cfg.listen_addr),
            bootstrap: cfg
                .bootstrap_peers
                .iter()
                .copied()
                .filter(|a| *a != cfg.listen_addr)
                .collect(),
            ws: crate::mesh_runtime::WebSocketMesh {
                // A port somebody else holds is left out: the mesh starts
                // without this listener, rather than not at all.
                listen: crate::config::ws_listen(
                    initial_config.listen_ws.as_deref(),
                    cfg.listen_addr,
                    crate::host_kind::is_server_install(),
                )
                .into_iter()
                .filter(|a| match std::net::TcpListener::bind(a) {
                    Ok(_) => true,
                    Err(e) => {
                        tracing::warn!(addr = %a, error = %e, "mesh: no WebSocket listener there; the port is taken or not ours");
                        false
                    }
                })
                .collect(),
                bootstrap: crate::config::parse_bootstrap_ws(initial_config.bootstrap_ws.iter().cloned()),
            },
            serve_nodes: serve_nodes.clone(),
            // Every node takes a dial by its code. A private one is not listed
            // and tells nobody whose it is; its owner's code is the one way to it
            // (CC 5.4.6). Until 0.7.10 it answered no dial, and the code led
            // nowhere. An anonymous one answers none.
            announced: setup_choices.map_or(true, |c| !c.anonymous),
            owned,
            mail_host: Some(Arc::clone(&rooms_inbox) as Arc<dyn ciris_edge::mesh::wire::mailbox::MailHost>),
            call_ports: None,
            choices: setup_choices.map(|c| (c, crate::setup_options::NodeClass::of_host())),
            // 0.6 rev 20: an RNode LoRa radio when `net.radio.*` asks for one.
            interfaces: crate::radio::interface(&initial_config).into_iter().collect(),
            // 0.6.5 (#944/#926): a server or home node is a Reticulum
            // transport node unless its owner set `transport.node` off, as
            // in 0.5; a phone never is.
            transport: initial_config.transport_node
                && !crate::setup_options::NodeClass::of_host().is_phone(),
            // The owner's answer to "open a port on my router" (unset: never
            // asked, off). Read at start: edge 47.x has no runtime switch.
            port_mapping: crate::self_network::mapping_on(
                initial_config.port_mapping,
                crate::host_kind::is_server_install(),
                bootstrap_is_overridden(),
            ),
        };
        match crate::mesh_runtime::MeshRuntime::start(Arc::clone(&mesh_engine), start).await {
            Ok(m) => {
                // 0.6 rev 20: the lifecycle and load seams (EDGE-47.0.1).
                if let Some(rt) = &m {
                    crate::edge_hooks::register_mesh(rt);
                    // 0.7.12: a node that holds the keys of push services wakes phones.
                    crate::wake::start(&cfg.home, Arc::clone(&mesh_engine), Arc::clone(rt));
                }
                // 0.6 rev 21: the host's load, sampled once a second on its own
                // OS thread into `edge_hooks::report_pressure` (0.5's
                // capacity_monitor). Once per process; CIRIS_CAPACITY_MONITOR=0
                // turns it off.
                crate::capacity_monitor::start();
                m
            }
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "mesh: host-side start step failed; the node runs without a mesh");
                None
            }
        }
    };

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
    // ROOMS AND CHAT (0.6 rev 6): persist's producers, edge's room keys and
    // mailbox (the inbox was handed to the mesh at its start).
    // Rooms speak as the node too (the in-room owner binding of THIS node,
    // the holder a withdrawal cuts): the same node-signed engine as the mesh.
    let rooms_host = crate::rooms::RoomsHost::new(
        Arc::clone(&mesh_engine),
        cfg.data_dir.clone(),
        mesh.clone(),
        Arc::clone(&rooms_inbox),
    );
    // Where a node that was added to a person keeps its public owner binding
    // until its owner announces it (`POST /v1/federation/announce`).
    let rooms_for_announce = rooms_host.clone();
    // THE DEVICE KEYS THIS NODE KEEPS (persist 63.1): told at every start,
    // with or without an AI (this path serves both), before the room mail
    // loop handles a withdrawal. A node with no person's device tells the
    // empty set; untold, persist keeps every withdrawn copy of an author.
    // A split home's node engine shares the set with the home's own engine
    // (persist 63.1). A withdrawal that arrived on the mesh before this
    // waited, and the sweep this call runs carries it out.
    rooms_host.report_device_keys().await;
    // THE ROOM MAIL LOOP (0.6 rev 11): the binding flows, invitation answers
    // and carried rows advance from the mailbox with no route read. Only with
    // a mesh (no mesh, no mail); stopped after the read API drains.
    let (room_mail_sd_tx, room_mail_sd_rx) = watch::channel(false);
    // 0.7.2: this device's seats in the rooms' MLS groups, told to edge at
    // once and on every roster change: without them nobody can let this
    // device into a call.
    let group_seats_join = mesh.as_ref().map(|_| rooms_host.spawn_group_seats(room_mail_sd_rx.clone()));
    let room_mail_join = mesh.as_ref().map(|_| {
        crate::room_mail::spawn(
            rooms_host.clone(),
            crate::room_mail::PenSource::OwnedNode {
                node_key: mesh_key.clone(),
                seed_dir: crate::user_seed_dir(&cfg),
            },
            room_mail_sd_rx,
        )
    });
    // ADD A DEVICE (0.6 rev 19): the join and seat handlers and the pairing
    // events, on the running mesh (none without one).
    let add_device_rooms = rooms_host.clone();
    let withdrawal_sweep_rooms = rooms_host.clone();
    let removal_rooms = rooms_host.clone();
    let agent_state_rooms = rooms_host.clone();
    let add_device_host = match mesh.as_ref() {
        Some(m) => crate::add_device::AddDevice::install(rooms_host.clone(), Arc::clone(m)).await,
        None => None,
    };
    let chat_router = crate::contacts_chat::router(
        Arc::clone(&engine),
        Arc::clone(&chat_node_signer),
        crate::user_seed_dir(&cfg),
        rooms_host,
    );
    // CIRISServer#1074: the build registry's one record of build arrivals
    // (under the node's home), shared by its routes and the loop that pulls
    // the build blobs a serve node lacks (spawned below, supervised).
    let registry_arrivals =
        crate::registry_legacy::Arrivals::open(Some(&cfg.data_dir), crate::registry_legacy::wall_clock());
    // CIRISServer#1091: the node's check of its own files against its
    // registered build, shown on verify-status (spawned below, supervised).
    let self_check = crate::self_manifest::SelfCheck::for_this_build(Arc::clone(&engine));
    units.built_as(Arc::clone(&self_check));
    let read = {
        // 0.6 rev 16: sessions survive a restart (sealed session store).
        crate::auth::session::load_persistent_sessions(&engine, &cfg.data_dir).await;
        let router: axum::Router = {
                // 0.6 rev1: persist v62 has no `HybridPolicy`; the routers keep the
                // placeholder until their auth is ported.
                let strict = crate::gone::persist::prelude::HybridPolicy::default();
                // Capture the adapter + its shared-core handle for the move
                // closure (the seam: fold the adapter's routers in below).
                let adapter = Arc::clone(&adapter);
                let adapter_ctx = adapter_ctx.clone();
                // The way to this serve's brain, when it has one: the address of
                // a brain that listens for itself, or the router of a brain in
                // this process. Built once; health, the data routes, the memory
                // writes and the fallback below all ask the same one.
                let brain_door: Option<crate::proxy::BrainDoor> = match (&local_brain, adapter.brain_upstream()) {
                    (Some(b), _) => Some(crate::proxy::BrainDoor::here(b.router(&adapter_ctx))),
                    (None, Some(up)) => Some(crate::proxy::BrainDoor::upstream(&up)),
                    (None, None) => None,
                };
                // The accord peer base URLs the halt replicates to. Never back to
                // self.
                let accord_peers: Vec<String> = cfg
                    .bootstrap_peers
                    .iter()
                    .filter(|a| **a != cfg.listen_addr)
                    .map(|a| format!("http://{a}"))
                    .collect();
                crate::compose_status::mark("provision_built");
                let r = identity_router(identity_json)
                    // The mesh's status (0.6 rev 5): links, and each peer's route
                    // read in force.
                    .merge(crate::mesh_runtime::router(Arc::clone(&engine)))
                    // Server health — the node's OWN liveness (/health, /v1/health,
                    // /v1/system/health). Mandatory base; the agent enriches the
                    // /v1/system/health endpoint with optional cognitive health.
                    .merge(match local_brain.clone() {
                        Some(b) => crate::health::router_with_local_brain(b),
                        None => crate::health::router_with_brain(adapter.brain_upstream()),
                    })
                    // The wire vocabularies, so no picker hardcodes a member
                    // (CIRISPersist#625). Ungated: public value sets, not node state.
                    .merge(crate::vocabulary_surface::router())
                    // The build registry (0.7.0): a pipeline registers build,
                    // file-tree and approval rows; anyone reads them back with
                    // Verify's verdict. Public: the row's signature and the
                    // pipeline's grant are the authority. On every node, with
                    // no switch (CIRISServer#1046).
                    .merge(crate::registry_builds::router_in(engine.clone(), Arc::clone(&registry_arrivals)))
                    // Device integrity (Play Integrity, App Attest) the registry
                    // served to field CIRISVerify: only where its platform
                    // credentials are configured (#1046).
                    .merge(crate::registry_integrity::router_if_configured(&cfg.data_dir))
                    // The pipeline-grant ceremony's drafting (0.7.0): loopback
                    // only (seat-drafts also to the owner's session), on every
                    // node: the ceremony no longer waits on the build
                    // registry's switch (CIRISServer#1046, #1051).
                    .merge(crate::ceremony_pipeline::router(engine.clone()))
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
                        Arc::clone(&self_check),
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
                    // FIRST-RUN CHOICES (0.6, FSD/SERVER_0_6_SETUP_API.md):
                    // GET/POST /v1/setup/options. Self-gated: open (GET) or
                    // loopback (POST) before the claim, owner session after.
                    .merge(crate::setup_options::router(
                        crate::setup_options::SetupOptionsState {
                            engine: Arc::clone(&engine),
                            node_key_id: node_code.key_id.clone(),
                            home: cfg.home.clone(),
                            class: None,
                            tier: None,
                        },
                    ))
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
                            rooms_for_announce,
                        )
                        .layer(axum::middleware::from_fn_with_state(
                            Arc::clone(&engine),
                            crate::auth::loopback::require_loopback_or_owner_read,
                        )),
                    )
                    // ADD A DEVICE (0.6 rev 19, FSD/SERVER_0_6_REV19_ADD_DEVICE.md):
                    // the new device's loopback first-run routes and the owner's
                    // session routes, over edge 47's held join request.
                    .merge(crate::add_device::router(
                        Arc::clone(&engine),
                        crate::user_seed_dir(&cfg),
                        add_device_rooms.clone(),
                        add_device_host.clone(),
                    ))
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
                        .layer(axum::middleware::from_fn_with_state(
                            Arc::clone(&engine),
                            crate::auth::loopback::require_loopback_or_owner_read,
                        )),
                    )
                    // The portable software keyset of 0.5 was bound as a 0.5
                    // occurrence row persist refuses; its code left Verify 24.
                    .merge(crate::not_in_0_6::router(
                        &[
                            ("/v1/self/occurrence/portable", "post"),
                            ("/v1/self/associate", "post"),
                        ],
                        "self.portable_occurrence_awaits_persist",
                        "Adding a portable key to your identity isn't available yet.",
                    ))
                    // sessions/tokens: login / logout / me / refresh / owner-hint
                    .merge(crate::auth::session::router(Arc::clone(&engine)))
                    .merge(crate::auth::owner_login::router(Arc::clone(&engine)))
                    .merge(crate::auth::remember::router(Arc::clone(&engine)))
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
                    // 0.6: delegation (another person's device, or an agent acting
                    // for the owner) waits on CIRISPersist#1296; the 0.5 device grant
                    // wrote its edge through the retired attestation path. The
                    // routes answer one named refusal instead of a store error.
                    .merge(crate::not_in_0_6::router(
                        &[
                            ("/v1/auth/device/code", "post"),
                            ("/v1/auth/device/delegate", "post"),
                            ("/v1/auth/device/claim", "post"),
                            ("/v1/auth/device/approve", "post"),
                            ("/v1/auth/device/deny", "post"),
                            ("/v1/auth/device/token", "post"),
                            ("/v1/auth/device/grants", "get"),
                            ("/v1/auth/device/revoke", "post"),
                        ],
                        "auth.delegation_unavailable",
                        "Acting on someone's behalf is not available on this device yet.",
                    ))
                    // 0.6: the 0.5 local attestation and consent writes have no
                    // form on persist 62 (attestation_upsert_local is retired).
                    .merge(crate::not_in_0_6::router(
                        &[("/v1/auth/attestation", "post"), ("/v1/auth/consent", "post")],
                        "auth.attestation_unavailable",
                        "This kind of statement can't be recorded on this device yet.",
                    ))
                    // 0.6: doors a 0.5 client still knows that are not in the 0.6.0
                    // cut. Each answers by name so the app hides the door.
                    .merge(crate::not_in_0_6::router(
                        &[
                            ("/v1/families", "get"),
                            ("/v1/families", "post"),
                            ("/v1/families/{id}", "get"),
                            ("/v1/families/{id}/invites", "get"),
                            ("/v1/families/{id}/invites", "post"),
                        ],
                        "families.not_in_0_6",
                        "Households aren't available on this device yet.",
                    ))
                    .merge(crate::not_in_0_6::router(
                        &[("/v1/self/decisions", "get"), ("/v1/self/decisions/{id}/answer", "post")],
                        "self.decisions_not_in_0_6",
                        "There is no single list of things waiting for you. Each room shows its own.",
                    ))
                    .merge(crate::not_in_0_6::router(
                        &[("/v1/communities/{id}/invites/{proposal_id}", "delete")],
                        "community.invite_withdraw_not_in_0_6",
                        "A sent invitation can't be taken back on this device yet. It ends on its own.",
                    ))
                    .merge(crate::not_in_0_6::router(
                        &[
                            ("/v1/communities/{id}/changes/assemble", "post"),
                            ("/v1/communities/{id}/changes/cosign", "post"),
                        ],
                        "community.changes_not_in_0_6",
                        "Room changes of this kind aren't available on this device yet.",
                    ))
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
                    // The accord's holder-device probe and the canonical-server
                    // lists. LOOPBACK-only, like the other setup routers.
                    .merge(
                        crate::accord_provision::router(Arc::clone(&engine)).layer(
                            axum::middleware::from_fn(crate::auth::loopback::require_loopback),
                        ),
                    )
                    // A later trust root through the node (0.7.7, CIRISServer#1052):
                    // proposals by the owner or on the node's own machine; the
                    // pending list, the voice drafts and the voices open, as the
                    // accord row door is. Nothing here sends a successor to a peer.
                    .merge(crate::accord_canonical::router(Arc::clone(&engine), Some(cfg.home.clone())))
                    // FEDERATION PEERS (agent-compat Network card): GET
                    // /v1/federation/peers + GET /v1/federation/peers/{key_id}
                    // — projects the federation_directory `federation_keys`
                    // rows onto the client's LocalPeerState wire contract so
                    // the desktop/mobile Network card works in server mode (the
                    // data was there; the route was missing → 404). Read-only,
                    // unauthenticated like the other directory read surfaces;
                    // excludes the node's own self key.
                    .merge(crate::federation_peers::router(Arc::clone(&engine)))
                    // GET /v1/federation/identity + /v1/federation/metrics (0.6 rev 22):
                    // the client's identity card and network panels, 0.5's shape.
                    .merge(crate::federation_surface::router(Arc::clone(&engine)))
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
                    // 0.6 rev 17: the drive, notes and files routes are the
                    // rooms' (`crate::communities`); this is the render policy.
                    .merge(crate::drive::router())
                    // THE AGENT'S TRACES (FSD/SERVER_0_6_TRACES_LOCAL.md): the
                    // owner reads the trace rows its agent signed and their
                    // blobs, owner session only.
                    .merge(crate::traces::routes::router(Arc::clone(&engine)))
                    // HOUSEHOLDS (CIRISServer#627, FSD/ROSTER_AND_DRIVE_CRUD.md §3):
                    // create / list / read / add / remove / leave / role /
                    // dissolve, and envelope → cosign → assemble for a quorum
                    // family. Owner-gated; every row signed by the owner's fed-ID.
                    // 0.6: households (/v1/families) are the 0.5 family shape persist
                    // 62 retired (put_family, add_member, ...); not mounted. Rooms are
                    // the 0.6 group (/v1/communities, /v1/chat).
                    // THE OWNER'S DEVICES (FSD §2): release a node, relabel a key.
                    .merge(crate::self_devices::router_with(
                        Arc::clone(&engine),
                        crate::user_seed_dir(&cfg),
                        Some(removal_rooms),
                    ))
                    // WHICH DEVICE IS ANSWERING (CC 3.1.3.1, FSD/SESSION_CLAIMS.md):
                    // `GET /v1/self/sessions` — every exchange of the person's a
                    // device holds, and which one, for "answering on <device>".
                    .merge(crate::session_claims::router(Arc::clone(&engine)))
                    // 0.6 rev 20: not mounted in 0.6 (0.5 modules deleted): the agent-compat
                    // `/v1/federation/{identity,metrics,content,events}` surface (the
                    // agent reads `GET /v1/self/identity` and `/v1/health` instead;
                    // pending the client's answer, FSD/SERVER_0_6_REV20_SERVER_ONLY.md),
                    // the QA call routes, the trace receipt door, the HTTP trace
                    // ingest. (The memory read surface is back in rev 21, below.)
                    // `GET /v1/node/state` is `operator_surface`, mounted below.
                    // GET /v1/node/telemetry/logs (rev 21; was /v1/telemetry/logs, a brain prefix) — the node's own logs for the client
                    // Logs screen (tails <home>/logs/ciris-server.log*). Read-only.
                    .merge(crate::telemetry_logs::router(
                        Arc::clone(&engine),
                        cfg.home.join("logs"),
                    ))
                    // GET /v1/node/telemetry/otlp/metrics — edge 47's mesh and call
                    // counters as OTLP JSON, operator-gated like the logs (the
                    // client's call "?" panel reads them here; 0.6 rev 20).
                    .merge(crate::telemetry_otlp::router(Arc::clone(&engine)))
                    // GET /v1/node/state — the operator's "how is this node"
                    // read over 0.6's planes (0.6 rev 20, `operator_surface`).
                    .merge(crate::operator_surface::router(
                        Arc::clone(&engine),
                        cfg.home.clone(),
                        Some(add_device_rooms.clone()),
                    ))
                    // Data page: owner-gated data wipe (reset-account = data-only;
                    // wipe-signing-key = data+keys) + GET /v1/my-data/lens-identifier.
                    .merge(crate::system_data::router(Arc::clone(&engine), cfg.clone(), brain_door.is_some(), Some(add_device_rooms.clone())))
                    // The adapters this node runs, for the owner: what there
                    // is, what is set for each, and a call of their own.
                    .merge(crate::units::router(Arc::clone(&units)))
                    // Code from outside, which the agent runs: what the owner
                    // lets in, and the logs they trust to have registered it.
                    .merge(crate::units::admissions(
                        Arc::clone(&engine),
                        &cfg.identity_dir,
                        crate::user_seed_dir(&cfg),
                    ))
                    // Memory READS (0.6 rev 21, CIRISServer#916): GET on the node
                    // over persist 62's graph reads; writes go to the folded
                    // brain (its upstream, CIRISServer#917, or its router in
                    // this process), or are refused.
                    .merge(match (&brain_door, local_brain.is_some()) {
                        (Some(door), true) => crate::memory_api::router_with_brain_here(Arc::clone(&engine), door.clone()),
                        _ => crate::memory_api::router(Arc::clone(&engine), adapter.brain_upstream()),
                    });
                // ── ADAPTER SEAM (get_services_to_register) ──────────────────
                // Fold the downstream adapter's HTTP surface onto the SAME
                // read-API listener, AFTER all built-in routers. NoopAdapter
                // contributes none, so the default merged Router is unchanged.
                let mut r = r;
                let until_owned = crate::proxy::UntilOwned::new(Arc::clone(&engine), cfg.read_api_addr());
                for ar in adapter.routers(&adapter_ctx) {
                    r = r.merge(ar.layer(axum::middleware::from_fn_with_state(until_owned.clone(), crate::proxy::UntilOwned::layer)));
                }
                // THE BRAIN FALLBACK (0.7.4): a folded node passes every request
                // it does not serve itself to its brain: no route, or a route
                // without that method. The node's own routes match first, so
                // nothing of the node's is shadowed and no list of the brain's
                // routes is kept (`crate::proxy::brain_fallback`). The app then
                // reaches node and agent alike on the node's port.
                // A brain in this process is reached the same way: its router
                // stands where the proxy to an upstream stands, behind the same
                // gate (`crate::proxy::BrainDoor`).
                crate::proxy::set_forwards_agent(brain_door.is_some());
                crate::proxy::set_brain_in_process(local_brain.is_some());
                let r = match brain_door.clone() {
                    Some(door) => {
                        match adapter.brain_upstream() {
                            Some(up) => tracing::info!(upstream = %up, "read API: every route the node does not serve is passed to the brain"),
                            None => tracing::info!("read API: every route the node does not serve is passed to the brain in this process"),
                        }
                        let (a, b) = (door.clone(), door);
                        let (ga, gb) = (until_owned.clone(), until_owned.clone());
                        r.fallback(move |req: axum::extract::Request| a.clone().forward_once_owned(ga.clone(), req))
                            .method_not_allowed_fallback(move |req: axum::extract::Request| b.clone().forward_once_owned(gb.clone(), req))
                    }
                    None => r,
                };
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
                    // 0.7.7: a request that may have changed something is
                    // counted before its answer leaves, so no list read after
                    // it is answered from before it (`shared_read`). Here for
                    // every router: the lists show what the others change.
                    .layer(axum::middleware::from_fn(crate::shared_read::count_writes))
                    .layer(axum::middleware::from_fn(
                        crate::http_log::log_error_responses,
                    ))
                    // NO SILENT AUTHORITY (0.6 rev 20, CIRISServer#912): every
                    // response served under a `dgrant:` bearer carries the
                    // grant's characteristics in `X-CIRIS-Delegation`.
                    .layer(axum::middleware::from_fn(
                        crate::delegation_transparency::attach_delegation_header,
                    ));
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
                // 0.7.7: a small body is read before the route runs, or an answer
                // can be lost with the connection (`crate::request_body`).
                let r = r.layer(axum::middleware::from_fn(crate::request_body::layer));
                // 0.6 rev 16: no route panics (`crate::panic_refusal`).
                let r = r.layer(axum::middleware::from_fn(crate::panic_refusal::layer));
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
    // 0.6 rev 16: the released-device watch (`device_release`) is not started.
    // It read the 0.5 owner binding (`admission::owner_of`, Unsupported in
    // persist 62, CIRISPersist#329 every minute) and 0.5 `delegates_to`
    // attestations (`attestations_to_all`); on persist 62 no release it could
    // see is ever written. A 62 release watch (over `ask::seats`) is not built:
    // a released 0.6 device does not wipe itself yet. `wipe_if_released` at
    // boot stays (it reads a marker file, no substrate).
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
    // The node's own disk use against the space there is (CIRISServer#1025).
    crate::disk_watch::spawn(cfg.home.clone(), cfg.db_path(), Arc::clone(&engine), config_rx.clone(), config_sd_tx.subscribe());
    // The store's upkeep (persist 63.1 `maintain()`): every 15 minutes, once
    // when the disk reaches Low and hourly while it stays low.
    crate::store_maintenance::spawn(Arc::clone(&engine), config_sd_tx.subscribe());
    // The daily withdrawal sweep (persist 63.1), on every engine told the
    // device keys; it warns while withdrawals wait for them.
    {
        let rooms = withdrawal_sweep_rooms;
        let mut stop = config_sd_tx.subscribe();
        crate::workload::spawn_loop("withdrawal_sweep", async move {
            loop {
                tokio::select! {
                    () = tokio::time::sleep(std::time::Duration::from_secs(24 * 3600)) => rooms.withdrawal_sweep().await,
                    s = stop.changed() => if s.is_err() || *stop.borrow() { break },
                }
            }
        });
    }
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
    //    0.6 (CIRISServer#931): restored. The composer is whoever holds the
    //    traces and the subject's analyze grant; there is no canonical scorer.
    let _scorer = if caps.lens_store {
        let scorer_cfg = crate::scorer::ScorerConfig::from_resolved(&initial_config);
        tracing::info!(
            cadence_secs = scorer_cfg.cadence.as_secs(),
            window = scorer_cfg.window,
            sample_gate = scorer_cfg.sample_size_gate,
            target_n_eff = scorer_cfg.target_n_eff,
            "capacity scorer spawned (score→emit; capacity:sustained_coherence:v1; \
             knobs HOT from config:* scorer.*)"
        );
        Some(crate::scorer::spawn(Arc::clone(&engine), config_rx.clone()))
    } else {
        None
    };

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
    tracing::info!("0.6: self-room drive not ported");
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
                // 0.6 rev 16: the self-roster sweep (`execute_self_roster_due`) is
                // gone: persist 62 retired it (Unsupported, CIRISPersist#329 every
                // tick); a held roster change concludes on its answers
                // (`ask::seats::pending_of` reads them).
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
    // CIRISServer#1074: receipts for build blobs kept before persist 63.3.1,
    // and on a serve node the pull of every build blob it lacks. SUPERVISED:
    // an embedded restart must not leave a loop on the old engine.
    let (registry_blobs_sd_tx, registry_blobs_sd_rx) = watch::channel(false);
    let registry_blobs_join =
        crate::registry_blobs::spawn(Arc::clone(&engine), Arc::clone(&registry_arrivals), registry_blobs_sd_rx);
    // CIRISAgent#840: on a home that runs an agent, what it keeps is brought in
    // step with its other places, and what its owner has yet to state for it is
    // stated where their key opens here. SUPERVISED for the same reason.
    let (agent_state_sd_tx, agent_state_sd_rx) = watch::channel(false);
    let agent_state_join = (mesh_key != cfg.key_id).then(|| {
        let agent = crate::agent_state::AgentState::new(Arc::clone(&engine), mesh_key.clone(), mesh.clone());
        let owners_pen = crate::room_mail::PenSource::OwnedNode {
            node_key: mesh_key.clone(),
            seed_dir: crate::user_seed_dir(&cfg),
        };
        Arc::new(agent).spawn(owners_pen, agent_state_rooms, agent_state_sd_rx)
    });
    // CIRISServer#1091: the first check of the node's own files waits until
    // the start is done, and never holds it.
    let (self_manifest_sd_tx, self_manifest_sd_rx) = watch::channel(false);
    let self_manifest_join = crate::self_manifest::spawn(Arc::clone(&self_check), self_manifest_sd_rx);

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
    let stop_origin;
    tokio::select! {
        r = tokio::signal::ctrl_c() => {
            r.context("await ctrl_c")?;
            tracing::info!("SIGINT — stopping the node cleanly (releasing :4243)");
            stop_origin = crate::adapter::StopOrigin::Interrupt;
        }
        _ = crate::node_control::terminated() => {
            tracing::info!("SIGTERM — stopping the node cleanly (releasing :4243)");
            stopped_by_sigterm = true;
            stop_origin = crate::adapter::StopOrigin::Terminate;
        }
        _ = crate::node_control::shutdown_requested() => {
            tracing::info!("node shutdown requested (shutdown_node) — releasing :4243");
            stop_origin = crate::adapter::StopOrigin::Requested(
                crate::node_control::requested_by().unwrap_or("request_shutdown()"),
            );
        }
    }

    // A brain in this process is told BEFORE the node begins to stop, while
    // the read API answers, the mesh is up and the store is open: an agent is
    // told of a shutdown and heard, and that takes a model and a place to
    // speak. `Adapter::stop` comes too late for it (after the listener and the
    // mesh are gone, inside the stop's own budget). The wait is the brain's
    // own bound, and it is outside STOP_BUDGET, which times the node's stop.
    if let Some(brain) = &local_brain {
        ask_brain_before_stop(brain.as_ref(), stop_origin).await;
    }

    // The whole stop is timed from here and held to STOP_BUDGET (#1085).
    let stop_began = std::time::Instant::now();
    let stop_by = stop_began + STOP_BUDGET;
    // Long-lived responses (the ring SSE, call sockets) end on this, so the
    // drain below has nothing that never finishes (0.5.256).
    crate::node_control::begin_stopping();
    if let Some(read) = read {
        // Drains: every request already inside completes and its response is
        // written before the listener closes; the handle logs the count.
        read.shutdown().await;
    }
    // The room mail loop sends through the mesh: it stops first.
    let _ = room_mail_sd_tx.send(true);
    if let Some(j) = room_mail_join {
        stop_step("room mail loop", stop_by, j).await;
    }
    // Stops on the same signal; it tells edge's groups who a room seats.
    if let Some(j) = group_seats_join {
        stop_step("group seats loop", stop_by, j).await;
    }
    let _ = agent_state_sd_tx.send(true);
    if let Some(j) = agent_state_join {
        stop_step("agent state loop", stop_by, j).await;
    }
    // A device join in flight holds the mesh handle: it stops first.
    if let Some(a) = &add_device_host {
        a.stop();
    }
    // The mesh: one bound for edge and the Reticulum layer together (edge
    // aborts what is left of its tasks at its share of it; #1085).
    if let Some(m) = &mesh {
        stop_step(
            "mesh",
            stop_by,
            m.shutdown(crate::mesh_runtime::SHUTDOWN_DEADLINE),
        )
        .await;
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
    let _ = adapter_sd_tx.send(true);
    stop_step("adapter.stop", stop_by, adapter.stop()).await;
    stop_step("adapter lifecycle", stop_by, adapter_join).await;
    // Tear down the CEG-driven reconcile loop (if it was spawned).
    // Tear down the self-room driver BEFORE the edge: it drives the
    // scope-address lifecycle and holds an MLS group, so a tick landing after
    // the edge is gone would install destinations nothing can answer for.
    let _ = self_room_sd_tx.send(true);
    stop_step("self room drive", stop_by, self_room_join).await;
    let _ = session_claims_sd_tx.send(true);
    stop_step("session claims", stop_by, session_claims_join).await;
    let _ = registry_blobs_sd_tx.send(true);
    stop_step("registry blobs", stop_by, registry_blobs_join).await;
    let _ = self_manifest_sd_tx.send(true);
    stop_step("self manifest", stop_by, self_manifest_join).await;
    // Tear down the retention loop (CIRISServer#348). Before the config
    // reconciler: the loop selects on the config watch, and dropping the sender
    // first would race its shutdown branch against a `changed()` error break.
    // Tear down the mesh-config consumer refresh loop (CIRISServer#365). Its
    // readers (the read API, the ingest router) are already gone by here.
    // Tear down the CEG-driven config reconcile loop (Server 0.5 Phase 2).
    let _ = config_sd_tx.send(true);
    stop_step("config reconciler", stop_by, config_reconcile_join).await;
    tracing::info!(
        stopped_by_sigterm,
        sigterm_latched = crate::node_control::terminated_now(),
        took_ms = stop_began.elapsed().as_millis() as u64,
        budget_ms = STOP_BUDGET.as_millis() as u64,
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

/// Tell a brain in this process that the node was asked to stop, and wait for
/// it: until it returns, until the time it named is over, or until a stop is
/// asked for again in another way, whichever is first. A second SIGTERM needs
/// no arm here: the broker ends the process on it.
async fn ask_brain_before_stop(brain: &dyn crate::adapter::LocalBrain, origin: crate::adapter::StopOrigin) {
    use crate::adapter::StopOrigin;
    let grace = brain.stop_grace(origin);
    if grace.is_zero() {
        return;
    }
    tracing::info!(
        ?origin,
        grace_ms = grace.as_millis() as u64,
        "the brain in this process is told of the stop before the node begins it"
    );
    let asked = std::time::Instant::now();
    // The trigger that started this stop stays set (a latched SIGTERM, a
    // retained request), so only the OTHER kinds are watched.
    let again_by_signal = async {
        if origin == StopOrigin::Terminate {
            std::future::pending::<()>().await;
        }
        crate::node_control::terminated().await;
    };
    let again_by_request = async {
        if matches!(origin, StopOrigin::Requested(_)) {
            std::future::pending::<()>().await;
        }
        crate::node_control::shutdown_requested().await;
    };
    let how = tokio::select! {
        () = brain.before_stop(origin) => "the brain returned",
        () = tokio::time::sleep(grace) => "the brain's time was over",
        _ = tokio::signal::ctrl_c() => "Ctrl-C again",
        () = again_by_signal => "SIGTERM",
        () = again_by_request => "a stop request",
    };
    tracing::info!(
        how,
        waited_ms = asked.elapsed().as_millis() as u64,
        "the wait for the brain before the stop ended"
    );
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
/// How long [`ReadApi::shutdown`] lets the requests already inside finish
/// before it cuts them and closes the listener (0.5.256, restored at 0.6 rev
/// 8 from the deleted lens-core `ReadApiHandle::shutdown`): a response that
/// never ends on its own (an SSE stream) must never hold the port and the
/// process until SIGKILL.
pub const DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// The requests inside the read API now, by name (`METHOD /path`), and the
/// switch that cuts their response bodies.
struct InFlight {
    next: std::sync::atomic::AtomicU64,
    held: std::sync::Mutex<std::collections::BTreeMap<u64, String>>,
    cut: tokio::sync::watch::Sender<bool>,
}

impl InFlight {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            next: std::sync::atomic::AtomicU64::new(0),
            held: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            cut: tokio::sync::watch::channel(false).0,
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<u64, String>> {
        self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn names(&self) -> Vec<String> {
        self.held().values().cloned().collect()
    }
}

/// Leaves [`InFlight`] when the response body has ended (or was cut).
struct InFlightGuard(std::sync::Arc<InFlight>, u64);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.held().remove(&self.1);
    }
}

/// Counts each request by name until its response body ends, and ends the
/// body when the drain budget is spent.
async fn track_in_flight(
    axum::extract::State(t): axum::extract::State<std::sync::Arc<InFlight>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use futures_util::StreamExt as _;
    let id = t.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    t.held().insert(id, format!("{} {}", req.method(), req.uri().path()));
    let guard = InFlightGuard(std::sync::Arc::clone(&t), id);
    let resp = next.run(req).await;
    let mut cut = t.cut.subscribe();
    let (parts, body) = resp.into_parts();
    let body = body
        .into_data_stream()
        .take_until(async move {
            let _ = cut.wait_for(|c| *c).await;
        })
        .map(move |frame| {
            let _ = &guard;
            frame
        });
    axum::response::Response::from_parts(parts, axum::body::Body::from_stream(body))
}

struct ReadApi {
    addr: std::net::SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
    in_flight: std::sync::Arc<InFlight>,
}

impl ReadApi {
    async fn bind(addr: std::net::SocketAddr, router: axum::Router) -> Result<Self> {
        use axum::serve::ListenerExt as _;
        // Both address families on a wildcard address (#1044); the fallback
        // to IPv4 alone is logged inside.
        let (listener, families) = crate::read_listener::bind(addr)
            .await
            .with_context(|| format!("bind the read API on {addr}"))?;
        let addr = listener.addr();
        tracing::info!(
            listen_addr = %addr,
            bound = ?listener.bound().unwrap_or_default(),
            families = ?families,
            "read API: listener bound"
        );
        // `tap_io` only so axum hands the (canonical) peer address to
        // `ConnectInfo<SocketAddr>` for a listener of the node's own.
        let listener = listener.tap_io(|_: &mut crate::read_conn::Kept<tokio::net::TcpStream>| {});
        let in_flight = InFlight::new();
        let router = router.layer(axum::middleware::from_fn_with_state(
            std::sync::Arc::clone(&in_flight),
            track_in_flight,
        ));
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
        Ok(Self { addr, stop: Some(stop), join, in_flight })
    }

    fn listen_addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    /// Drain, BOUNDED by [`DRAIN_BUDGET`]: the requests already inside finish
    /// and their responses are written; past the budget, what is still
    /// inside is cut (named at ERROR), the listener's tasks are aborted and
    /// the port is free.
    async fn shutdown(mut self) {
        let t0 = std::time::Instant::now();
        let inside = self.in_flight.names();
        tracing::info!(listen_addr = %self.addr, in_flight = inside.len(), "read API draining");
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let cut = tokio::time::timeout(DRAIN_BUDGET, &mut self.join).await.is_err();
        if cut {
            let still = self.in_flight.names();
            tracing::error!(
                listen_addr = %self.addr,
                still_in_flight = still.len(),
                cut = ?still,
                budget_ms = DRAIN_BUDGET.as_millis() as u64,
                "read API drain over its budget: cutting the requests still inside and aborting \
                 the listener's tasks"
            );
            let _ = self.in_flight.cut.send_replace(true);
            if tokio::time::timeout(std::time::Duration::from_millis(500), &mut self.join)
                .await
                .is_err()
            {
                self.join.abort();
                let _ = (&mut self.join).await;
            }
        }
        tracing::info!(
            listen_addr = %self.addr,
            drained = inside.len(),
            took_ms = t0.elapsed().as_millis() as u64,
            cut,
            "read API stopped: listener closed (cut = requests still inside at the drain budget \
             were ended; false = every response was written)"
        );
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

/// The owner's signer for a caller's request (a claim, a first-run step).
/// The open is counted with the requests' opens of a person's key
/// (`host.owner_key_opens_total`, CIRISServer#1090).
pub(crate) async fn resolve_user_signer(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<Option<Arc<crate::gone::persist::prelude::LocalSigner>>> {
    resolve_user_signer_counted(engine, auth, user_key_id, seed_dir, crate::owner_signer_capsule::KeyOpenFor::Request).await
}

/// [`resolve_user_signer`] for the node's own work with no caller (the owner
/// following a split at start): counted with the loops' opens
/// (`host.loop_key_opens_total`).
pub(crate) async fn resolve_user_signer_for_own_work(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<Option<Arc<crate::gone::persist::prelude::LocalSigner>>> {
    resolve_user_signer_counted(engine, auth, user_key_id, seed_dir, crate::owner_signer_capsule::KeyOpenFor::Loop).await
}

async fn resolve_user_signer_counted(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
    opened_for: crate::owner_signer_capsule::KeyOpenFor,
) -> Result<Option<Arc<crate::gone::persist::prelude::LocalSigner>>> {
    let opened = {
        // Timed over the open alone.
        let _timed = crate::owner_signer_capsule::KeyOpenTimer::start(opened_for).await;
        resolve_user_signer_inner(engine, auth, user_key_id, seed_dir.clone())
            .await?
            .map(|(persist, _edge)| persist)
    };
    if let Some(signer) = &opened {
        put_carried_key_record(engine, signer, &seed_dir, user_key_id).await;
    }
    Ok(opened)
}

/// Put the person's first `key:record`, kept beside their key
/// (`<alias>.key_record`), into a store that does not hold it.
///
/// A reset clears the store and keeps the signing keys, the record beside them
/// included. The claim that follows needs that record and never mints one
/// ([`crate::auth::ownership::person_key_record`]), and nothing gave it the
/// file: until the record came back over the mesh, half a minute to a minute
/// after the start, the second setup was refused with 500
/// `claim.binding_unsigned` and "Put it beside the key", where it already was
/// (the agent's reset run on 0.7.6, 2026-12-22). A node with no mesh could not
/// be claimed again at all.
///
/// Nothing is minted. A file that is not this key's own record is refused by
/// `person_key_record`; the act that follows then says what is missing.
async fn put_carried_key_record(
    engine: &Engine,
    signer: &crate::gone::persist::prelude::LocalSigner,
    seed_dir: &std::path::Path,
    alias: &str,
) {
    let carried = match crate::identity::read_carried_key_record(seed_dir, alias) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), alias, "the key:record kept beside the person's key does not read");
            return;
        }
    };
    if let Err(e) = crate::auth::ownership::person_key_record(engine, signer, Some(&carried)).await {
        tracing::warn!(error = %e, alias, "the key:record kept beside the person's key was not put in the store");
    }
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



/// TEST-ANCHOR ONLY: a throwaway trust root this node boots on in place of
/// the baked one, from the file `CIRIS_TEST_GENESIS_BUNDLE` names.
#[cfg(feature = "test-anchor")]
struct TestGenesis {
    /// The bundle's voices and the rows it cites.
    statements: Vec<Vec<u8>>,
    /// The mock attestation root its holders' custody chains end at (DER).
    attestation_root: Vec<u8>,
    /// The bundle's object id: what a first bundle is anchored by.
    object_id: [u8; 32],
}

/// Read [`TestGenesis`]. The file is `{"statements": [hex], "attestation_root":
/// hex, "object_id": hex}`, made from a `genesis-ceremony dry-run` package. `None` when the variable is unset or empty (the baked
/// genesis). Refused unless `CIRIS_TESTING_MODE=true`.
#[cfg(feature = "test-anchor")]
fn test_genesis() -> Result<Option<TestGenesis>> {
    #[derive(serde::Deserialize)]
    struct File {
        statements: Vec<String>,
        attestation_root: String,
        object_id: String,
    }
    let path = match std::env::var("CIRIS_TEST_GENESIS_BUNDLE") {
        Ok(p) if !p.trim().is_empty() => p,
        _ => return Ok(None),
    };
    if std::env::var("CIRIS_TESTING_MODE").ok().as_deref() != Some("true") {
        anyhow::bail!("CIRIS_TEST_GENESIS_BUNDLE is set but CIRIS_TESTING_MODE is not true");
    }
    let f: File = serde_json::from_slice(
        &std::fs::read(&path).with_context(|| format!("read CIRIS_TEST_GENESIS_BUNDLE {path}"))?,
    )
    .with_context(|| format!("CIRIS_TEST_GENESIS_BUNDLE {path}"))?;
    let statements = f
        .statements
        .iter()
        .map(hex::decode)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("CIRIS_TEST_GENESIS_BUNDLE: a statement is not hex")?;
    let attestation_root =
        hex::decode(&f.attestation_root).context("CIRIS_TEST_GENESIS_BUNDLE: attestation_root is not hex")?;
    let object_id = hex::decode(&f.object_id)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .context("CIRIS_TEST_GENESIS_BUNDLE: object_id is not 32 bytes of hex")?;
    Ok(Some(TestGenesis { statements, attestation_root, object_id }))
}

/// Open the engine on a [`TestGenesis`]: the baked genesis is never imported,
/// so the node holds one lineage, as a production node does. A store that
/// already holds a bundle is left as it is (a restart).
#[cfg(feature = "test-anchor")]
async fn open_on_test_genesis(
    local: Arc<crate::gone::persist::prelude::LocalSigner>,
    dsn: &str,
    g: TestGenesis,
) -> Result<Engine> {
    ciris_persist::federation::edition2::genesis::add_test_attestation_root(g.attestation_root);
    // The owner's acceptance is read from the anchor. Without this the reader
    // of a claimed node was at the baked one, which its lineage does not hold:
    // every seat, route and link of it read undecided, a restart had no mesh.
    ciris_persist::federation::edition2::genesis::set_test_reader_anchor(g.object_id);
    let engine = Engine::with_signer_pre_genesis(local, dsn)
        .await
        .context("build shared persist Engine (composite signer, test genesis)")?;
    let held = engine.genesis_in_force().await.context("read the genesis held")?;
    if held.valid.is_empty() {
        let anchor = ciris_persist::federation::edition2::genesis::Anchor::ObjectId(g.object_id);
        let a = engine
            .put_genesis_bundle(&g.statements, Some(&anchor))
            .await
            .context("import the test genesis")?;
        anyhow::ensure!(a.placed.len() == 1, "the test genesis placed {} bundles, not one", a.placed.len());
    }
    tracing::warn!("TEST-ANCHOR: this node runs on a throwaway trust root, not the baked one");
    Ok(engine)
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
    // 0.6: the engine opens with the node's composite signer (sealed Ed25519
    // half + ML-DSA-65 half) through `Engine::with_signer`, which imports the
    // baked 11-21 genesis at open. Its `composite_signer` is what persist's
    // emitters (`register_self_federation_key` first) sign with.
    let key_id = signer.current_alias().to_owned();
    let local = crate::gone::persist::prelude::LocalSigner::from_hardware_parts(
        signer,
        key_id,
        Some(pqc),
        Some(pqc_key_id),
    )
    .await
    .context("compose the node's composite signer (sealed Ed25519 + ML-DSA-65)")?;
    #[cfg(feature = "test-anchor")]
    if let Some(g) = test_genesis()? {
        return Ok(Arc::new(open_on_test_genesis(Arc::new(local), &cfg.dsn(), g).await?));
    }
    let engine = Engine::with_signer(Arc::new(local), &cfg.dsn())
        .await
        .context("build shared persist Engine (composite signer)")?;
    Ok(Arc::new(engine))
}

/// [`build_engine`], signed with the ML-DSA-65 half this home's node is known
/// by. Only a home that had an AI and now starts without it holds two; the
/// store says which is the node's, so it is opened again with that one.
async fn open_home_engine(
    cfg: &ServerConfig,
    signer: &Arc<dyn HardwareSigner>,
    pqc: Arc<dyn PqcSigner>,
) -> Result<(Arc<Engine>, Arc<dyn PqcSigner>)> {
    let engine = build_engine(cfg, Arc::clone(signer), Arc::clone(&pqc)).await?;
    let half = crate::node_key::node_half_beside_the_engines(
        engine.federation_directory().as_ref(),
        signer,
        &cfg.keystore_alias,
        &cfg.identity_dir,
    )
    .await?;
    let Some(half) = half else {
        return Ok((engine, pqc));
    };
    drop(engine);
    let engine = build_engine(cfg, Arc::clone(signer), Arc::clone(&half)).await?;
    Ok((engine, half))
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
        .map_err(anyhow::Error::msg)?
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

/// Register this node's own key: persist v62's `register_self_federation_key`
/// drafts the self-signed `key:record` statement (CC 2.4.1.1), signs it with the
/// engine's composite signer and admits it through the statement door. persist
/// is the only writer of the key-record payload; the server only asks. A restart
/// re-registers nothing when the held record still stands (CIRISPersist#1146).
pub async fn register_self_key(engine: &Arc<Engine>, cfg: &ServerConfig) -> Result<()> {
    register_self_key_as(engine, cfg, configured_key_identity_type()).await
}

/// [`register_self_key`] for the identity type the configured key has on this
/// serve: `node`, or `agent` where a brain runs in this process
/// ([`crate::adapter::LocalBrain`]).
async fn register_self_key_as(engine: &Arc<Engine>, cfg: &ServerConfig, identity_type: &'static str) -> Result<()> {
    // One key, one identity set. A key that already holds a record of another
    // type (an agent registers its engine key as "agent" before the node
    // boots) is left exactly as it stands: registering it as "node" too would
    // leave its type undetermined and hold every row it signs. The node then
    // mints its own key (`resolve_node_identity`, next).
    if let Some(held) = crate::node_key::identity_type_of(engine, &cfg.key_id).await {
        if held != identity_type {
            if identity_type == crate::gone::persist::federation::types::identity_type::AGENT {
                // The home ran as a node without a brain before. Its key is not
                // made an agent's as well (one key, one identity set), so the
                // brain in this process has no key of its own on this home.
                tracing::warn!(
                    key_id = %cfg.key_id,
                    identity_type = %held,
                    "a brain runs in this process, and this home's configured key already holds a \
                     key:record of another type; it is left as it stands, so the brain signs with \
                     that key and not with an agent's"
                );
            } else {
                tracing::info!(
                    key_id = %cfg.key_id,
                    identity_type = %held,
                    "the configured key already holds a key:record of another type; it is not re-registered as the node's"
                );
            }
            return Ok(());
        }
    }
    let identity_ref = engine
        .register_self_federation_key(
            identity_type,
            crate::node_key::end_of_own_record(engine, &cfg.key_id).await,
            None,
        )
        .await
        .map_err(|e| anyhow::anyhow!("self-register the configured key as {identity_type} (key:record): {e}"))?;
    if identity_ref != cfg.key_id {
        anyhow::bail!(
            "the registered key:record names {identity_ref}, but the engine's derived key id \
             is {}: one identity or no boot",
            cfg.key_id
        );
    }
    tracing::info!(
        key_id = %identity_ref,
        identity_type,
        "registered the configured key's own key:record (persist register_self_federation_key)"
    );
    Ok(())
}

/// 0.6: the v39 `SignedKeyRecord` JSON that `GET /v1/federation/self-key-record`
/// served is gone (the record is a `key:record` statement now) and the peering
/// door that read it is not day one. The route serves `null` until it is ported.
fn self_key_record_json_not_ported() -> String {
    // The route reads the node's edition-2 key:record at each ask
    // (`federation_admin::self_key_record`); no 0.5 record is built at boot.
    "null".to_owned()
}

/// Build THIS node's own [`NodeCode`](crate::nodecode::NodeCode) (CEG §0.10).
/// The key id and Ed25519 half are the engine's composite signer's, the key
/// [`register_self_key`] registered, so the embedded pubkey is exactly this
/// node's federation signing-key pubkey. The alias hint is the resolved config:*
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
            let r = serde_json::from_str::<crate::gone::persist::federation::SignedKeyRecord>(
                &json,
            )
            .context("parse the held node SignedKeyRecord")?
            .record;
            (r.key_id, r.pubkey_ed25519_base64)
        }
        None => {
            // 0.6: the key id and the Ed25519 half come from the engine's
            // composite signer, the same key `register_self_key` registered.
            // On a split home both are the NODE's (the key peers dial), read
            // from the node-signed engine.
            let split = crate::node_key::held_node_signer().is_some();
            let node = crate::node_key::node_engine(engine).map_err(|e| anyhow::anyhow!("node self code: {e}"))?;
            let signer = node
                .composite_signer("node_self_code")
                .map_err(|e| anyhow::anyhow!("node self code: {e}"))?;
            let key_id = if split {
                node.local_derived_key_id()
                    .await
                    .map_err(|e| anyhow::anyhow!("node self code: the node key's id: {e}"))?
            } else {
                cfg.key_id.clone()
            };
            (key_id, signer.public_key_b64())
        }
    };
    Ok(crate::federation_nodecode::build_node_code(
        &record.0,
        &record.1,
        alias_hint,
        // No transport hint on the zero-env boot path (the prior CIRIS_TRANSPORT_HINT
        // / CIRIS_PUBLIC_BASE_URL envs are deleted; Edge resolves real transports
        // via its own discovery). A future config:* key can carry it if needed.
        None,
    ))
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
    let (engine, _) = open_home_engine(cfg, &signer, pqc).await?;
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
pub(crate) async fn canonical_bootstrap_addrs(engine: &Engine, this_node: &str) -> Vec<std::net::SocketAddr> {
    match engine.canonical_bootstrap_hints().await {
        Ok(hints) => {
            // A canonical is not its own bootstrap peer. Its own signed hint
            // was in the dial set, so canonical-1 dialled itself at every
            // retry and took itself as its direct-link facilitator (the first
            // bootstrap peer), proposing links through its own port.
            // Every serve node of the trust root this node HOLDS, not only
            // of the version it counts. On persist 63.2.1 a node that holds
            // version 2 still counts version 1's one serve node; the two
            // added by version 2 are dialled all the same, so a node reaches
            // the mesh when the first serve node is down.
            let held = match engine.genesis_in_force().await {
                Ok(f) => f
                    .head
                    .map(|h| ciris_persist::federation::edition2::genesis::hints_of_seats(&h.seats))
                    .unwrap_or_default(),
                Err(e) => {
                    tracing::warn!(error = %e, "bootstrap dial set: the head held could not be read; dialling the serve nodes in force only");
                    Vec::new()
                }
            };
            let hints = union_hints(hints, held);
            let all = hints.len();
            let hints = shuffled_by_seat(without_own_hints(hints, this_node), start_seed());
            if hints.len() != all {
                tracing::info!(
                    own_hints = all - hints.len(),
                    "bootstrap dial set: this node is a canonical; its own address is left out"
                );
            }
            let (mut out, names) = split_hints(&hints);
            // A hostname hint is looked up, bounded so a dead resolver never
            // holds the boot.
            for (key_id, host, port) in names {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    tokio::net::lookup_host((host.as_str(), port)),
                )
                .await
                {
                    Ok(Ok(addrs)) => {
                        for a in addrs {
                            if !out.contains(&a) {
                                out.push(a);
                            }
                        }
                    }
                    Ok(Err(e)) => tracing::warn!(canonical = %key_id, dest = %host, error = %e, "canonical tcp hint: hostname did not resolve — skipping"),
                    Err(_) => tracing::warn!(canonical = %key_id, dest = %host, "canonical tcp hint: hostname lookup passed 3 s — skipping"),
                }
            }
            out
        }
        Err(e) => {
            tracing::warn!(error = %e, "canonical_bootstrap_hints failed — using config override only");
            Vec::new()
        }
    }
}

/// How long the first choice of peer has to accept a TCP connection before the
/// next is taken as the direct-link helper ([`reachable_first`]).
pub(crate) const FIRST_PEER_ANSWERS_WITHIN: std::time::Duration = std::time::Duration::from_millis(1500);

/// `first` and then every pair of `more` that `first` does not have, in order.
pub(crate) fn union_hints<H: PartialEq>(mut first: Vec<(String, H)>, more: Vec<(String, H)>) -> Vec<(String, H)> {
    for m in more {
        if !first.contains(&m) {
            first.push(m);
        }
    }
    first
}

/// The hints with the SERVE NODES in an order drawn from `seed`, each serve
/// node's own hints kept together and in their signed order (so its IPv4
/// literal stays before its IPv6 one). Every node drawing its own order
/// spreads first links and the direct-link helper role over the serve nodes.
pub(crate) fn shuffled_by_seat<H>(hints: Vec<(String, H)>, seed: u64) -> Vec<(String, H)> {
    let mut seats: Vec<(String, Vec<(String, H)>)> = Vec::new();
    for (key, h) in hints {
        match seats.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push((key, h)),
            None => seats.push((key.clone(), vec![(key, h)])),
        }
    }
    // Fisher-Yates over the serve nodes, on splitmix64 of the seed.
    let mut x = seed;
    let mut next = move || {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for i in (1..seats.len()).rev() {
        let j = usize::try_from(next() % (i as u64 + 1)).unwrap_or(0);
        seats.swap(i, j);
    }
    seats.into_iter().flat_map(|(_, v)| v).collect()
}

/// A number that differs from start to start and node to node (the standard
/// library's per-process hash seed, mixed with the clock). Not a secret.
pub(crate) fn start_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    h.finish()
}

/// `addrs` with the first IPv4 address that accepts a TCP connection moved to
/// the front, the rest in their order. The first IPv4 peer is the node's
/// direct-link helper, and edge takes one address for it, so the choice is
/// made here: the first in the drawn order that answers within `within`.
///
/// Every IPv4 candidate is tried at once, so the wait is one `within` at
/// most, and none at all beyond the first choice's own answer when it is up.
/// Nothing answering leaves the order as it is: the node still dials them
/// all and edge keeps retrying.
pub(crate) async fn reachable_first(addrs: Vec<std::net::SocketAddr>, within: std::time::Duration) -> Vec<std::net::SocketAddr> {
    let v4: Vec<std::net::SocketAddr> = addrs.iter().copied().filter(std::net::SocketAddr::is_ipv4).collect();
    if v4.len() < 2 {
        return addrs;
    }
    let tries: Vec<_> = v4
        .iter()
        .map(|a| {
            let a = *a;
            tokio::spawn(async move { matches!(tokio::time::timeout(within, tokio::net::TcpStream::connect(a)).await, Ok(Ok(_))) })
        })
        .collect();
    let mut chosen = None;
    for (a, t) in v4.iter().zip(tries) {
        if chosen.is_some() {
            t.abort();
            continue;
        }
        if matches!(t.await, Ok(true)) {
            chosen = Some(*a);
        }
    }
    let Some(first) = chosen else {
        tracing::warn!(tried = v4.len(), "bootstrap dial set: no serve node accepted a connection yet; the order is kept and edge goes on dialling");
        return addrs;
    };
    if Some(&first) != v4.first() {
        tracing::info!(first = %first, "bootstrap dial set: the first choice did not answer; the next serve node that did is taken first");
    }
    let mut out = vec![first];
    out.extend(addrs.into_iter().filter(|a| *a != first));
    out
}

/// The canonical hints without this node's own (a canonical's key is in the
/// baked set beside the others').
pub(crate) fn without_own_hints<H>(hints: Vec<(String, H)>, this_node: &str) -> Vec<(String, H)> {
    hints.into_iter().filter(|(k, _)| k != this_node).collect()
}

/// Pure extraction of dialable `ip` bootstrap addresses from persist's
/// `canonical_bootstrap_hints()` — the `(key_id, TransportHint)` pairs read from the
/// canonical records' signed envelopes (CIRISPersist#381). Split out so the filter is
/// unit-testable without an engine. Skips non-`ip` kinds (a `reticulum` hint is a
/// pubkey-derived overlay address, not a TCP bootstrap target) + un-parseable dests.
pub(crate) fn ip_addrs_from_hints(
    hints: &[(String, ciris_verify_core::edition2::fedcode::Hint)],
) -> Vec<std::net::SocketAddr> {
    split_hints(hints).0
}

/// The TCP hints split into IP literals (v4, or v6 with or without brackets)
/// and hostnames `(key_id, host, port)` to look up.
pub(crate) fn split_hints(
    hints: &[(String, ciris_verify_core::edition2::fedcode::Hint)],
) -> (Vec<std::net::SocketAddr>, Vec<(String, String, u16)>) {
    use ciris_verify_core::edition2::fedcode::Hint;
    let mut ips = Vec::new();
    let mut names = Vec::new();
    for (key_id, h) in hints {
        // 0.6: the bundle's hints are edition-2 `Hint`s; a TCP listener is the
        // v61 `ip` hint.
        let Hint::Tcp { host, port } = h else {
            continue;
        };
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        match bare.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                let a = std::net::SocketAddr::new(ip, *port);
                if !ips.contains(&a) {
                    ips.push(a);
                }
            }
            Err(_) => names.push((key_id.clone(), host.clone(), *port)),
        }
    }
    (ips, names)
}

#[cfg(test)]
mod canonical_hint_tests {
    use super::split_hints;
    use ciris_verify_core::edition2::fedcode::Hint;

    #[test]
    fn a_canonical_is_not_its_own_bootstrap_peer() {
        let hints = vec![
            ("urn:canon-1".to_owned(), Hint::Tcp { host: "203.0.113.7".into(), port: 4242 }),
            ("urn:canon-2".to_owned(), Hint::Tcp { host: "203.0.113.8".into(), port: 4242 }),
            ("urn:canon-1".to_owned(), Hint::Tcp { host: "2001:db8::1".into(), port: 4242 }),
        ];
        let seen_by_1 = super::without_own_hints(hints.clone(), "urn:canon-1");
        assert_eq!(split_hints(&seen_by_1).0, vec!["203.0.113.8:4242".parse().unwrap()]);
        // Any other node dials every canonical.
        assert_eq!(super::without_own_hints(hints, "urn:someone").len(), 3);
    }

    #[test]
    fn v4_v6_and_hostname_hints() {
        let k = "urn:canon".to_owned();
        let hints = vec![
            (k.clone(), Hint::Tcp { host: "203.0.113.7".into(), port: 4242 }),
            (k.clone(), Hint::Tcp { host: "2001:db8::1".into(), port: 4242 }),
            (k.clone(), Hint::Tcp { host: "[2001:db8::2]".into(), port: 4242 }),
            (k.clone(), Hint::Tcp { host: "canonical-1.example".into(), port: 4242 }),
        ];
        let (ips, names) = split_hints(&hints);
        assert_eq!(
            ips.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            ["203.0.113.7:4242", "[2001:db8::1]:4242", "[2001:db8::2]:4242"]
        );
        assert_eq!(names, vec![(k, "canonical-1.example".to_owned(), 4242)]);
    }

    /// The seats as they are signed (2026-12): each lists a name, then its
    /// IPv4 address, then its IPv6 address, all tcp. Every hint is one the
    /// seat-drafts route takes (`hint_parts`: an IPv6 host has no brackets),
    /// the literals keep the signed order across the seats with the names
    /// after them, and the first literal is IPv4 for a node that reads all
    /// three seats and for each seat reading the other two.
    #[test]
    fn three_seats_listed_name_ipv4_ipv6_dial_ipv4_first() {
        use ciris_verify_core::edition2::fedcode::hint_parts;
        let seat = |key: &str, name: &str, v4: &str, v6: &str| {
            [name, v4, v6].map(|h| (key.to_owned(), Hint::Tcp { host: h.to_owned(), port: 4242 }))
        };
        let mut hints = Vec::new();
        hints.extend(seat("urn:canonical-1", "canonical-1.ciris-services-1.ai", "108.61.242.236", "2001:19f0:5c00:4b0c:5400:5ff:fed2:3667"));
        hints.extend(seat("urn:registry-us", "registry-us.ciris-services-1.ai", "207.148.13.157", "2001:19f0:5c00:41f9:5400:5ff:fef1:bf2b"));
        hints.extend(seat("urn:registry-eu", "registry-eu.ciris-services-1.ai", "91.99.150.121", "2a01:4f8:c013:3147::1"));
        for (_, h) in &hints {
            hint_parts(h).unwrap_or_else(|e| panic!("{h:?} is refused: {}", e.token()));
        }
        let (ips, names) = split_hints(&hints);
        assert_eq!(
            ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "108.61.242.236:4242",
                "[2001:19f0:5c00:4b0c:5400:5ff:fed2:3667]:4242",
                "207.148.13.157:4242",
                "[2001:19f0:5c00:41f9:5400:5ff:fef1:bf2b]:4242",
                "91.99.150.121:4242",
                "[2a01:4f8:c013:3147::1]:4242",
            ]
        );
        assert_eq!(names.len(), 3);
        for me in ["urn:someone", "urn:canonical-1", "urn:registry-us", "urn:registry-eu"] {
            let seen = super::without_own_hints(hints.clone(), me);
            let first = split_hints(&seen).0.into_iter().next().expect("a literal");
            assert!(first.is_ipv4(), "{me} would take {first} as its facilitator");
        }
        // A bracketed IPv6 host is what the route refuses.
        assert!(hint_parts(&Hint::Tcp { host: "[2a01:4f8:c013:3147::1]".into(), port: 4242 }).is_err());
    }

    fn three() -> Vec<(String, Hint)> {
        let seat = |key: &str, v4: &str, v6: &str| [v4, v6].map(|h| (key.to_owned(), Hint::Tcp { host: h.to_owned(), port: 4242 }));
        let mut hints = Vec::new();
        hints.extend(seat("urn:canonical-1", "108.61.242.236", "2001:db8::1"));
        hints.extend(seat("urn:registry-us", "207.148.13.157", "2001:db8::2"));
        hints.extend(seat("urn:registry-eu", "91.99.150.121", "2001:db8::3"));
        hints
    }

    /// The serve nodes a node holds are added to the ones it counts, once.
    #[test]
    fn the_serve_nodes_held_are_added_to_the_ones_in_force() {
        let all = three();
        let in_force: Vec<_> = all[..2].to_vec(); // canonical-1 only
        let u = super::union_hints(in_force.clone(), all.clone());
        assert_eq!(u.len(), 6);
        assert_eq!(&u[..2], &in_force[..], "the ones in force stay first before the draw");
        assert_eq!(super::union_hints(u.clone(), all).len(), 6, "nothing is added twice");
    }

    /// Any of the three serve nodes can come first, each keeps its own hints
    /// together with IPv4 before IPv6, and none is lost.
    #[test]
    fn the_order_of_the_serve_nodes_is_drawn_and_each_keeps_its_own_order() {
        let mut firsts = std::collections::BTreeSet::new();
        for seed in 0..64u64 {
            let s = super::shuffled_by_seat(three(), seed);
            assert_eq!(s.len(), 6);
            for pair in s.chunks(2) {
                assert_eq!(pair[0].0, pair[1].0, "a serve node's hints stay together: {s:?}");
                let (ips, _) = split_hints(pair);
                assert!(ips[0].is_ipv4() && ips[1].is_ipv6(), "IPv4 stays before IPv6: {ips:?}");
            }
            let mut keys: Vec<_> = s.iter().map(|(k, _)| k.clone()).collect();
            keys.dedup();
            assert_eq!(keys.len(), 3, "no serve node is lost: {keys:?}");
            firsts.insert(s[0].0.clone());
            // Whatever the draw, the first address is IPv4 (the helper).
            assert!(split_hints(&s).0[0].is_ipv4());
        }
        assert_eq!(firsts.len(), 3, "each of the three comes first for some start: {firsts:?}");
        assert_ne!(super::start_seed(), super::start_seed(), "two starts draw differently");
    }

    /// The helper is the first serve node in the drawn order that answers.
    #[tokio::test]
    async fn a_serve_node_that_does_not_answer_is_passed_over() {
        use std::time::Duration;
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        // A port nothing listens on: bound once, then closed.
        let down_addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let v6: std::net::SocketAddr = "[2001:db8::1]:4242".parse().unwrap();
        let w = Duration::from_millis(800);

        // The first choice is down: the next that answers is taken first.
        let out = super::reachable_first(vec![down_addr, v6, up_addr], w).await;
        assert_eq!(out, vec![up_addr, down_addr, v6]);
        // The first choice is up: nothing moves.
        let out = super::reachable_first(vec![up_addr, v6, down_addr], w).await;
        assert_eq!(out, vec![up_addr, v6, down_addr]);
        // Nothing answers: the order is kept.
        drop(up);
        let out = super::reachable_first(vec![down_addr, v6, up_addr], w).await;
        assert_eq!(out, vec![down_addr, v6, up_addr]);
        // One IPv4 peer: nothing to choose between, and no connection is made.
        let out = super::reachable_first(vec![v6, down_addr], w).await;
        assert_eq!(out, vec![v6, down_addr]);
    }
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
        // 0.6 rev 18: the runtime re-prime loop in federation_delivery.rs went
        // with rev 17's 0.5 federation-delivery functions; nothing to scrape.
        // (A negative check on the old "benign" comment cannot live in the file
        // it scrapes — its own needle is a match. The positive checks above are
        // the teeth; the traceflow ladder's `served` stage is the live one.)
    }
}

#[cfg(test)]
mod claim_after_a_reset_tests {
    //! A reset clears the store and keeps the signing keys, with the person's
    //! first `key:record` beside them. The claim that follows must find it
    //! there: on 0.7.6 it was refused until the record came back over the mesh.

    use std::sync::Arc;

    use crate::auth::ownership::{build_signed_owner_binding, held_own_key_record, person_iref, OwnershipError};
    use crate::gone::persist::prelude::{Engine, LocalSigner};
    use crate::identity::{key_record_file_name, mint_user_identity, read_carried_key_record, ActiveAlias, UserIdentityBackend};

    const ALIAS: &str = "gate";
    const OTHER: &str = "someone-else";

    fn folder(tag: &str) -> std::path::PathBuf {
        let mut b = [0u8; 8];
        ciris_crypto::random::fill(&mut b).expect("rng");
        let p = std::env::temp_dir().join(format!("claim-after-reset-{tag}-{}", hex::encode(b))).join("user");
        std::fs::create_dir_all(&p).expect("seed dir");
        p
    }

    /// The node after the reset: its own key, an EMPTY store.
    async fn empty_node() -> Engine {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
        let pqc = Arc::new(ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x52; 32], "reset-node-pqc".to_string()).expect("seed"));
        let node = LocalSigner::from_parts(key, "reset-node".into(), Some(pqc), Some("reset-node-pqc".into()));
        Engine::with_signer(Arc::new(node), "sqlite::memory:").await.expect("engine")
    }

    async fn mint(dir: &std::path::Path, alias: &str) {
        mint_user_identity(UserIdentityBackend::Software, alias, None, dir.to_path_buf(), ActiveAlias::Adopt)
            .await
            .expect("mint");
    }

    async fn open(node: &Engine, dir: &std::path::Path) -> Arc<LocalSigner> {
        super::resolve_user_signer(node, super::FedIdUse::FirstRunBootstrap, ALIAS, dir.to_path_buf())
            .await
            .expect("the person's key opens")
            .expect("the person's key is there")
    }

    fn scopes() -> Vec<String> {
        crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect()
    }

    #[tokio::test]
    async fn a_claim_after_a_reset_uses_the_record_kept_beside_the_key() {
        let dir = folder("kept");
        mint(&dir, ALIAS).await;
        let kept = read_carried_key_record(&dir, ALIAS).expect("read").expect("creation keeps the record");
        let node = empty_node().await;
        let person = open(&node, &dir).await;
        let iref = person_iref(&person).await.expect("iref");
        assert_eq!(held_own_key_record(&node, &iref).await.as_deref(), Some(kept.as_slice()), "the store holds the kept record");
        let to = node.local_derived_key_id().await.expect("node id");
        let binding = build_signed_owner_binding(&node, &person, &to, &scopes(), "self").await.expect("the claim's binding builds");
        assert_eq!(hex::decode(&binding.key_record_statement_hex).unwrap(), kept, "the same record, not a new one");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[tokio::test]
    async fn without_the_file_nothing_is_minted_and_the_claim_says_so() {
        let dir = folder("gone");
        mint(&dir, ALIAS).await;
        std::fs::remove_file(dir.join(key_record_file_name(ALIAS))).expect("remove the kept record");
        let node = empty_node().await;
        let person = open(&node, &dir).await;
        let iref = person_iref(&person).await.expect("iref");
        assert!(held_own_key_record(&node, &iref).await.is_none(), "opening the key mints no record");
        let to = node.local_derived_key_id().await.expect("node id");
        let got = build_signed_owner_binding(&node, &person, &to, &scopes(), "self").await;
        assert!(matches!(got, Err(OwnershipError::NoKeyRecord(_))), "{:?}", got.err());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[tokio::test]
    async fn another_keys_record_in_the_file_is_not_taken() {
        let dir = folder("other");
        mint(&dir, ALIAS).await;
        mint(&dir, OTHER).await;
        std::fs::copy(dir.join(key_record_file_name(OTHER)), dir.join(key_record_file_name(ALIAS))).expect("swap the file");
        let node = empty_node().await;
        let person = open(&node, &dir).await;
        let iref = person_iref(&person).await.expect("iref");
        assert!(held_own_key_record(&node, &iref).await.is_none(), "another key's record is not put in the store");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
