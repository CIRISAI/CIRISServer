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
use ciris_edge::transport::reticulum::{
    ReticulumAuth, ReticulumTransport, ReticulumTransportConfig,
};
use ciris_edge::transport::store_and_forward::{
    MemoryStoreAndForward, StoreAndForward, StoreAndForwardConfig,
};
use ciris_edge::transport::PendingDelivery;
use ciris_edge::{Edge, LocalSigner as EdgeSigner};
use ciris_keyring::{
    BlobTransportKeystore, HardwareSigner, MlDsa65SoftwareSigner, PqcSigner, SealedEd25519Signer,
    TransportIdentityKeystore,
};
use ciris_lens_core::{LensCore, PeerAcl, ScoringConfig, UxConfig};
use ciris_persist::prelude::Engine;
use tokio::sync::watch;

use crate::adapter::{Adapter, AdapterContext, NoopAdapter};
use crate::config::{Capabilities, ServerConfig};

/// Re-announce cadence for the local Reticulum destination (Leviculum default).
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(300);

/// **A phone holds no listener** (CIRISEdge request 2026-11-01; steward
/// 2026-11-01, the minimum listener, CIRISServer#24). A phone behind carrier
/// NAT cannot be reached inbound, so a TCP server on `:4242` is only one more
/// socket the OS must keep for a backgrounded app — and both platforms
/// expect a backgrounded app to hold none
/// (<https://developer.android.com/training/monitoring-device-state/doze-standby>,
/// <https://developer.apple.com/documentation/backgroundtasks>). Its inbound
/// arrives down the outbound link it holds to a transport node (#24's warm
/// link).
///
/// So on Android and iOS the transport is client-only: one `TcpClient`
/// interface per bootstrap peer. A non-empty `interfaces` list turns off edge's
/// legacy `listen_addr` path, which is what binds the server. Elsewhere `None`
/// keeps today's posture. `CIRIS_TRANSPORT_CLIENT_ONLY=1` forces it on any
/// platform (tests; a desktop that wants no listener); `=0` forces it off.
///
/// No bootstrap peer → `None`, with a warning: an empty list would bring the
/// legacy listener back, and a phone with nothing to dial is unreachable
/// either way.
/// Whether the transport is client-only: the `CIRIS_TRANSPORT_CLIENT_ONLY`
/// override when it says yes or no, else whether this build is for a phone.
fn client_only_wanted(env: Option<&str>, phone: bool) -> bool {
    match env.map(str::trim) {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") => false,
        _ => phone,
    }
}

fn client_only_interfaces(
    bootstrap: &[std::net::SocketAddr],
) -> Option<Vec<ciris_edge::transport::reticulum::ReticulumInterfaceConfig>> {
    use ciris_edge::transport::reticulum::{ReticulumInterfaceConfig, TcpClientInterfaceConfig};
    let env = std::env::var("CIRIS_TRANSPORT_CLIENT_ONLY").ok();
    if !client_only_wanted(
        env.as_deref(),
        cfg!(any(target_os = "android", target_os = "ios")),
    ) {
        return None;
    }
    if bootstrap.is_empty() {
        tracing::warn!(
            "transport: client-only wanted (a phone holds no listener) but there is no \
             bootstrap peer to dial — keeping the legacy listener; this node is reachable \
             only on its LAN until a bootstrap peer is configured"
        );
        return None;
    }
    tracing::info!(
        peers = ?bootstrap,
        "transport: CLIENT-ONLY — one outbound link per bootstrap peer, no TCP listener and no \
         facilitator; inbound arrives down the outbound link (CIRISServer#24)"
    );
    Some(
        bootstrap
            .iter()
            .map(|a| {
                ReticulumInterfaceConfig::TcpClient(TcpClientInterfaceConfig {
                    target_addr: *a,
                    transit: None,
                    ifac: None,
                })
            })
            .collect(),
    )
}

/// The effective periodic-announce interval. PROD: the 300s const, always
/// (zero-env). TEST-ANCHOR builds only: `CIRIS_TEST_ANNOUNCE_SECS` overrides it
/// (floor 5s) so the mesh-repro harness converges in seconds instead of waiting
/// out a 5-minute announce cycle per direction — the single dominant wait in
/// the ~7-minute run. Compile-fenced like every other harness knob.
/// **This node's direct-link posture** (CIRISEdge#915, #920; edge v43.4.0).
///
/// - **Proposing** — on by default from edge v44: through the first bootstrap
///   peer, to accepted contacts only. `CIRIS_DIRECT_LINK_FACILITATOR=off` turns it
///   off and `host:port` names another facilitator. Edge never proposes without
///   a facilitator, and `transport.node` does not decide it.
/// - **Serving** — a transport node serves a facilitator on UDP at its TCP
///   listener's port (4242 in production) and accepts upgrades from room
///   peers. `CIRIS_DIRECT_LINK_FACILITATOR_PORT` moves the port, and `0` turns
///   serving off for an operator whose network cannot open it.
fn direct_links(
    transport_node: bool,
    listen_port: u16,
    bootstrap: &[std::net::SocketAddr],
) -> ciris_edge::transport::direct_path::DirectLinksConfig {
    use ciris_edge::transport::direct_path::{DirectAccept, DirectLinksConfig, Proposing};
    // ON by default from edge v44 (steward ruling 2026-11-04), with leviculum's
    // two-sided commit and edge's stall guard underneath. Unset or `bootstrap`
    // proposes through the first bootstrap peer; `off` turns it off. A link is
    // still proposed only to an accepted contact (ruling 2026-10-31).
    let chosen = std::env::var("CIRIS_DIRECT_LINK_FACILITATOR").ok();
    let chosen = chosen.as_deref().map(str::trim);
    let proposing = if chosen.is_some_and(|v| v.is_empty() || v.eq_ignore_ascii_case("off")) {
        Proposing::Off
    } else {
        Proposing::On
    };
    let facilitator = match chosen {
        _ if proposing == Proposing::Off => None,
        Some(v) if !v.eq_ignore_ascii_case("bootstrap") => Some(v.to_owned()),
        _ => bootstrap.first().map(std::string::ToString::to_string),
    };
    // Edge 45.3: the second NAT observer is the bundle's serve node at its
    // dial's port + 1 (`second_observer_of`, derived from the signed dial, so
    // not a new observer under CC 5.4.6). Only for the bootstrap facilitator:
    // a facilitator named by hand has none unless one is named.
    let by_hand = matches!(chosen, Some(v) if !v.eq_ignore_ascii_case("bootstrap"));
    let facilitator2 = if by_hand {
        None
    } else {
        facilitator
            .as_deref()
            .and_then(ciris_edge::transport::direct_path::second_observer_of)
    };
    if !transport_node {
        tracing::info!(
            facilitator = ?facilitator,
            "direct links: this node proposes direct paths to room peers and consented contacts \
             through its facilitator, and serves none"
        );
        return DirectLinksConfig {
            proposing,
            facilitator,
            facilitator2,
            ..DirectLinksConfig::default()
        };
    }
    let port = match std::env::var("CIRIS_DIRECT_LINK_FACILITATOR_PORT") {
        Ok(v) => match v.trim().parse::<u16>() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    value = %v,
                    error = %e,
                    default = listen_port,
                    "CIRIS_DIRECT_LINK_FACILITATOR_PORT is not a port; serving beside the listener"
                );
                listen_port
            }
        },
        Err(_) => listen_port,
    };
    let serve_facilitator = (port != 0).then_some(port);
    tracing::info!(
        serve_facilitator = ?serve_facilitator,
        facilitator = ?facilitator,
        "direct links: this node facilitates NAT traversal for room peers (UDP), accepts their \
         upgrades, and proposes through its own facilitator when it has a bootstrap peer"
    );
    DirectLinksConfig {
        proposing,
        facilitator,
        facilitator2,
        serve_facilitator,
        // The transport turns the second probe port on for the genesis
        // bundle's serve nodes itself.
        serve_second_port: false,
        accept: DirectAccept::RoomPeers,
    }
}

/// The transport identity this home already has. The fold's edge keeps it at
/// `<home>/data/edge/edge_identity.rid`, with its transit KEX seed beside it, and
/// the no-AI hand-off replaces that process with this one: minting another here
/// is a new destination for the same node, and its signed route no longer matches.
/// So copy the fold's to the conventional path when this home has none there.
/// Copy, not move: edge archives what it adopts into the keystore, and turning AI
/// back on boots the fold again from its own files, on the same identity.
fn inherited_ret_identity(cfg: &ServerConfig) -> Result<std::path::PathBuf> {
    let own = cfg.ret_identity_path();
    inherit_ret_identity(&cfg.home.join("data/edge/edge_identity.rid"), &own)?;
    Ok(own)
}

fn inherit_ret_identity(fold: &std::path::Path, own: &std::path::Path) -> Result<()> {
    if own.exists() || !fold.exists() {
        return Ok(());
    }
    use ciris_edge::transport::transit_kex_custody::seed_path;
    if let Some(dir) = own.parent() {
        std::fs::create_dir_all(dir)?;
    }
    for (from, to) in [
        (fold.to_path_buf(), own.to_path_buf()),
        (seed_path(fold), seed_path(own)),
    ] {
        if from.exists() {
            let bytes = std::fs::read(&from).with_context(|| format!("read {}", from.display()))?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&to)
                .with_context(|| format!("create {}", to.display()))?;
            std::io::Write::write_all(&mut file, &bytes)?;
        }
    }
    tracing::info!(path = %fold.display(), "transport identity: inherited the embedded edge's");
    Ok(())
}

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
    let embedded_engine = ciris_persist::ffi::pyo3::current_rust_engine();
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
    let chat_node_signer = Arc::new(EdgeSigner::new(
        cfg.key_id.clone(),
        Arc::clone(&signer),
        Some(Arc::clone(&pqc)),
    ));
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
    {
        let engine_ed = engine.signer().public_key().await.context(
            "read the Engine signer's Ed25519 public key (CIRISServer#380 identity gate)",
        )?;
        let compose_ed = signer
            .public_key()
            .await
            .context("read the compose federation signer's Ed25519 public key (CIRISServer#380)")?;
        // Probe the real verb, not an accessor: what is asserted is then what
        // downstream actually calls, and `sign_hybrid` hands back the PQC public
        // key it signed under — exactly the value to compare.
        let probed = engine
            .sign_hybrid(b"ciris-server: hybrid identity boot probe")
            .await
            .with_context(|| {
                format!(
                    "the Engine cannot sign hybrid at all (CIRISServer#380). Every \
                     federation-tier surface this node authors needs a hybrid signature; \
                     hybrid-mandatory admission refuses the rest. Build the Engine with \
                     BOTH halves of the one federation identity: {} and {}",
                    cfg.seed_path().display(),
                    cfg.identity_dir.join("ml_dsa_65.seed").display(),
                )
            })?;
        let engine_pqc = (!probed.pqc.signature.is_empty()).then_some(&probed.pqc.public_key[..]);
        let compose_pqc = pqc
            .public_key()
            .await
            .context("read the compose federation PQC public key (CIRISServer#380)")?;
        crate::identity_gate::check(&crate::identity_gate::IdentityFacts {
            engine_ed: &engine_ed,
            compose_ed: &compose_ed,
            engine_pqc,
            compose_pqc: &compose_pqc,
            key_id: &cfg.key_id,
            seed_path: &cfg.seed_path(),
            pqc_seed_path: &cfg.identity_dir.join("ml_dsa_65.seed"),
        })?;
        tracing::info!(
            key_id = %cfg.key_id,
            classical_seed = %cfg.seed_path().display(),
            pqc_seed = %cfg.identity_dir.join("ml_dsa_65.seed").display(),
            "identity gate: ONE federation identity, hybrid on both halves — these are \
             the two seeds any embedding host must build its Engine against \
             (CIRISServer#380)"
        );
    }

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
    let chat_node_signer = crate::node_key::held_node_edge_signer().unwrap_or(chat_node_signer);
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
        &chat_node_signer.key_id,
        &node_resolution.node_key_id,
        &cfg.data_dir.join("mls-state.kv"),
    )
    .await;
    // Released when this serve returns, cleanly or from a failed boot (Codex,
    // #689): the embedded restart flow can serve another identity in-process.
    let _mls_registration = crate::mls_state::Registration::new(&[
        &chat_node_signer.key_id,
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
        p if p.held_root_in_force() => {
            tracing::warn!(
                posture = ?p,
                "{}",
                p.banner().unwrap_or_else(|| {
                    "ROOT NOT ADOPTED — the previous root stays in force".to_string()
                })
            );
        }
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
    crate::memory_api::seed_identity_graph(&engine, "node").await;

    // Project persist's rich CEG state (owner-binding, owned nodes, the humanity
    // accord family + holders, canonical servers, every config:* value, and the
    // node's authored attestations) into the memory graph as typed, CEG-native
    // nodes + edges — so the client's Graph page is a contextual mesh of
    // AttestationCards, not a single lonely identity node (CIRISServer#127++).
    // Idempotent, version-safe, fail-secure (a projection error only logs).
    crate::memory_api::seed_ceg_graph(&engine).await;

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

    crate::compose_status::phase("edge_runtime");
    // ── ONE shared Reticulum edge runtime — the node's single federation
    //    transport identity. From here the node IS a Reticulum node. ───────────
    // Edge transport flags are boot-structural: built ONCE from the resolved
    // config:* snapshot (transport.node / transport.store_and_forward). Changing
    // them in CEG reconciles on the next boot.
    // CIRISServer#221 — in the fold, REUSE the agent's already-running edge
    // (`init_edge_runtime` installed it; `current_edge()` returns the `Arc<Edge>`)
    // instead of `build_edge`, which would bind a SECOND Reticulum transport on the
    // same `net.listen_addr` (:4242) — a hard "address in use" conflict with the
    // agent's transport. The reused edge is already `run()`ing, so the edge.run()
    // spawn below is skipped for `embedded`. Slice attach + read-API mount proceed
    // on the shared edge (the routing registries edge reads live per inbound frame).
    let edge: Arc<Edge> = if embedded {
        let edge = ciris_edge::current_edge().context(
            "CIRISServer#221 fold: embedded Engine present but current_edge() is None — \
             init_edge_runtime must run before serve_with_python_adapter",
        )?;
        // THE BLOB PLANE, on the Edge the agent built. `build_edge` below arms it
        // for a standalone node (`.blob_chunk_source` + `.scope_native_addressing`);
        // the fold's Edge was built by edge's own init, which arms neither — so an
        // embedded node could neither address a room body nor serve one
        // (2026-10-28: "NO scope address table is installed", both directions).
        // Set-once on the running Edge; a second serve in this process finds it
        // armed and says so.
        match edge.arm_fold_host(
            Arc::new(crate::backend::ServerBlobChunkSource::new(&engine)),
            Some(ciris_edge::scope_lifecycle::DEFAULT_CONVERGENCE_WINDOW),
        ) {
            Ok(()) => {
                tracing::info!(
                    convergence_secs =
                        ciris_edge::scope_lifecycle::DEFAULT_CONVERGENCE_WINDOW.as_secs(),
                    "fold: blob plane ARMED on the agent's Edge — chunk source set and \
                     scope-native addressing installed (scoped flows are one-hop, CC 5.4.6)"
                );
                spawn_scope_seal_loop(&edge);
            }
            Err(e) => tracing::warn!(
                error = %e,
                "fold: blob plane NOT armed on the agent's Edge (already armed by an \
                 earlier serve in this process, or no Reticulum transport) — room bodies \
                 are addressed and served only if an earlier arm succeeded"
            ),
        }
        // THE ROOM GROUPS, on the Edge the agent built (CIRISEdge#970, edge
        // v45). `init_edge_runtime` builds an Edge with none, so a call on an
        // agent-hosted node was refused `Plumbing("join_call needs the room
        // groups ...")`. Set-once, like the blob plane above.
        match edge.arm_room_groups(room_groups_for(&cfg.key_id)) {
            Ok(()) => {
                tracing::info!("fold: room groups ARMED on the agent's Edge — calls can join")
            }
            Err(e) => tracing::warn!(
                error = %e,
                "fold: room groups NOT armed on the agent's Edge (already set) — calls use \
                 the groups an earlier arm installed"
            ),
        }
        edge
    } else {
        Arc::new(
            build_edge(
                &engine,
                &cfg,
                initial_config.transport_node,
                initial_config.store_and_forward,
                &initial_config,
                Arc::clone(&signer),
                Arc::clone(&pqc),
            )
            .await?,
        )
    };

    crate::compose_status::phase("edge_slices");
    // ── Attach the slices the host can support (before running the Edge) ──────
    if caps.lens_store {
        // Observation slice: ingest handler on the shared Edge.
        LensCore::attach_handler(edge.as_ref(), Arc::clone(&engine))
            .await
            .map_err(|e| anyhow::anyhow!("attach lens ingest handler: {e}"))?;
    } else {
        tracing::warn!(
            min_gib = cfg.lens_store_min_gib,
            "disk below the lens-store minimum — running as a Reticulum relay node only \
             (no local corpus / read API); free up disk to the baked minimum"
        );
    }
    if cfg.slices.registry {
        compose_registry(&edge, &engine, &cfg).await?;
    }
    if cfg.slices.node {
        compose_node(&edge, &engine, &cfg).await?;
    }

    // The node's identity aggregate (CEG §5.6.8.8.2) for GET /v1/identity —
    // assembled ONCE at boot from the federation signing key + the RNS transport
    // identity (both stable). Captured before edge.run() consumes the Edge.
    // THE WIRE IDENTITY, not `cfg.key_id`. The split resolves ~370 lines above, so
    // on an agent-carrying node `cfg.key_id` is the ACTOR and this surface was
    // advertising it as the node's identity — the most public place to name the
    // wrong key. Every other transport-plane caller already reads `wire_identity()`
    // for exactly this reason; this one was missed.
    // The actor from THIS boot's resolution, falling back to the process-global for
    // the embedded path that set it during provisioning.
    let identity_actor: Option<String> = crate::node_key::actor_identity().map(str::to_owned);
    let identity_json = local_identity_json(
        &engine,
        edge.local_transport_pubkey(),
        &node_resolution.node_key_id,
        identity_actor.as_deref(),
    )
    .await
    .context("assemble /v1/identity aggregate")?;

    crate::compose_status::phase("transport_binding");
    // ── Self-publish this node's reticulum transport-tier binding ─────────────
    // (dest_hash + transport-tier Ed25519) into the federation directory, so a
    // peer can `prime_peer`-root this node even though a v7.0.0 explicit-hash
    // destination CANNOT announce (Leviculum `ExplicitHashCannotAnnounce`).
    // CIRISServer#376 (retired with edge v43): this node no longer publishes
    // its own route row. Edge's self-route producer (CIRISEdge#406) signs it as
    // the wire identity WITH the transit KEX pair; the server's copy carried no
    // pair and, asserted later at the same epoch, superseded edge's — so every
    // peer read "publishes no usable transit KEX pair" and refused to seal a
    // link (CC 5.3.3.5 E1).

    // ── Sealability twin (#227 S1): publish this node's SIGNED identity occurrence
    // (content-enc pubkeys from sealed custody) so peers can resolve + SEAL to it —
    // transport binding = how to REACH me, occurrence = how to SEAL to me. Best-effort,
    // idempotent (last-signed-wins re-assert each boot); the agent does nothing.
    publish_self_identity_occurrence(&engine, &edge, &cfg).await;

    crate::compose_status::phase("peering");
    // ── Directed-consent federation peering with Node B (ciris-status) ────────
    // Bidirectional replication A<->B is authorized by DIRECTED CONSENT
    // ATTESTATIONS (federation scope) + MUTUAL KEY REGISTRATION — NOT in-group
    // trust (B is out of the canonical CIRIS infrastructure community). Gated on
    // the optional CIRIS_PEER_B_KEY_ID + CIRIS_PEER_B_KEY_RECORD env (B's own
    // self-signed SignedKeyRecord as JSON, per the v8.8.0 admission gate); when
    // unset the node skips peering.
    // Built BEFORE edge.run() consumes the Edge: the ReplicationRuntime reuses
    // the SAME Reticulum transport, and `install_replication_routing` wires the
    // runtime's registry into the Edge's inbound dispatch (so B's replicated
    // health:liveness lands in A's corpus). The handle (an Arc) is held for the
    // node's lifetime AND shared with the CEG-driven reconcile loop below.
    let replication = setup_peer_replication(&engine, &edge).await?;

    // ── CEG-native trusted-peer boot prime (CIRISServer#221 companion) ────────
    // An explicit-hash canonical (v7.0.0, Leviculum ExplicitHashCannotAnnounce)
    // NEVER self-roots via the inbound admit-advisory path — it is the OUTBOUND
    // delivery target the node DIALS, so it must be rooted out-of-band via
    // `prime_peer`. `start_federation_delivery` primes on the embedded edge; the
    // node-composed runtime (the agent fold, serve_with_python_adapter) needs the
    // same, or the canonical stays knows_peer=false → coordinator error → 0
    // envelopes. Runs in BOTH the standalone node and the fold (edge is shared).
    // ── OFF the critical path (CIRISServer#501) ───────────────────────────────
    //
    // This is O(registered peers) — 385 primes against 715 directory keys on the
    // canonical — and `read_api_bind` is ~180 lines below, so awaiting it here made
    // time-to-serving scale with directory size. On a 2-vCPU host that was 33s of
    // boot during which the socket was bound and nothing was ever accepted.
    //
    // A worker floor alone would NOT have closed that: more workers shortens the
    // window but the read API still cannot bind until this returns. Spawning is
    // what makes time-to-serving independent of how large the directory grows.
    //
    // No new race: peers also become dialable progressively via announces in steady
    // state, so "some peers not yet rooted" is a condition every later stage
    // already tolerates. Priming only makes a peer dialable sooner.
    {
        let engine = Arc::clone(&engine);
        let edge = Arc::clone(&edge);
        tokio::spawn(async move { prime_trusted_peers(&engine, &edge).await });
    }

    // ── Canonical bootstrap boot prime (CIRISServer#238) ──────────────────────
    // The canonical's route row comes with the bundle (v4 seeds it at first
    // open); prime it from that binding's named destination and TRANSPORT
    // Ed25519 — the same entry `prime_trusted_peers` writes. Never the
    // federation key: the canonical's RNS identity is keystore-backed, and a
    // federation-key prime fails every link proof (InvalidProof — the edge v43
    // two-joiner race, 2026-10-20). See `prime_canonical_bootstrap_peers`.
    prime_canonical_bootstrap_peers(&engine, &edge).await;
    // The first-contact carry for a server-shaped node (CIRISServer#632 / CIRISEdge#671).
    crate::mesh_genesis::carry_allegiance_from_canonicals(&engine, &[]).await;

    // Key registration + peering are the boot's peak (+700 MB in ~10 s on a
    // copy of the canonical, almost all of it freed by here): return it
    // before the loops start allocating on top.
    crate::diag::trim_after("boot: peering done");

    // ── CEG-driven reconcile nudge ────────────────────────────────────────────
    // The peering API (POST /v1/federation/peering) NEVER touches the runtime — it
    // writes a consent:replication CEG object and fires this Notify so the
    // reconcile loop converges promptly instead of waiting for the next cadence
    // tick. When there is no runtime (no transport) the API still writes CEG; the
    // notify target is then `None`.
    // ONE Notify per consumer loop (hunt-dual-owner F1). A single shared Notify
    // with two parked waiters + `notify_one()` writers misroutes ~half the
    // wakeups (a peering write wakes the CONFIG loop and vice versa; the nudged
    // loop finds no change, the intended loop waits out its full cadence). One
    // signal per consumer keeps `notify_one`'s stored-permit semantics AND
    // deterministic routing: the peering API nudges the replication reconciler,
    // the config API nudges the config reconciler.
    // The SHARED handle, not a private one: every path that authors a consent
    // grant nudges `replication_reconcile::nudge`, and it must reach the loop
    // this node actually runs (see `nudge_cell`).
    let replication_notify = crate::replication_reconcile::nudge_handle();
    let config_notify = Arc::new(tokio::sync::Notify::new());

    // ── Mesh control-plane relay, remote half (#128 Phase D — C3) ─────────────
    // Register the RNS control RESPONDER on the shared Edge BEFORE `edge.run()`
    // consumes it (registration is `&self`; the run loop's inbound dispatcher
    // invokes the handler inline). Kind 0x0000_0001 — CIRISServer's CC 0.7
    // Tier-2 allocation (WIRE_VOCABULARY_KINDS.md). The responder's v1 dispatch
    // router does not exist yet at this point in boot, so it rides an
    // Arc<OnceLock<Router>> the read-API block below fills; a relay arriving in
    // the boot gap gets an honest 503 (never a drop). This makes every owned
    // node ADMINISTRABLE over RNS by its owner's signature.
    let mesh_dispatch_router: Arc<std::sync::OnceLock<axum::Router>> =
        Arc::new(std::sync::OnceLock::new());
    let mesh_responder = Arc::new(crate::mesh_relay::MeshControlResponder::new(
        Arc::clone(&engine),
        node_code.key_id.clone(),
        Arc::clone(&mesh_dispatch_router),
    ));
    crate::mesh_relay::register_mesh_control_handler(&edge, Arc::clone(&mesh_responder));
    crate::edge_hooks::register(&edge);

    // edge v8.2.0 (CIRISEdge#249) makes `Edge::run` take `self: Arc<Self>`, so
    // the composition root can now retain a live `Arc<Edge>` ACROSS the run loop
    // — the enabler for the C1 initiator leg. All the pre-run captures above
    // (`local_transport_pubkey`, `setup_peer_replication`, the swarm runtime,
    // the mesh responder registration) took `&edge` before this point and are
    // done; from here `edge` (already an `Arc<Edge>` — freshly built + wrapped, or
    // the reused embedded edge per #221) is shared between the run task and the
    // requester.

    // The local SEND leg (C1's mesh hop) — the Phase E INITIATOR leg, now LIVE.
    // `target == self` short-circuits into the in-process responder (edge does
    // not loop a send back to its own destination); every OTHER owned target
    // sends for real over RNS via `send_opaque_request` on the retained
    // `Arc<Edge>` (FSD §6). This retires the v8.0.0 `local_only_requester` stub
    // that 502'd cross-node sends while edge's `run(self)` consumed the Edge.
    // ADD A DEVICE (CIRISServer#177): the device-join answerer on this node's
    // edge (A's side) and the send handle (B's side).
    crate::add_device::register_answerer(&edge);
    crate::add_device::set_edge(Arc::clone(&edge));
    let mesh_requester = crate::mesh_relay::edge_mesh_requester_with_loopback(
        Arc::clone(&edge),
        node_code.key_id.clone(),
        Arc::clone(&mesh_responder),
    );

    // ── The MESH-CONFIG consumer refresh loop (CIRISServer#365) ───────────────
    // The FEDERATION-scoped sibling of the loop above, and a different plane
    // entirely: `config:*` is what this node's OWNER set (SELF, #324);
    // `mesh_config:{key}` is what a subscribed TRUST ROOT set, folded
    // most-restrictive across roots with expired rows dropped at read time.
    //
    // It exists because #365 found the plane operable and NOT EFFECTIVE — nine
    // keys, and this repo had a caller for none, so an operator could set a
    // relief, watch it admit, watch its TTL count down, and change nothing. Two
    // consumers read this handle below: the lens read API's serve fidelity
    // (`backpressure.summary_only`) and the HTTP trace-ingest relay
    // (`feature.trace_replication`). It folds once here, so the first request
    // already sees the plane, and re-folds on its own cadence, which is what
    // makes an expiring relief actually expire.
    let (mesh_config_sd_tx, mesh_config_sd_rx) = watch::channel(false);
    // THE NODE KEY, not `cfg.key_id`. Trust-root relief is addressed to the key
    // the mesh knows this node by, and on an agent-carrying split node
    // `cfg.key_id` is the ACTOR — so a node asked to slow down would have read
    // its own default and ignored the relief filed for it. Same substitution as
    // `publish_self_transport_destination` a few hundred lines down, and the
    // same defect class this release exists to close.
    let mesh_config_subject = crate::node_key::wire_identity()
        .unwrap_or(&cfg.key_id)
        .to_owned();
    let (mesh_config_effect, mesh_config_join) = crate::mesh_config_effect::spawn(
        Arc::clone(&engine),
        mesh_config_subject,
        mesh_config_sd_rx,
    )
    .await;

    // ── The background-work bound, governed by `load.ceiling` ────────────────
    // CC 4.2.1's graded "do less work" tier. A trust root relieves this node by
    // lowering the ceiling; the node never sets it for itself (CIRISServer#503
    // was withdrawn on exactly that point). `govern` follows the plane so an
    // expiring relief actually restores the ceiling rather than leaving the
    // node throttled until the next boot.
    let background =
        crate::background_scheduler::BackgroundScheduler::from_config(&mesh_config_effect);
    tracing::info!(
        max_concurrent_tasks = background.granted(),
        "background scheduler bound (load.ceiling)"
    );
    {
        let sched = Arc::clone(&background);
        let effect = mesh_config_effect.clone();
        tokio::spawn(async move { crate::background_scheduler::govern(sched, effect).await });
    }

    // ── The responsible-USER signer for POST /v1/setup/claim-remote is no longer
    //    resolved at boot (it would be absent on a fresh node — the fed-ID is minted
    //    DURING the first-run wizard). The claim-remote router resolves it at request
    //    time from the conventional user-seed path; see `resolve_user_signer`. ─────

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
        edge.reticulum_transport(),
        // CIRISEdge#499 — the host drives the scope-address plane it armed: a
        // keyed room is installed, advanced on every epoch, sealed on the
        // cadence loop below.
        edge.scope_lifecycle().cloned(),
    );
    let pair_rooms_join = pair_room_driver.spawn(pair_rooms_sd_rx);
    let read = {
        let read = LensCore::read_api_with_extra_at_fidelity(
            Arc::clone(&engine),
            cfg.read_api_addr(),
            PeerAcl::AllowAll,
            ScoringConfig::default(),
            UxConfig::api_only("/lens/api/v1"),
            // /v1/identity + the full fabric auth surface (CIRISServer#9). All
            // auth routers merge onto the one read-API listener. Federation-
            // signed control routes default to HybridPolicy::Strict (no
            // classical-only path).
            {
                use ciris_persist::prelude::HybridPolicy;
                let strict = HybridPolicy::Strict;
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
                                ciris_persist::federation::types::SignedKeyRecord,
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
                    .merge(crate::mesh_relay::router(
                        Arc::clone(&engine),
                        format!("{}-user", cfg.keystore_alias),
                        crate::user_seed_dir(&cfg),
                        Some(mesh_requester.clone()),
                        crate::mesh_relay::RELAY_TIMEOUT_MS,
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
                        replication
                            .as_ref()
                            .map(|_| Arc::clone(&replication_notify)),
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
                    .merge(crate::admin_ops::router(Arc::clone(&engine)))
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
                    .merge(crate::mesh_config_surface::router(Arc::clone(&engine)))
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
                    .merge(crate::commons_surface::router(
                        Arc::clone(&engine),
                        this_node.clone(),
                    ))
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
                    .merge(crate::safety::router(
                        Arc::clone(&engine),
                        strict,
                        // The node's substrate_persist producer identity — authors
                        // the reserved content_class flag POST /v1/safety/flag emits.
                        Some(Arc::clone(&substrate_signer)),
                    ))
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
                        edge.scope_lifecycle().cloned(),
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
                    .merge(crate::federation_surface::router(
                        Arc::clone(&engine),
                        Arc::clone(&edge),
                    ))
                    // QA call routes (0.5.245): mounted only under
                    // CIRIS_QA_CALLS=1, owner-gated — the cross-NAT A/V step's
                    // HTTP door onto edge's call API.
                    .merge(crate::qa_call::router(
                        Arc::clone(&engine),
                        Arc::clone(&edge),
                    ))
                    // MEMBER CALLS (CIRISServer#859, 0.5.246): join as the
                    // person, the frames socket, call state, receive caps.
                    .merge(crate::call_routes::router(
                        Arc::clone(&engine),
                        Arc::clone(&edge),
                    ))
                    // The receipt's canonical door (CIRISServer#369's other half):
                    // a producer asks what this node holds for one agent hash.
                    .merge(crate::trace_receipt::router(Arc::clone(&engine)))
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
                    .merge(crate::operator_surface::trace_plane_router(
                        Arc::clone(&engine),
                        this_node.clone(),
                        Some(edge.metrics()),
                        mesh_config_effect.clone(),
                    ))
                    // MEMORY READ SURFACE (agent-compat Memory + GraphMemory cards):
                    // GET /v1/memory/stats, GET /v1/memory/timeline, POST /v1/memory/query,
                    // GET /v1/memory/{node_id}, GET /v1/memory/{node_id}/edges. Projects
                    // the cirisgraph_nodes / cirisgraph_edges SQLite tables onto the
                    // client's wire contract so both cards work in server mode.
                    // For the node's host or its owner (`auth::operator_gate`), not
                    // the network: on a node with an agent this is private. Was public,
                    // same posture as
                    // federation_peers and the health endpoint).
                    .merge(crate::memory_api::router(Arc::clone(&engine)))
                    // GET /v1/telemetry/logs — the node's own logs for the client
                    // Logs screen (tails <home>/logs/ciris-server.log*). Read-only.
                    .merge(crate::telemetry_logs::router(
                        Arc::clone(&engine),
                        cfg.home.join("logs"),
                    ))
                    // GET /v1/telemetry/otlp/metrics — edge's telemetry as OTLP
                    // JSON, operator-gated like the logs (the client's call "?"
                    // panel reads the per-leg series from here).
                    .merge(crate::telemetry_otlp::router(
                        Arc::clone(&engine),
                        edge.metrics(),
                        this_node.clone(),
                    ))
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
                    ))
                    // TRANSPARENCY: stamp `X-CIRIS-Delegation` on every response to a
                    // `dgrant:` caller so a delegated actor always sees its live
                    // authority (scope/purpose/expiry/attestation) — no silent scope.
                    .layer(axum::middleware::from_fn(
                        crate::delegation_transparency::attach_delegation_header,
                    ));
                // #128 Phase D (C3 dispatch): hand the mesh control responder the
                // SAME merged v1 router HTTP serves — the RNS path and the HTTP
                // path execute identical handler code (RNS_CONTROL_RELAY.md §5.4
                // "reuse, do not fork"). The responder's closed allow-list is
                // enforced BEFORE any dispatch, so mounting the full surface here
                // widens nothing.
                let _ = mesh_dispatch_router.set(r.clone());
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
                crate::trace_plane_watch::spawn(Arc::clone(&engine), crate::ingest_http::held());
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
            },
            // CIRISServer#365 — `backpressure.summary_only`, the serve path's
            // half. The frozen `/lens/api/v1/*` read API is the ONE row-serving
            // surface this build mounts, and under a trust root's backpressure
            // relief it thins each row to its summary (identity, detector,
            // severity, timestamp) and withholds the opaque per-score payload,
            // marking that it did so. Invoked PER REQUEST off the live fold, so
            // the relief arrives — and expires — with no restart.
            //
            // lens-core reads no mesh-config plane of its own: it is handed a
            // verdict. Deciding what an UNREADABLE plane means belongs to the
            // half that reads it, and it means `Full` — the owner default, and
            // what this API served before the knob existed.
            Some({
                let effect = mesh_config_effect.clone();
                Arc::new(move || match effect.serve_fidelity() {
                    crate::mesh_config_effect::ServeFidelity::Full => {
                        ciris_lens_core::RowFidelity::Full
                    }
                    crate::mesh_config_effect::ServeFidelity::SummaryOnly => {
                        ciris_lens_core::RowFidelity::SummaryOnly
                    }
                }) as ciris_lens_core::ServeFidelityProvider
            }),
        )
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
    crate::compose_status::phase("edge_run");
    // ── Run the one shared Edge (a single Reticulum transport per node) ───────
    // CIRISServer#221: in the fold the embedded edge is ALREADY `run()`ing (the
    // agent spawned it from init_edge_runtime) — spawning a second run loop on the
    // same Edge would double-drive one transport. Skip it; the standalone node runs it.
    let (edge_shutdown_tx, edge_shutdown_rx) = watch::channel(false);
    let edge_join = if embedded {
        drop(edge_shutdown_rx);
        None
    } else {
        let edge_run = Arc::clone(&edge);
        Some(tokio::spawn(
            async move { edge_run.run(edge_shutdown_rx).await },
        ))
    };

    // A device its owner's roster releases wipes itself and starts over
    // unclaimed (steward, 2026-10-29): watch for the landed eviction.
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
    crate::compose_status::phase("replication_loop");
    // ── The CEG-driven replication reconcile loop ─────────────────────────────
    // Converges the live ReplicationRuntime to the corpus's consent:replication
    // objects (the desired topology). Driven by a cadence tick
    // (CIRIS_SERVER_REPLICATION_RECONCILE_SECS, default 30) AND the Notify the
    // peering API fires after a CEG write. Spawned only when a runtime exists.
    let (reconcile_sd_tx, reconcile_sd_rx) = watch::channel(false);
    let reconcile_join = replication.as_ref().map(|runtime| {
        crate::replication_reconcile::spawn(
            Arc::clone(&engine),
            // THIS NODE (never the alias, never the agent): the consent healer
            // reads grants made FOR it, and every other read folds all of this
            // node's keys from it (`peer::own_keys_of_this_node`).
            this_node.clone(),
            Arc::clone(runtime),
            Arc::clone(&replication_notify),
            config_rx.clone(),
            reconcile_sd_rx,
        )
    });

    // Being found follows the live canonical roster: a node that announced before
    // announcing carried this consent, a canonical added since, a first try that
    // failed. It reads the config each pass, so an announce after boot joins in.
    {
        let engine = Arc::clone(&engine);
        let node = this_node.clone();
        let config = config_rx.clone();
        crate::workload::spawn_loop("announce_consent", async move {
            let mut cadence = crate::loop_cadence::Cadence::new(
                "announce_consent",
                crate::announced_relay::RELAY_REFRESH,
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
                        crate::replication_reconcile::nudge("traces turned off");
                        traces_consented.clear();
                    }
                    sharing_traces = Some(now);
                }
                if sharing_traces == Some(true) {
                    let before = traces_consented.len();
                    crate::peer::consent_to_share_traces(&engine, &node, &mut traces_consented)
                        .await;
                    if traces_consented.len() != before {
                        crate::replication_reconcile::nudge("traces: consent written");
                    }
                }
                let announced = config.borrow().announce_ownership;
                if announced {
                    let before = consented.len();
                    crate::peer::consent_to_be_found(&engine, &node, &mut consented).await;
                    if consented.len() != before {
                        crate::replication_reconcile::nudge(
                            "announced: the roster gained a canonical",
                        );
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
    if let (Some(lifecycle), crate::mls_state::Posture::Durable { .. }) =
        (edge.scope_lifecycle(), &mls_posture)
    {
        let store = crate::mls_state::store_for(&chat_node_signer.key_id);
        let groups =
            ciris_edge::mls::CohortGroups::new(store.clone(), chat_node_signer.key_id.clone());
        let dir = engine.federation_directory();
        let lens = ciris_edge::contact::PersistLens::new(&*dir);
        let report =
            ciris_edge::mls::readdress_persisted_rooms(&store, &groups, lifecycle, &lens, None)
                .await;
        tracing::info!(
            installed = report.installed.len(),
            skipped = report.skipped.len(),
            rooms = ?report
                .installed
                .iter()
                .map(|ciris_edge::mls::InstalledRoom { room, epoch, members }| {
                    format!("{room}@{epoch}x{members}")
                })
                .collect::<Vec<_>>(),
            skipped_why = ?report.skipped,
            "MLS state: persisted rooms re-addressed at boot (CIRISEdge#676)"
        );
    }

    // THE SELF ROOM'S DRIVER (CIRISEdge#646 / CIRISServer#622). Nobody creates
    // a self room by asking: it must appear the moment an identity owns a
    // second device. Edge owns the rule (`self_room::decide`); this owns the
    // IO, the same split as the lifecycle's verbs above. Without this loop a
    // self file's ROW crosses (persist `send_set_for` since v46.3.0) and its
    // BYTES have nowhere to be fetched from — the last rung under "my stuff on
    // my other devices", and the one the FSD says is ours.
    let self_room_join = {
        let drive_state = crate::self_room_drive::SelfRoomState {
            engine: Arc::clone(&engine),
            node_signer: Arc::clone(&chat_node_signer),
            user_seed_dir: crate::user_seed_dir(&cfg),
            lifecycle: edge.scope_lifecycle().cloned(),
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
                {
                    let node = crate::node_key::wire_identity()
                        .map_or_else(|| room_escape_node.clone(), str::to_owned);
                    match crate::room_takedown::sweep(&engine_for_roster, &node).await {
                        Ok(r) if r.finalized > 0 || r.waiting > 0 => tracing::debug!(
                            seen = r.seen,
                            applied = r.applied,
                            waiting = r.waiting,
                            finalized = r.finalized,
                            "room takedowns: swept"
                        ),
                        Ok(_) => {}
                        Err(e) => tracing::warn!(
                            error = %e,
                            "room takedowns: the sweep could not read the rooms — next tick"
                        ),
                    }
                }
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

    crate::compose_status::phase("retention_loop");
    let (retention_sd_tx, retention_sd_rx) = watch::channel(false);
    let retention_join = {
        let cfg = crate::retention_loop::RetentionConfig::from_resolved(&initial_config);
        tracing::info!(
            cadence_secs = cfg.cadence.as_secs(),
            max_age_days = ?cfg.policy.max_age_days,
            max_disk_gb = ?cfg.policy.max_disk_gb,
            audit_log_max_age_days = ?cfg.policy.audit_log_max_age_days,
            "retention loop spawned (local-store eviction; bounds HOT from config:* retention.*)"
        );
        crate::retention_loop::spawn(
            Arc::clone(&engine),
            config_rx.clone(),
            retention_sd_rx,
            Some(Arc::clone(&background)),
        )
    };

    // ── SAME-KEY EQUIVOCATION DETECTOR (CIRISServer#350, CC 6.1.1 N4) ────────
    // Compares the live rows this node already holds and emits the `hard_case`
    // N4 specifies when ONE key signed two different claims about one subject at
    // one signed instant. NOT gated on `lens_store`: it reads the federation
    // corpus every node carries, not the trace corpus. Detection only — no
    // consensus, no automatic penalty (see the module doc).
    let _equivocation = crate::equivocation::spawn(
        Arc::clone(&engine),
        crate::equivocation::DetectorConfig::from_env(),
    );

    // ── ADAPTER SEAM (start + run_lifecycle) ──────────────────────────────────
    // Mirror of the agent adapter contract: `start()` is the one-shot setup run
    // BEFORE the long-running lifecycle, then `run_lifecycle(agent_task)` runs as
    // a supervised background task that returns when its shutdown watch flips to
    // `true`. NoopAdapter's defaults make both no-ops, so the default boot is
    // unchanged.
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

    // Long-lived responses (the ring SSE, call sockets) end on this, so the
    // drain below has nothing that never finishes.
    crate::node_control::begin_stopping();
    if let Some(read) = read {
        // Drains: every request already inside completes and its response is
        // written before the listener closes (bounded: lens-core DRAIN_BUDGET);
        // the handle logs the count.
        read.shutdown().await.context("shutdown lens read API")?;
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
    let _ = reconcile_sd_tx.send(true);
    if let Some(join) = reconcile_join {
        stop_step("replication reconciler", join).await;
    }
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
    let _ = retention_sd_tx.send(true);
    stop_step("retention loop", retention_join).await;
    // Tear down the mesh-config consumer refresh loop (CIRISServer#365). Its
    // readers (the read API, the ingest router) are already gone by here.
    let _ = mesh_config_sd_tx.send(true);
    stop_step("mesh-config consumer", mesh_config_join).await;
    // Tear down the CEG-driven config reconcile loop (Server 0.5 Phase 2).
    let _ = config_sd_tx.send(true);
    stop_step("config reconciler", config_reconcile_join).await;
    let _ = edge_shutdown_tx.send(true);
    // `None` in the #221 fold — the agent owns the edge's run loop (init_edge_runtime).
    if let Some(edge_join) = edge_join {
        // The step that hung: edge's `run` joins transport tasks that do not
        // all observe its shutdown signal (CIRISEdge, filed from #568). When
        // it outlives the budget the handle is aborted so the runtime's own
        // shutdown is not held by it either.
        let edge_join_abort = edge_join.abort_handle();
        if stop_step("edge run loop", edge_join).await.is_none() {
            edge_join_abort.abort();
        }
    }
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

async fn publish_self_identity_occurrence(engine: &Arc<Engine>, edge: &Edge, cfg: &ServerConfig) {
    use ciris_keyring::self_enc_keys::SelfEncKeys;
    use ciris_verify_core::transport_binding::produce_signed_identity_occurrence;

    // An AGENT never publishes a route (2026-10-28 audit; edge#888: a stale
    // agent route broke a live pair). This row is the ENGINE's `{key, key}`
    // occurrence carrying the Reticulum transport binding, and on a split home
    // the engine is the agent while the transport is the node's. The node is
    // reached through its own rows instead — edge's signed TransportDestination
    // under the wire identity, and its content occurrence under its owner
    // (`backend::provision_engine_occurrence`) — so a split home publishes none.
    if crate::node_key::held_node_signer().is_some() {
        tracing::info!(
            "self identity-occurrence NOT published — this is a split home, and the engine \
             is the agent, which carries no route; the node's own rows reach it"
        );
        return;
    }
    let key_id = cfg.key_id.as_str();
    let Some(transport_pubkey) = edge.local_transport_pubkey() else {
        tracing::debug!(
            key_id,
            "no Reticulum transport identity — skipping self identity-occurrence publish"
        );
        return;
    };

    // The occurrence's transport_destination MUST carry the NAMED Reticulum dest hash
    // — `sha256(name_hash("ciris"."edge") || sha256(x25519||ed25519)[..16])[..16]` — the
    // one `verify_transport_binding` recomputes per §5.6.8.8.1.1 and the one edge
    // announces + listens on for mesh-routed delivery (`local_named_dest_hash`). NOT
    // `edge.local_dest_hash()`, which is the *explicit* hash `sha256(fed_pubkey)[..16]`
    // (v7.0.0 direct-dial) — that mismatches the gate's recompute (DestinationHashMismatch,
    // field-reported on 0.5.100) and blocks inbound sealing. Computed here with the gate's
    // own `compute_destination_hash` so the two are byte-identical by construction (the
    // 0.5.100 e2e used this same fn to BUILD the envelope, which is why it never caught
    // the divergence — the bug lived only in the local_dest_hash() call this replaces).
    let Some(named_dest_hash) = ciris_verify_core::transport_binding::compute_destination_hash(
        "ciris",
        &["edge".to_string()],
        &transport_pubkey[0..32],
        &transport_pubkey[32..64],
    ) else {
        tracing::warn!(
            key_id,
            "could not compute the named RNS destination hash for the self occurrence — \
             skipping (peers cannot seal until this publishes)"
        );
        return;
    };

    // Content-enc pubkeys from CUSTODY (never a raw seed in this function).
    let enc = match SelfEncKeys::open(cfg.keystore_alias.clone(), cfg.identity_dir.clone())
        .and_then(|k| k.enc_pubkeys())
    {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(
                key_id,
                error = %e,
                "self content-enc pubkeys unavailable from the keyring — this node cannot be \
                 SEALED to until the sealed federation seed opens (peers will resolve None)"
            );
            return;
        }
    };

    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    // Millisecond-exact on purpose: the envelope below renders `asserted_at` at
    // millisecond precision, and persist v44.4.0's signed door
    // (`same_instant_ms`) refuses any typed row whose instant carries
    // sub-millisecond digits as "typed asserted_at diverges from the signed
    // envelope" — a nanosecond `Utc::now()` here left the node's own
    // self-occurrence unpublished every boot (found adopting CIRISServer#596).
    let now = ms_exact(chrono::Utc::now());
    // Envelope member names byte-match persist's admission parse + the producer the
    // gate verifies (verify_signed_identity_occurrence). app_name/aspects are edge's
    // RNS destination constants ("ciris"."edge") — the gate recomputes dest_hash from
    // (app_name, aspects, x25519, ed25519) and must land on edge's own hash.
    let tb_env = serde_json::json!({
        "reticulum_x25519_pubkey": b64.encode(&transport_pubkey[0..32]),
        "reticulum_ed25519_pubkey": b64.encode(&transport_pubkey[32..64]),
        "destination_hash": b64.encode(named_dest_hash),
        "app_name": "ciris",
        "aspects": ["edge"],
    });
    let mut envelope = self_occurrence_envelope(
        key_id,
        &tb_env,
        &enc.x25519_base64,
        &enc.ml_kem_768_base64,
        now,
    );
    // A harness node's occurrence lapses with its identity (0.5.247). Signed in
    // the envelope and mirrored on the typed row below; absent in production.
    let valid_until = crate::identity_ttl::valid_until();
    if let Some(v) = crate::identity_ttl::valid_until_str() {
        envelope["valid_until"] = serde_json::Value::from(v);
    }

    // Sign with the node's own hybrid identity (the build_self_key_record pattern);
    // attesting_key_id == identity_key_id == this node's registered key, so the
    // gate's signer_acts_for is satisfied by the identity's own key.
    let signed = async {
        // NOTE (CIRISServer#313): the occurrence is deliberately NOT converted to
        // the EngineSelfSigner here. Fixing only the signature would make the
        // occurrence PUBLISH while still carrying PHANTOM `encryption_pubkeys`
        // (from SelfEncKeys below), which the fold node cannot open content sealed
        // to — a worse reverse-path failure than not publishing. The occurrence
        // needs BOTH halves fixed together (engine signature + enc pubkeys derived
        // from the engine seed), which requires a persist `engine.self_enc_pubkeys()`
        // accessor. Until then this stays on the historical path.
        let ed: Arc<dyn HardwareSigner> = Arc::from(federation_signer(cfg)?);
        let pqc: Arc<dyn PqcSigner> = federation_pqc_signer(cfg)?;
        let identity = ciris_verify_core::self_at_login::HardwareRootedIdentity::new(
            cfg.key_id.clone(),
            ed,
            pqc,
        )
        .map_err(|e| anyhow::anyhow!("node self-signer identity: {e}"))?;
        let (signed_envelope, signature) = produce_signed_identity_occurrence(&identity, envelope)
            .await
            .map_err(|e| anyhow::anyhow!("produce signed identity occurrence: {e}"))?;
        anyhow::Ok((signed_envelope, signature))
    }
    .await;
    let (signed_envelope, signature) = match signed {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(key_id, error = %e, "could not sign the self identity occurrence");
            return;
        }
    };

    let row = ciris_persist::federation::IdentityOccurrence {
        identity_key_id: key_id.to_string(),
        occurrence_key_id: key_id.to_string(),
        device_class: "agent".to_string(),
        hardware_attestation: None,
        asserted_at: now,
        valid_until,
        encryption_pubkeys: Some(ciris_persist::federation::EncryptionPubkeys {
            x25519_base64: enc.x25519_base64.clone(),
            ml_kem_768_base64: enc.ml_kem_768_base64.clone(),
        }),
        transport_binding: Some(
            ciris_persist::federation::types::OccurrenceTransportBinding {
                reticulum_x25519_pubkey_base64: b64.encode(&transport_pubkey[0..32]),
                reticulum_ed25519_pubkey_base64: b64.encode(&transport_pubkey[32..64]),
                destination_hash_base64: b64.encode(named_dest_hash),
                app_name: "ciris".to_string(),
                aspects: vec!["edge".to_string()],
            },
        ),
        persist_row_hash: String::new(),
    };
    match engine
        .federation_directory()
        .put_identity_occurrence(ciris_persist::federation::SignedIdentityOccurrence {
            identity_occurrence: row,
            attesting_key_id: key_id.to_string(),
            signed_envelope,
            signature,
        })
        .await
    {
        Ok(()) => tracing::info!(
            key_id,
            "published this node's SIGNED self identity-occurrence (content-enc pubkeys from \
             sealed custody) — peers can now resolve + SEAL to this node (#227 S1)"
        ),
        Err(e) => tracing::warn!(
            key_id,
            error = %e,
            "could not publish the signed self identity-occurrence — peers cannot seal to this \
             node until it is admitted"
        ),
    }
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
    let mut own = vec![edge.signer_key_id().to_string()];
    if let Some(actor) = crate::node_key::actor_identity() {
        if !own.iter().any(|k| k == actor) {
            own.push(actor.to_string());
        }
    }
    if let Some(held) = crate::node_key::held_node_signer() {
        let node = held.derived_key_id();
        if !own.contains(&node) {
            own.push(node);
        }
    }
    own
}

async fn prime_trusted_peers(engine: &Engine, edge: &Edge) {
    use ciris_persist::federation::self_at_login::BindingProvenance;
    let Some(transport) = edge.reticulum_transport() else {
        tracing::debug!("trusted-peer prime: no Reticulum transport on this build — skipping");
        return;
    };
    let dests = match engine
        .federation_directory()
        .list_all_transport_destinations()
        .await
    {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "trusted-peer prime: list_all_transport_destinations failed — skipping");
            return;
        }
    };
    // Trusted = Rooted-provenance rows only. Group per peer key_id;
    // `resolve_reticulum_prime_binding` selects the reticulum entry carrying the
    // transport-tier Ed25519 (paired with the dest-hash) for that peer.
    let mut trusted: std::collections::BTreeMap<
        String,
        Vec<ciris_persist::federation::TransportDestination>,
    > = std::collections::BTreeMap::new();
    for d in dests {
        if d.binding_provenance == BindingProvenance::Rooted {
            trusted
                .entry(d.occurrence_key_id.clone())
                .or_default()
                .push(d);
        }
    }
    let mut primed = 0usize;
    let mut refused = 0usize;
    let directory = engine.federation_directory();
    let own = own_key_ids(edge);
    for (i, (key_id, peer_dests)) in trusted.iter().enumerate() {
        // Our own published transport row is Rooted too; it must not become a
        // peer entry (CIRISServer#607 — see `own_key_ids`).
        if own.iter().any(|k| k == key_id) {
            continue;
        }
        // Tokio only reschedules at an await that actually PENDS. Every await in
        // this loop can resolve ready (cached lookup, in-memory transport), so
        // without an explicit yield the loop owns its worker until the last peer —
        // which is how one saturated worker starved the accept loop on a 2-vCPU
        // host. Yielding hands the scheduler a gap per batch; boot prime is
        // background work and can afford to be interleaved.
        if i > 0 && i % PRIME_YIELD_EVERY == 0 {
            tokio::task::yield_now().await;
        }
        // ── E6 hardening (CIRISServer#318) — do NOT dial-trust on the stored
        //    `binding_provenance == Rooted` flag ALONE. `Rooted` is the
        //    back-compat DEFAULT (an untagged / NULL-provenance row reads as
        //    Rooted, persist BindingProvenance), and injecting a rooted transport
        //    peer is a real authorization (it makes `key_id` a dialable delivery
        //    target). So require that THIS node actually holds a verified identity
        //    KeyRecord for the peer before priming: a Rooted transport row for a
        //    key we have never admitted (a stray/defaulted/DB-injected row) is
        //    refused, not silently rooted.
        //
        //    NOTE: the cryptographic transport↔identity binding is verified UPSTREAM
        //    — edge sets `Rooted` only on a `Confirmed` announce verdict (the key
        //    verified against `federation_keys`); the soundness of THAT verdict is
        //    tracked in CIRISEdge#393 (E3). A prime-time re-anchoring of each peer
        //    to the accord trust root (persist `root_binding`) is the stronger gate
        //    but is not yet callable here — persist's `root_binding` is generic over
        //    a concrete directory and this path holds only `Arc<dyn …>`; tracked as
        //    a persist follow-up (a `&dyn`-friendly rooting entry).
        match directory.lookup_public_key(key_id).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                tracing::warn!(
                    peer = %key_id,
                    "trusted-peer prime: Rooted transport row for a key with NO admitted \
                     federation_keys record — REFUSING to root an unheld/unverified key (E6)"
                );
                refused += 1;
                continue;
            }
            Err(e) => {
                tracing::warn!(peer = %key_id, error = %e,
                    "trusted-peer prime: key lookup failed — skip (fail-closed)");
                refused += 1;
                continue;
            }
        }
        match crate::federation_delivery::resolve_reticulum_prime_binding(peer_dests) {
            Ok(Some((dest_hash, identity))) => {
                if let Err(e) = transport.prime_peer(key_id, dest_hash, identity).await {
                    // edge v43.1.0: the identity does not reproduce the
                    // destination (peer_binding_prime_refused) — never root it.
                    tracing::warn!(peer = %key_id, error = %e,
                        "trusted-peer prime: edge REFUSED the binding — skip");
                    refused += 1;
                    continue;
                }
                primed += 1;
                // DEBUG, not INFO, and one transport call rather than three. The
                // pair of `knows_peer` probes existed only to fill two log fields,
                // so per peer this paid two extra transport round-trips and an INFO
                // line with a hex allocation — 385 of each on the canonical, which
                // is the bulk of a 68 MB/day log. The SUMMARY below stays INFO: the
                // count is the operational fact, not each peer.
                tracing::debug!(
                    peer = %key_id,
                    "trusted-peer boot prime: rooted (provenance=Rooted + admitted key)"
                );
            }
            Ok(None) => tracing::debug!(
                peer = %key_id,
                "trusted-peer prime: Rooted row(s) but no reticulum transport binding — skip"
            ),
            Err(e) => tracing::warn!(
                peer = %key_id,
                error = %e,
                "trusted-peer prime: binding decode failed — skip"
            ),
        }
    }
    tracing::info!(
        trusted_peers = trusted.len(),
        primed,
        refused,
        "trusted-peer boot prime complete — rooted only peers with an admitted identity key \
         (E6: no silent flag-trust; unheld-key rows refused)"
    );
}

/// Boot-prime the canonical bootstrap peer(s) — CIRISServer#238.
///
/// A canonical's route arrives with the bundle (v4 seeds the serve nodes'
/// signed `transport_destination` rows at first open), so it is primed from
/// that published binding: its NAMED destination and its TRANSPORT Ed25519
/// (`resolve_reticulum_prime_binding`). Never the KeyRecord's federation key —
/// the canonical's RNS identity is keystore-backed and proves links with its
/// transport key, so a federation-key prime fails every link proof. A canonical
/// with no published binding is not primed. Runs in BOTH the standalone node and
/// the agent fold.
async fn prime_canonical_bootstrap_peers(engine: &Engine, edge: &Edge) {
    let Some(transport) = edge.reticulum_transport() else {
        tracing::debug!("canonical prime: no Reticulum transport on this build — skipping");
        return;
    };
    let hints = match engine.canonical_bootstrap_hints().await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "canonical prime: canonical_bootstrap_hints failed — skipping");
            return;
        }
    };
    let canonical_key_ids = crate::federation_delivery::distinct_canonical_key_ids(&hints);
    let mut primed = 0usize;
    let own = own_key_ids(edge);
    for key_id in &canonical_key_ids {
        // On the canonical node ITSELF the hint list names this node. It is NOT
        // primed: a self-entry in the peers map turns every inbound link into a
        // link "from ourselves" and the responder replies to its own key
        // (CIRISServer#607 — see `own_key_ids`).
        if own.iter().any(|k| k == key_id) {
            tracing::info!(
                canonical = %key_id,
                "canonical prime: this node IS that canonical — not priming itself as a peer \
                 (CIRISServer#607)"
            );
            continue;
        }
        // THE LINK KEY IS THE PEER'S TRANSPORT ED25519, NEVER ITS FEDERATION KEY.
        //
        // This used to inject the KeyRecord's federation Ed25519 as the link-proof
        // key, on the old premise that transport and federation share the Ed25519
        // half. They have not since RNS identities became keystore-backed: the
        // canonical proves links with its keystore transport identity, so a peer
        // primed with the federation key fails EVERY link proof (InvalidProof).
        // Dormant while this branch found no published binding; bundle v4 seeds
        // the canonical's route row at first open (edge v43), and it raced
        // `prime_trusted_peers` for the same peers-map entry — last writer won,
        // so one of two simultaneous joiners never reached the canonical
        // (CIRISEdge, 2026-10-20).
        //
        // The named destination AND the transport key both come from the peer's
        // published binding (`resolve_reticulum_prime_binding`, the one
        // `prime_trusted_peers` uses), so the two writers now write the same
        // entry. No binding → NOT primed: the destination is computed over the
        // TRANSPORT keypair, which a KeyRecord does not carry (CIRISServer#335),
        // and waiting one announce beats rooting a wrong key.
        let live: Vec<ciris_persist::federation::TransportDestination> = engine
            .federation_directory()
            .list_transport_destinations_for(key_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|d| d.retired_at.is_none())
            .collect();
        let (dest_hash, identity) =
            match crate::federation_delivery::resolve_reticulum_prime_binding(&live) {
                Ok(Some(binding)) => binding,
                Ok(None) => {
                    tracing::info!(
                        canonical = %key_id,
                        "canonical prime: no published reticulum transport binding yet — NOT \
                         priming; this node waits for the peer's announce (CIRISServer#335)"
                    );
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        canonical = %key_id,
                        error = %format!("{e:#}"),
                        "canonical prime: the published reticulum binding is malformed — NOT \
                         priming (a wrong key or address blocks announce-rooting)"
                    );
                    continue;
                }
            };
        let before = transport.knows_peer(key_id).await;
        if let Err(e) = transport.prime_peer(key_id, dest_hash, identity).await {
            tracing::warn!(
                canonical = %key_id,
                error = %e,
                "canonical prime: edge REFUSED the published binding — the identity does not \
                 reproduce its destination (peer_binding_prime_refused); NOT primed"
            );
            continue;
        }
        let after = transport.knows_peer(key_id).await;
        primed += 1;
        tracing::info!(
            canonical = %key_id,
            dest_hash = %hex::encode(dest_hash),
            knows_peer_before = before,
            knows_peer_after = after,
            "canonical boot prime: rooted {key_id} from its published transport binding (no announce)"
        );
    }
    tracing::info!(
        canonical_peers = canonical_key_ids.len(),
        primed,
        "canonical boot prime complete — canonical(s) reachable-by-key_id at boot with no announce dependency"
    );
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
        Arc<ciris_persist::prelude::LocalSigner>,
        Arc<ciris_edge::identity::LocalSigner>,
    )>,
> {
    resolve_user_signer_inner(engine, auth, user_key_id, seed_dir).await
}

pub(crate) async fn resolve_user_signer(
    engine: &Engine,
    auth: FedIdUse,
    user_key_id: &str,
    seed_dir: std::path::PathBuf,
) -> Result<Option<Arc<ciris_persist::prelude::LocalSigner>>> {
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
        Arc<ciris_persist::prelude::LocalSigner>,
        Arc<ciris_edge::identity::LocalSigner>,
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
    Arc<ciris_persist::prelude::LocalSigner>,
    ciris_verify_core::self_at_login::HardwareRootedIdentity,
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
        ciris_persist::prelude::LocalSigner::from_hardware_parts(
            ed.clone(),
            alias.clone(),
            Some(pqc.clone()),
            Some(pqc_alias),
        )
        .await
        .map_err(|e| anyhow::anyhow!("compose substrate_persist LocalSigner: {e}"))?,
    );
    let identity = ciris_verify_core::self_at_login::HardwareRootedIdentity::new(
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
    identity: &ciris_verify_core::self_at_login::HardwareRootedIdentity,
) -> Result<String> {
    use ciris_persist::federation::types::identity_type;
    use ciris_persist::federation::{Error as FederationError, SignedKeyRecord};
    use ciris_verify_core::federation_self_record::produce_self_key_record;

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
    ciris_persist::federation::genesis::install_test_ceremony_outputs_json(&json)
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
    use ciris_persist::federation::Error as FederationError;
    use ciris_persist::federation::SignedKeyRecord;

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
    use ciris_persist::federation::SignedKeyRecord;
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
    use ciris_persist::federation::SignedKeyRecord;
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
            serde_json::from_str::<ciris_persist::federation::SignedKeyRecord>(&json)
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
        let key_id = engine
            .local_derived_key_id()
            .await
            .context("EngineSelfSigner: resolve the node's derived key_id")?;
        // One probe sign captures BOTH pubkeys authoritatively — exactly the keys
        // that will sign the self-record (never a re-opened seed that might differ).
        let probe = engine
            .sign_hybrid(b"ciris:self-signer:pubkey-probe:v1")
            .await
            .context("EngineSelfSigner: probe-sign to capture engine pubkeys")?;
        Ok(Self {
            engine: Arc::clone(engine),
            key_id,
            ed_pub: probe.classical.public_key,
            pqc_pub: probe.pqc.public_key,
        })
    }
}

#[async_trait::async_trait]
impl ciris_verify_core::self_at_login::SelfSigner for EngineSelfSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }
    async fn ed25519_public_key(&self) -> Result<Vec<u8>, ciris_verify_core::VerifyError> {
        Ok(self.ed_pub.clone())
    }
    async fn mldsa65_public_key(&self) -> Result<Vec<u8>, ciris_verify_core::VerifyError> {
        Ok(self.pqc_pub.clone())
    }
    async fn sign_bound(
        &self,
        bytes: &[u8],
    ) -> Result<(String, String), ciris_verify_core::VerifyError> {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let sig = self.engine.sign_hybrid(bytes).await.map_err(|e| {
            ciris_verify_core::VerifyError::IntegrityError {
                message: format!("EngineSelfSigner sign_hybrid: {e}"),
            }
        })?;
        Ok((
            B64.encode(&sig.classical.signature),
            B64.encode(&sig.pqc.signature),
        ))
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
    use ciris_persist::federation::types::identity_type;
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
) -> Result<ciris_persist::federation::types::KeyRecord> {
    use ciris_verify_core::federation_self_record::produce_self_key_record;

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
    let signed: ciris_persist::federation::SignedKeyRecord =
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

/// Set up **CEG-driven** directed-consent replication. The corpus's
/// `consent:replication` objects ARE the desired replication topology
/// ([`crate::peer::replication_peers_from_consent`]); this function derives the
/// boot Initiator set from them and starts the single long-lived
/// [`ReplicationRuntime`]. The reconcile loop ([`crate::replication_reconcile`])
/// then converges the runtime to the consent objects on an ongoing basis.
///
/// Returns the live runtime as an `Arc` (held by the caller for the node's
/// lifetime so its scheduler task is not dropped AND shared with the reconcile
/// loop), or `None` when the host carries no Reticulum transport / no SQLite
/// corpus (the read API can still write CEG; there is just nothing to converge).
///
/// Steps (Node A side of the shared wire contract):
///   0. **Optional env bootstrap** — if `CIRIS_PEER_B_*` is configured, admit B's
///      key + emit the `consent:replication:v1` grant FIRST, so the env peer
///      becomes a NORMAL consent CEG object that flows through the SAME
///      consent-derived path as any owner-authored grant (no downstream
///      special-casing). `CIRIS_PEER_B_*` is now only a convenience bootstrap, not
///      the mechanism.
///   1. **Desired Initiator set from CEG** — read the admitted
///      `consent:replication` subjects back out of the corpus. An unadmitted
///      consent subject is skipped + warned (can't replicate with an unknown key).
///   2. **Always start the runtime** — even when the desired set is empty — so the
///      registry + inbound routing exist for the reconciler to hot-add into. The
///      runtime is started ONCE on the single long-lived transport;
///      `install_replication_routing` is called EXACTLY ONCE (it is a set-once
///      `OnceLock` — first call wins), and the runtime is NEVER rebuilt.
///
/// MUST run BEFORE `edge.run()` consumes the Edge: `install_replication_routing`
/// is consulted by the inbound loop, and `reticulum_transport()` must be cloned
/// off the live Edge.
async fn setup_peer_replication(
    engine: &Arc<Engine>,
    edge: &Arc<Edge>,
) -> Result<Option<Arc<ciris_edge::replication::ReplicationRuntime>>> {
    // Server 0.5 (zero env): there is NO env peer-bootstrap branch. The replication
    // topology is owner-authored consent ONLY — a peer is admitted + a
    // consent:replication object emitted via the owner-gated POST
    // /v1/federation/peering. The prior CIRIS_PEER_B_* env-seed branch is deleted.
    tracing::info!(
        "replication topology is owner-authored consent only (POST /v1/federation/peering) — \
         zero env (Server 0.5)"
    );
    // ONE identity (CIRISServer#312): the consent author / publish-own self /
    // trace-gate "I" is the edge's SIGNER identity — the key the node actually
    // signs and registers as. On the standalone path this equals cfg.key_id (the
    // EdgeSigner is built from it); on the embedded fold the Edge's signer is the
    // engine's real federation identity while cfg.key_id is a python-passed
    // ALIAS — reading consent by the alias returned 0 peers from a corpus whose
    // grants the signer identity authored, and the empty topology then clobbered
    // the live one (envelopes_sent=0 under a fully green transport).
    // A split home's NODE key is the transport's occurrence, but the edge's
    // signer is the engine's ACTOR key. Edge acts "as the node" (a call's
    // chunk-key binding, the node co-scrub) with the signer the host hands it,
    // so hand it the node's (CIRISEdge 45.1.6). Before this every call on an
    // agent install failed `call.plumbing` (Eric's laptop, 2026-11-18).
    if let Some(node_signer) = crate::node_key::held_node_edge_signer() {
        let key = node_signer.key_id.clone();
        match edge.set_node_signer(node_signer) {
            Ok(()) => tracing::info!(node_key_id = %key, "edge acts as the node with the node key"),
            Err(e) => tracing::error!(
                node_key_id = %key,
                error = %e,
                "edge refused this node's signer — calls and node co-scrubs on this split home \
                 will fail"
            ),
        }
    }
    let started = start_replication_runtime(engine, edge, edge.signer_key_id()).await;
    // A newcomer gets this node's room keys at their seat, not at the next
    // content write (CC C559, #874): the seat worker listens to edge's roster
    // rows from here on.
    crate::room_seat::start(engine, started.as_ref().ok().and_then(Option::as_ref));

    // RECEIVE AXIS (CIRISEdge#462 / CIRISServer#392) — once replication is up, ask
    // our peers for the OWNER's own testimony.
    //
    // Spawned, not awaited: the pull is fire-and-forget by edge's contract (the
    // reply converges over the peer's next round), and blocking compose on a
    // network round-trip would make boot depend on a peer being reachable.
    //
    // This is what makes a fed-ID's history follow it. Claim a fresh node with a
    // portable ID that already stewards ciris-canonical-1 and, before this,
    // `owned-nodes` showed only `self` forever — the rows existed, on the other
    // node, with nothing to move them. Anti-entropy could not: it is
    // advertise-based, and the `self`/`family` plane is `Projection::SelfOwn`,
    // advertised by nobody at any setting.
    if started.is_ok() {
        let engine_for_pull = Arc::clone(engine);
        let node = edge.signer_key_id().to_string();
        tokio::spawn(async move {
            crate::receive_axis::pull_owner_testimony(&engine_for_pull, &node).await;
        });
    }
    // Whom this node resolves its own owner to, said once at boot (and again
    // after every announce) — "owner unresolved" further down names its key.
    let engine_for_binding = Arc::clone(engine);
    tokio::spawn(async move {
        crate::contact_trace::owner_binding(&engine_for_binding, "boot").await;
    });
    started
}

/// The wire kinds this node runs an anti-entropy coordinator for, per admitted
/// peer, in registration order (CIRISServer#646).
///
/// Until 0.5.218 this was SIX of persist v48's seventeen kinds, and the missing
/// structural planes included rows the server itself writes on every roster
/// change — a household (`Family`), a member leaving it
/// (`FamilyMembershipRevocation`), a community growing
/// (`CommunityMembershipWidening`), a device released
/// (`IdentityOccurrenceRevocation`), a key revoked (`Revocation`). Each was
/// admitted locally, `kick_replication` fired (§1 rule 7 of
/// FSD/ROSTER_AND_DRIVE_CRUD.md), and the kick found no coordinator for the
/// kind: the row stayed on the node that wrote it.
///
/// Every kind here is `Transferability::StructuralPlane` in persist's
/// `consent_transferability` except `Attestation` (the one `Consentable`
/// plane), so none of them needs a consent-object change: naming a structural
/// kind in a grant's `payload.kinds` is REFUSED by persist. See
/// [`NOT_REPLICATED_KINDS`] for the kinds deliberately left out and why, and
/// `every_envelope_kind_is_routed_or_excluded_by_name` for the gate that keeps
/// the two lists a partition of `EnvelopeKind::ALL`.
///
/// LOAD (the 2-vCPU canonical with 20+ peers): twelve kinds is twelve
/// coordinators per peer, all on edge's ONE scheduler cadence (30 s,
/// `SchedulerConfig::cadence`). Edge v31.0.0 has no per-kind cadence and no
/// kick-only coordinator — a coordinator is scheduled or it does not exist,
/// and the only cadence lever is mesh-config relief, which lengthens EVERY
/// kind at once (CIRISEdge#440). So the six rarely-written planes added here
/// cost a round each per tick even when empty. An empty round is a Summary of
/// an indexed empty listing and one round-trip; the one non-trivial listing is
/// `Revocation`, which edge fans out per cohort member (bridge
/// `list_revocations`, one permit per member read). Correctness wins until edge
/// offers a per-kind cadence or kick-only rounds; the operator's relief stays
/// the brake.
pub(crate) const REPLICATED_KINDS: [ciris_edge::replication::EnvelopeKind; 7] = {
    use ciris_edge::replication::EnvelopeKind as K;
    [
        // capacity:* / trace out, health:liveness in — the one Consentable
        // plane. `key_grant:*` sets ride THIS plane (see `KeyGrant` in the
        // exclusions).
        K::Attestation,
        // #144 / CIRISEdge#257 — the KERI publish-own key plane (verification
        // + transport identity).
        K::Key,
        // CIRISEdge#305 — the KEX plane: the occurrence carries the
        // content-tier `encryption_pubkeys` (x25519 + ML-KEM-768) that
        // `resolve_peer_kex_pubkeys` reads. Without it a peer's enc keys never
        // reach the directory, sealing to it resolves `None`: 0 content delivery.
        K::IdentityOccurrence,
        // CIRISEdge#406 — the PQ transport-attribution plane: paired with the
        // publish-own `self_provider`, this offers THIS node's own SIGNED
        // transport-dest (put via `publish_self_transport_destination`) so a
        // peer's #393 item-2 attribution gate is satisfiable. Without a round
        // for this kind the signed TD is published locally but never
        // transferred (the item-2 dead end).
        K::TransportDestination,
        // A device released from the owner's self (`auth/occurrence.rs` →
        // `put_identity_occurrence_revocation`). Without it a released device
        // is still one of the owner's occurrences on every OTHER device, and
        // keeps being sent the owner's `self` rows.
        // (0.5.218, CSD-037: the plane carries SIGNED rows only, and until
        // `self_devices::evict_device` no server path wrote one — release
        // revoked nothing and `occurrence/revoke` used the unsigned local
        // door. The producer is now the owner-signed eviction.)
        K::IdentityOccurrenceRevocation,
        // Key-level revocation (`admin_ops.rs` `put_revocation_for`). A
        // revocation that stays on the node that wrote it protects nobody:
        // every peer keeps admitting the revoked key's new rows. Edge serves it
        // at `Projection::Global`.
        K::Revocation,
        // A signed H3 rough-only location claim (`location.rs`
        // `mint_location_proof`). A GEOGRAPHIC community admits a member on
        // `member_in_geographic_constraint`, which reads the proof from the
        // EVALUATING node's directory, so the proof must reach every node that
        // holds the room. Edge advertises it at `cohort` only.
        K::LocationProof,
    ]
};

/// The wire kinds this node deliberately runs NO coordinator for, each with its
/// reason, so an exclusion is a decision someone can read and revisit rather
/// than an omission (CIRISServer#646). `REPLICATED_KINDS ∪ NOT_REPLICATED_KINDS`
/// must be exactly `EnvelopeKind::ALL`: a kind persist and edge append later is
/// in NEITHER list, and `every_envelope_kind_is_routed_or_excluded_by_name`
/// goes red until someone decides.
///
/// Read only by that gate: it is a decision RECORD, which is why it lives here
/// beside the list it partitions rather than inside the test.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const NOT_REPLICATED_KINDS: [(ciris_edge::replication::EnvelopeKind, &str); 12] = {
    use ciris_edge::replication::EnvelopeKind as K;
    [
        (
            K::KeyGrant,
            "rides the Attestation plane: persist emits a key_grant set as an attestation \
             row (`key_grant:epoch:v1` / `key_grant:content:v1`) and edge routes it by \
             prefix to `apply_replicated_key_grant`. Edge's advertise arm for KeyGrant is \
             an empty list ('listing it under its own kind would offer every row twice'), \
             so a KeyGrant coordinator would run empty rounds forever",
        ),
        (
            K::AccordQuorumEvidence,
            "no producer in this server: nothing here calls `put_accord_proposal` (the \
             accord's partials ride the Attestation plane as `accord:*` rows, under edge's \
             accord relay gate), and the plane is cursor-served (`CursorPull`, never \
             advertised), so a coordinator per peer would pull an empty cursor every tick. \
             Route it when a host assembles accord evidence bundles",
        ),
        (
            K::Organization,
            "operational-data plane (CIRISRegistry): this server builds edge without \
             `OperationalProviders`, so edge refuses every delivered row TERMINALLY \
             ('operational-kind admission is opted out', CIRISEdge#544); a coordinator \
             would pull rows only to refuse them, and the server writes none",
        ),
        (
            K::OrgMembership,
            "operational-data plane (CIRISRegistry): as Organization, no \
             `OperationalProviders`, so every delivered row is refused terminally, and the \
             server writes none",
        ),
        (
            K::PartnerRecord,
            "operational-data plane (CIRISRegistry): as Organization, no \
             `OperationalProviders`, so every delivered row is refused terminally, and the \
             server writes none",
        ),
        (
            K::Community,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
        (
            K::CommunityMembershipRevocation,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
        (
            K::CommunityMembershipWidening,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
        (
            K::Family,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
        (
            K::FamilyMembershipRevocation,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
        (
            K::FamilyMembershipWidening,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
        (
            K::CommunityMembershipListing,
            "persist v61 retired this plane's framed carriage: its rows ride the Attestation plane",
        ),
    ]
};

/// Assemble the per-peer [`ReplicationPeer`] coordinator set from a set of
/// admitted peer `key_id`s: one coordinator per `(peer, kind)` for every kind in
/// [`REPLICATED_KINDS`], peer-major, in that list's order.
///
/// Pure (no I/O) so the compose boot path, the agent-embedded delivery
/// controller and `replication_reconcile`'s hot-add share ONE assembly, and it
/// is unit-testable without an engine.
pub(crate) fn build_replication_peers(
    desired: &[String],
) -> Vec<ciris_edge::replication::ReplicationPeer> {
    use ciris_edge::replication::ReplicationPeer;
    desired
        .iter()
        .flat_map(|p| {
            REPLICATED_KINDS.iter().map(move |kind| ReplicationPeer {
                peer_key_id: p.clone(),
                kind: *kind,
            })
        })
        .collect()
}

/// The ONE `ReplicationRuntime` for this process (CIRISServer#312). Hoisted to
/// module scope so callers outside composition — notably the receive-axis pull
/// (CIRISEdge#462) — reach the SAME runtime rather than composing a second one.
static RUNTIME: tokio::sync::OnceCell<Arc<ciris_edge::replication::ReplicationRuntime>> =
    tokio::sync::OnceCell::const_new();

/// The composed replication runtime, or `None` when replication never started
/// (no Reticulum transport, so there is nothing to pull over). Read-only —
/// composition stays in [`start_replication_runtime`].
pub(crate) fn held_replication_runtime() -> Option<Arc<ciris_edge::replication::ReplicationRuntime>>
{
    RUNTIME.get().map(Arc::clone)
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
    let Some(runtime) = held_replication_runtime() else {
        return;
    };
    let released = runtime.release_signer(key_id);
    if released > 0 {
        tracing::info!(
            key_id,
            released,
            why,
            "released rows parked on a locally registered signer (CIRISEdge#858)"
        );
    }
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
    if let Some(runtime) = held_replication_runtime() {
        let released = runtime.bridge().release_audience(group_or_key);
        if released > 0 {
            tracing::debug!(group_or_key, released, "parked rows released");
        }
    }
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
    let Some(runtime) = held_replication_runtime() else {
        return false;
    };
    // Callers are async handlers, but the fold's author door reaches here from
    // a `block_on` — spawn on whatever runtime is current rather than assume
    // one (a bare `tokio::spawn` outside a context panics the caller).
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::debug!(
            reason,
            "replication kick skipped — no runtime context; the cadence carries it"
        );
        return false;
    };
    // CC 5.4.6 — whatever this kick carries may have moved the announced relay
    // (an announce, a release, a claim). A nudge is a coalesced `Notify`: free
    // on a node that is not a relay, one recompute on one that is.
    crate::announced_relay::nudge();
    handle.spawn(async move {
        // ADMIT THE OWNER FIRST, HERE, so no caller has to remember. A round
        // publishes a self-plane row only if its attester is in the publish-own
        // set, and the rows that matter most — the owner-binding, the owner's
        // occurrences — are attested by the OWNER, who is resolvable only after
        // the claim. Kicking before they are admitted rounds toward every peer
        // carrying none of them.
        //
        // This was each caller's job for exactly one revision. The announce
        // handler did it; the fold's post-claim author door did not, and a call
        // site cannot tell whether the rows it just wrote are owner-attested.
        // After the first admission this is one atomic load.
        if let Some(held) = SELF_PUBLISH.get() {
            if refresh_publish_own_set(held).await {
                tracing::info!(
                    reason,
                    "publish-own set admitted the owner as part of this kick — their \
                     self-plane rows ride THIS round rather than the next poll"
                );
            }
        }
        match runtime.round_now_all().await {
            // INFO, not debug: a handful of lines per session (claim, announce,
            // each grant, each chat row) and each one is a timestamp the ladder's
            // timeline reads — "the row crossed 0.16 s after the kick" is only
            // legible if the kick is on the record.
            Ok(()) => tracing::info!(
                reason,
                "replication kicked — a round toward every peer now (CIRISEdge#636)"
            ),
            Err(e) => tracing::debug!(
                reason,
                error = %e,
                "replication kick skipped — scheduler not running"
            ),
        }
    });
    true
}

/// Core replication-runtime bring-up, shared by the compose boot path
/// ([`setup_peer_replication`]) AND the agent-embedded federation-delivery
/// controller ([`crate::federation_delivery`]) — and since CIRISServer#312 the two
/// callers are byte-identical: ONE runtime per process (the first composes, later
/// calls receive it), ONE topology source (the corpus's consent:replication set,
/// read by `replication_peers_from_consent` — the former `extra_targets` union is
/// deleted), and ONE identity.
///
/// `node_key_id` is the local federation signing key (the consent AUTHOR, the
/// KERI publish-own selector, and the trace-gate leg-B "I"): BOTH callers pass
/// `edge.signer_key_id()`. It must never be the config ALIAS — in the embedded
/// fold the alias and the signer identity differ, and reading consent by the
/// alias yields an empty topology from a corpus whose grants the signer wrote
/// (the #312 field failure).
///
/// Returns `Ok(None)` when the Edge carries no Reticulum transport — the read API
/// still writes CEG (consent objects), there is just no runtime to converge.
///
/// MUST run BEFORE `edge.run()` consumes the Edge on the COMPOSE path (so
/// `install_replication_routing` + `reticulum_transport()` are wired before the
/// inbound loop starts). On the agent-embedded path the Edge is ALREADY running;
/// this is safe because `Edge::run` clones the `Arc<OnceLock>` replication-registry
/// and reads `.get()` LIVE per inbound frame (edge.rs `run`), so a post-boot
/// `install_replication_routing` is observed on the next frame — see
/// [`crate::federation_delivery`] for the full ordering note.
pub(crate) async fn start_replication_runtime(
    engine: &Arc<Engine>,
    edge: &Arc<Edge>,
    node_key_id: &str,
) -> Result<Option<Arc<ciris_edge::replication::ReplicationRuntime>>> {
    use ciris_edge::replication::{ReplicationRuntime, ReplicationRuntimeConfig};
    use ciris_persist::federation::FederationDirectory;

    // ── Single composition (CIRISServer#312) ────────────────────────────────
    // ONE ReplicationRuntime per process. Both owners (compose boot + the
    // agent-embedded delivery controller) call this; the first composes, every
    // later call receives the SAME runtime. Two runtimes meant two schedulers
    // whose reconcilers raced set_peers on the shared transport last-writer-wins
    // — the empty topology shadowed the live one and the trace never shipped.
    //
    // `tokio::sync::OnceCell::get_or_try_init` — NOT a hand-rolled
    // check-then-build-then-set: OnceCell runs exactly ONE initializer even under
    // concurrent first calls (the loser awaits the winner instead of spawning a
    // second scheduler that leaks when its Arc drops). DRY: the atomic idiom
    // already exists; re-deriving it is how copies drift.
    // A SEALED TRACE ROUNDS NOW (CIRISServer#719). lens-core seals and persists
    // the agent's trace and stops there; without this the trace waited for the
    // next 30 s cadence tick (6–33 s seal-to-stored on the 0.5.219 canonical).
    // Installed once, before the runtime exists: until it does the kick reports
    // `false` and the cadence carries the trace, exactly as before.
    ciris_lens_core::capture::client::set_on_sealed(|_trace_id| {
        let _ = kick_replication("trace sealed");
    });
    if let Some(existing) = RUNTIME.get() {
        tracing::info!(
            "replication runtime already composed — returning the held runtime (single \
             composition, CIRISServer#312); this caller's reconciler converges the SAME \
             runtime from the SAME CEG state"
        );
        return Ok(Some(Arc::clone(existing)));
    }

    // Require a Reticulum transport to run replication at all. Without it the read
    // API still writes CEG (consent objects), there is just no runtime to converge.
    let Some(transport) = edge.reticulum_transport() else {
        tracing::warn!(
            "Edge has no Reticulum transport — replication runtime not started (the peering API \
             can still write consent CEG; there is no runtime to converge)"
        );
        return Ok(None);
    };
    let runtime = RUNTIME
        .get_or_try_init(|| async {
    // CIRISServer#303: use the backend-agnostic `federation_directory()` (persist
    // v18.1.0) so a POSTGRES-backed canonical runs replication too. The former
    // `sqlite_backend()?` gate silently exempted postgres nodes from the ENTIRE
    // trace/CEG replication plane (non-fatal warn → zero delivery) — which now
    // matters directly: a postgres canonical would receive no traces at all.
    let directory: Arc<dyn FederationDirectory> = engine.federation_directory();

    // 1. Desired Initiator set from CEG ALONE — admitted consent:replication
    //    subjects, no side-channel seeds (#312: the former `extra_targets` union is
    //    DELETED — the baked canonical enters the topology because the delivery
    //    controller AUTHORS its consent:replication grant into the corpus, and this
    //    one hot path reads it back; anything else is a finger on the scale). Every
    //    candidate is admission-filtered against the federation directory (an
    //    unknown key has no record to route/verify).
    // THE RUNTIME'S IDENTITY IS THE WIRE IDENTITY (CIRISServer#632, D2). On a
    // split install `node_key_id` here is the edge SIGNER — the ACTOR — while the
    // owner-binding, the owner's `consent:replication` grant (`for_key_id`) and
    // the link all name the NODE key. Keyed on the actor,
    // `consent_peers_by_principals(actor)` matched nothing and the production-
    // shaped agent withheld its whole Attestation plane toward the canonical
    // (`send_set_size=0 consent=0 owner_routed=0`, 2026-09-24). The blob puller
    // takes the wire identity too: since 0.5.241 the NODE signs its holder
    // claims (`node_key::node_engine`), and the puller's store gate asks
    // whether THIS node's principal is in the room — keyed on the actor it
    // resolved to nobody and refused every room body (2026-10-28,
    // `SenderNotApprovedForTier { cohort, VerifiedOnly }`).
    let wire = crate::node_key::wire_identity().unwrap_or(node_key_id);
    let candidates = crate::peer::replication_peers_from_consent(engine, wire).await?;
    let mut desired: Vec<String> = Vec::with_capacity(candidates.len());
    for peer in candidates {
        match directory.lookup_public_key(&peer).await {
            Ok(Some(_)) => desired.push(peer),
            Ok(None) => tracing::warn!(
                peer_key_id = %peer,
                "consent:replication for an UNADMITTED peer key at boot — skipping (register the \
                 peer's self-signed key via POST /v1/federation/peering)"
            ),
            Err(e) => tracing::warn!(
                peer_key_id = %peer,
                error = %e,
                "directory lookup for a consent peer failed at boot — skipping it"
            ),
        }
    }

    // 2. Always start the ONE long-lived runtime (even with an empty desired set)
    //    so the registry + routing exist for the reconciler's runtime hot-add.
    //    v5.1.0 `start` installs the scheduler control channel unconditionally, so
    //    the runtime accepts `set_peers` mutation with no extra opt-in
    //    (CIRISEdge#173 resolved).
    let peers = build_replication_peers(&desired);

    // Key-plane publish selector (CIRISEdge#257 / edge v8.6.0): the Key plane's
    // `list_keys` advertises the key_ids THIS selector yields — the node's OWN
    // record — instead of the cohort's-own-keys projection. `list_keys` re-reads
    // the record live each tick, so once admit-node scrub-signs this node's own
    // record (scrub_key_id = an accord holder), the NEXT anti-entropy round
    // publishes the scrubbed, ANCHORED record to consent peers → they root it.
    // (KERI publish-own: the controller publishes its own establishment record.)
    // Publish-own **self_provider** (CIRISEdge#311 / edge v9.10.0): the namespace-policy
    // replication engine collapses the former per-plane `key_selector` (#257) and
    // `occurrence_selector` (#305) into ONE hook. It yields THIS node's own key_id so the
    // engine self-publishes every self-owned plane — the Key record (peers root it), the
    // IdentityOccurrence (its `encryption_pubkeys`, the KEX half peers seal to), and the
    // TransportDestination — resolved by namespace/cohort_scope from persist's registry
    // (v15.1.0) rather than a hand-wired list_* + selector per object type. `None` would
    // preserve the pre-selector cohort projection; we publish our own.
    // CIRISServer#472 arc — the publish-own set names the node AND ITS OWNER.
    //
    // Self-projected planes are PUBLISHED-OWN: edge advertises a `self`-scoped
    // row only when its attester is in this provider's set. The owner-binding
    // `delegates_to(user → node)` and the owner's occurrence rows are attested
    // by the USER key — with only the node key here, every node kept its
    // owner's records to itself, and every person→node resolution walk on
    // every OTHER node starved (measured: after three ladder fixes the binding
    // still never crossed; this was the last door). The owner is resolved at
    // runtime (claiming happens after boot) by the updater task below, through
    // persist's withdraws-aware owner_of.
    // SEEDED WITH EVERY IDENTITY THIS NODE IS, not just the edge signer.
    //
    // `own_key_ids(edge)` is the existing answer to "which keys are us" — the
    // edge signer, the actor identity, and the minted node signer — and two
    // other call sites are gated on consulting it (#607). This one was not, and
    // on an actor/node split install that omission is total: the node mints a
    // node key, MOVES the owner-binding onto it and makes it the wire identity,
    // then attests its identity occurrences and its `consent:replication:v1`
    // grant with it — while the publish-own set contains only the actor key, so
    // the node's OWN key record is never offered in a Key round. The far side
    // admits the actor key, never the node key, and then refuses every row the
    // node attests with "attesting_key_id … is not a registered federation
    // key". Measured on the production canonical (CIRISServer#629): five agent
    // keys admitted in one afternoon, zero node keys, zero rows of any
    // dimension, and no trace since the last install whose keys happened to
    // coincide.
    let own = own_key_ids(edge);
    let self_publish_keys: Arc<std::sync::RwLock<Vec<String>>> =
        Arc::new(std::sync::RwLock::new(own.clone()));
    // Published so the CLAIM/ANNOUNCE path can refresh this set the moment it
    // authors the owner-binding, instead of the owner arriving up to 30s later
    // on the poll below. Set once per process; a second replication bring-up
    // (the agent-embedded controller) receives the same runtime and the same
    // set, so `set` losing the race is correct, not an error.
    let _ = SELF_PUBLISH.set(PublishOwn {
        keys: Arc::clone(&self_publish_keys),
        engine: Arc::clone(engine),
        own_key_ids: own.clone(),
        owner_admitted: std::sync::atomic::AtomicBool::new(false),
    });
    let self_provider: ciris_edge::replication::CohortProvider = {
        let keys = Arc::clone(&self_publish_keys);
        Arc::new(move || keys.read().expect("self_publish_keys poisoned").clone())
    };
    // Not a `loop_cadence` loop (it waits on a nudge, not a grid), so it registers itself
    // with the loop registry and meters its own passes (`crate::workload`).
    crate::workload::register_loop("self_publish", std::time::Duration::from_secs(30));
    crate::workload::spawn_loop("self_publish", {
        // Nothing to capture: the engine, the node key and the set all live in
        // `SELF_PUBLISH` now, because `kick_replication` needs them too.
        async move {
            // Detached by design: it only reads the directory and updates a
            // Vec; on shutdown the runtime drop aborts it mid-sleep. Re-checks
            // every 30s so a claim (or a re-rooted ownership) is picked up
            // without a restart, and an owner it has already added is a no-op.
            //
            // `owed` outlives one iteration on purpose — see the kick below.
            let mut owed = false;
            // CC 5.4.6 (CIRISServer#655) — the announced relay rides THIS loop:
            // it is the one that keeps the self-publish set current, and the
            // relay's answer is `own ∪ relayed`, so the two are refreshed by one
            // hand. The role check (`infra:serve` from a root we trust) runs on
            // the relay's own period; a nudge from `kick_replication` wakes the
            // loop early and recomputes the sets only on a node that relays
            // (see `announced_relay::refresh`).
            let mut relay_due = tokio::time::Instant::now();
            let mut relay_owed = false;
            let mut nudged = false;
            loop {
                let pass = crate::workload::LoopPass::begin("self_publish");
                // THE SET CHANGED ⇒ CARRY THE ROWS. Adding the owner without a
                // kick left the rows it unlocks (owner-binding, occurrences)
                // waiting for the next cadence tick — and this task is the
                // thing that just made them publishable, so it is the thing
                // that knows to round now. Measured on the v26.1.0 ladder: the
                // binding crossed at +41s, one full cadence after the announce
                // kick fired against a set that did not yet contain the owner.
                // A KICK THAT COULD NOT BE DISPATCHED IS STILL OWED. This task
                // is spawned from inside `RUNTIME.get_or_try_init`, so on a node
                // that already has an owner at startup it can add them while the
                // closure is still constructing the runtime — `kick_replication`
                // then finds `RUNTIME` unset and returns false. The owner is in
                // the set by that point, so every later poll reports no gain,
                // and the kick is never retried: the owner-authored binding and
                // occurrences wait for the ordinary cadence on exactly the nodes
                // that were ready for them soonest. Hold the debt instead.
                if let Some(held) = SELF_PUBLISH.get() {
                    if refresh_publish_own_set(held).await {
                        owed = true;
                    }
                }
                if owed && kick_replication("publish-own set gained the owner") {
                    owed = false;
                }
                // AND RETRY IT PROMPTLY. Retaining the debt across a full 30s
                // sleep leaves the delay this exists to remove: the owner is
                // resolvable at startup, the kick finds no runtime, and the
                // retry then waits a cadence anyway. While a kick is owed this
                // polls every second instead — a bounded, startup-only window
                // that ends on the first dispatch, since `owed` can only be set
                // by a set that GAINED the owner and that happens once.
                // THE ANNOUNCED RELAY. A changed set is rows that just became
                // publishable (or stopped being), so it carries a kick exactly
                // as the owner's admission does — and the same debt rule: a
                // kick that found no runtime yet is still owed.
                let periodic = tokio::time::Instant::now() >= relay_due;
                // THE MEMBERSHIP SWEEP (persist v52 / edge v38, CIRISPersist#955)
                // rides the relay's period: a runtime built before the claim
                // has no `membership_widener`, so an acceptance of this owner's
                // invitation would be stored and never seated. The sweep is the
                // widener's own call, on the owner binding's authority.
                if periodic {
                    if let Some(held) = SELF_PUBLISH.get() {
                        let node = held.own_key_ids.first().cloned().unwrap_or_default();
                        let _ = crate::membership_invites::widen_own_accepted_proposals(
                            &held.engine,
                            crate::node_key::wire_identity().unwrap_or(&node),
                        )
                        .await;
                    }
                }
                if periodic || nudged {
                    if let Some(held) = SELF_PUBLISH.get() {
                        if crate::announced_relay::refresh(
                            &held.engine,
                            &held.own_key_ids,
                            periodic,
                        )
                        .await
                        {
                            relay_owed = true;
                        }
                    }
                    if periodic {
                        relay_due =
                            tokio::time::Instant::now() + crate::announced_relay::RELAY_REFRESH;
                    }
                }
                if relay_owed && kick_replication("announced relay set changed") {
                    relay_owed = false;
                }
                drop(pass);
                let wait = if owed || relay_owed { 1 } else { 30 };
                nudged = crate::announced_relay::wait_for_nudge(std::time::Duration::from_secs(
                    wait,
                ))
                .await;
            }
        }
    });

    // CIRISEdge#370 — wire the Edge's metrics handle into the runtime so the
    // scheduler routes per-round RoundEvents into the round-outcome counter
    // (completed/refused/timed_out/error). Without this the counter stays empty
    // and delivery_status().round_diagnostics.round_outcomes can't observe the
    // KEX-none contention cliff — the edge FFI path wires it (pyo3.rs), but this
    // server-owned runtime start (start_federation_delivery) must do so itself.
    // CIRISEdge#386 / CIRISServer#300 ask 1 — BLOCKING the trace plane. The gate's
    // leg B asks "does the recipient's infra:serve capability root to a root THIS
    // node trusts?" (`capability_roots_to_trusted_root`), which requires knowing who
    // "I" am. Left `None`, the trace gate FAIL-CLOSES: every `trace:*` row is
    // withheld from every peer (it logs "replication runtime has no local_key_id").
    // Same `node_key_id` already threaded into `replication_peers_from_consent` and
    // the publish-own `self_provider` above.
    // edge v25.0.0 (CIRISServer#602 items 5 + 6): the BlobPuller and the
    // revocation wiring. Nothing pulls a blob until the puller is spawned; an
    // attestation carrying a BlobPointer in this node's audience is what
    // triggers a gated fetch (CIRISEdge#601/#615). Community and family
    // content is held and announced — blobs anti-entropy into the roster and
    // are available on demand; the commons stays declined until an operator
    // opts in. The revocation register lets an authorized `withdraws` make the
    // chunk source refuse and the backend evict (CIRISEdge#614).
    let (pull_sink, revocations) =
        crate::backend::spawn_blob_puller(engine, Arc::clone(edge), wire).await;
    // ── THE MEMBERSHIP WIDENER (edge v38.0.0 / persist v52.0.0, CIRISPersist#955) ──
    //
    // Nobody joins a family or community without their own signed acceptance
    // (CIRISConstitution#133). The flow is three rows: the inviter's
    // `membership:proposal:v1`, the invitee's `membership:acceptance:v1`, and
    // the ROSTER WIDENING that seats them — and the widening is the only one of
    // the three that changes who is in the group. Edge's bridge performs it on
    // arrival of an acceptance of a proposal one of the widener's identities
    // issued, so the inviter's person takes no second action. Left `None` (the
    // default), acceptances are STORED and nothing is ever widened by this node:
    // every invite accepted on the invitee's device would sit "accepted" here
    // forever. That is exactly the host-hooks-left-unset class (an optional
    // edge hook the server never set disabled chat bodies for six releases), so
    // it is set here, and the reason it can still be `None` is written down.
    //
    // WHOSE KEY. The widening must carry the founder's PERSON signature: the
    // roster's consensus counts raw SEAT keys, and a seat is the person's
    // fed-ID, never a device acting for it (an acceptance may be device-signed;
    // a widening may not). So the signer is the owner's fed-ID pen, opened on
    // the owner binding's authority (`for_owned_node` — a loop's authority is
    // the binding, not a session bearer, which a boot-time hook never has).
    //
    // WHEN IT IS `None`. An UNCLAIMED node at boot has no owner and no pen;
    // the runtime is composed once per process (`RUNTIME`), and edge takes the
    // widener by value, so a node claimed AFTER the runtime started has no
    // widener until its next restart. The invite routes cover that window
    // (`membership_invites::widen_held_acceptances`): listing a group's
    // invites as a member re-attempts the widening for every accepted,
    // unseated invitee with the caller's own pen — idempotent, and the same
    // edge call (`membership::widen_on_acceptance`), not a second copy of it.
    // A quorum group's widening needs M-of-N and is never auto-widened by a
    // single pen (persist refuses it); see `FSD/MEMBERSHIP_INVITES.md` §3.1.
    let membership_widener =
        match crate::owner_signer_capsule::for_owned_node(engine, wire).await {
            Ok(capsule) => {
                tracing::info!(
                    owner = %capsule.key_id(),
                    "membership widener installed: an acceptance of a proposal this node's \
                     owner issued is widened on arrival, signed by the owner's person key \
                     (CIRISPersist#955)"
                );
                Some(ciris_edge::membership::MembershipWidener::new(vec![
                    Arc::clone(capsule.edge_signer()),
                ]))
            }
            Err(e) => {
                tracing::info!(
                    reason = %e,
                    "membership widener NOT installed (no owner pen at runtime start) — \
                     acceptances are stored and widened when a member lists the group's \
                     invites; a restart after the claim installs it"
                );
                None
            }
        };
    let runtime_config = ReplicationRuntimeConfig {
        metrics: Some(edge.metrics()),
        local_key_id: Some(wire.to_string()),
        // TODO(CIRISPersist#1165): CONSENT-GATED ROUTES — edge v43.4.0's
        // `consent_gated_routes`, OFF until a relay can hold contact grants
        // (steward ruling 2026-10-31, CIRISConstitution#196). With it on and no
        // grant at the relay, two NAT'd persons' nodes can never seal a link:
        // worse than off. In the release that adopts #1165 (and edge's
        // serve-to-relay half), set it `true` on every node that relays
        // (`announced_relay::serves_infrastructure`), then re-run phone<->desktop
        // and look for: the grant id on the canonical; `route_not_consented` on
        // a stranger's fetch; the route served once consent lands; and
        // `CONTACT request-seen` on the recipient.
        // WHOSE CONSENT THE SEND SET READS (CIRISEdge fix/consent-send-set-agent).
        // On a split home BOTH keys, never one. The owner's trace grant names
        // the AGENT (`for_key_id`): read by the node alone, the send set was
        // empty and no `trace:*` row left (agent 2.18.0 harness, 2026-10-30).
        // A contact's grant names the NODE: read by the agent alone, the
        // contact plane would lose the peer it just accepted (phone↔desktop,
        // 2026-10-30). The union is what each grant names. Empty where the two
        // are one key — edge falls back to `local_key_id`.
        consent_subject_key_ids: if wire == node_key_id {
            Vec::new()
        } else {
            vec![node_key_id.to_owned(), wire.to_owned()]
        },
        // SEALED-CONTENT WIRING (edge v27.0.0, CIRISEdge#640): the three hooks
        // that only make sense together, spelled as one type so the half-wired
        // node cannot be built — `pull_sink ⇒ engine`, `revocations ⇒ engine`.
        //
        // - `engine`: THE KEY-GRANT DOOR (edge v24.1.0, CIRISPersist#848 /
        //   CIRISEdge#601). A `key_grant:epoch:v1` row — the community DEK
        //   wrap a room's sealer publishes for each member — is routed through
        //   `Engine::apply_replicated_key_grant`, which admits the carrier AND
        //   projects the wraps addressed to this node's occurrences. Without it
        //   every member read `NotGranted` with the row present: the message
        //   ARRIVED and would not OPEN, on every chat-ladder run from 0.5.207 to
        //   0.5.213 (`arrived=0 hamburger=1`, mis-read as green until the rung
        //   was made REQUIRED). The compose engine is the same substrate the
        //   bridge's directory reads and carries the node's hybrid pen.
        // - `pull_sink`: the BlobPuller's intake — an admitted row that
        //   references a blob is offered here and the bytes are fetched.
        // - `revocations`: the withdrawals observer, the SAME register the blob
        //   chunk source refuses against (`backend::revocation_register`).
        sealed_content: Some(ciris_edge::replication::SealedContentWiring {
            // The SEALING engine: a #916 re-wrap of an epoch this node minted
            // is signed by its minter, the node (`node_key::node_engine`).
            engine: ciris_edge::replication::bridge::BridgeEngine(
                crate::node_key::node_engine(engine),
            ),
            pull_sink,
            revocations,
        }),
        // CIRISEdge#678 / CC 5.4.6 (CIRISServer#655) — the per-kind `SelfOwn`
        // publish set. Installed on EVERY node and inert on all but a relay:
        // until `announced_relay::refresh` finds this node holding
        // `infra:serve` from a root it trusts, the closure answers `None` for
        // every plane and edge keeps each on the self-publish set — the
        // single-provider behaviour, byte for byte. On a relay it answers the
        // Key and IdentityOccurrence planes with `own ∪ announced devices (∪
        // their owners, Key only)`, reading the SAME live set the
        // `self_provider` above reads, so an owner admitted after the claim is
        // in the union without a rebuild. Routes (`TransportDestination`) are
        // never relayed. The closure does no I/O; see `announced_relay`.
        recognised_seats: Some(edge.recognised_seats()),
        kind_publish_selector: Some(crate::announced_relay::selector(Arc::clone(
            &self_publish_keys,
        ))),
        // persist v52 / edge v38 (CIRISPersist#955) — see the block above.
        membership_widener,
        // edge 45.2.0 (CIRISEdge#1029): room-join rows admitted from a peer
        // are announced as `RowAdmitted` on the host's bus, the hook for
        // seating on the decision and adding on the KeyPackage without a poll.
        events: HOST_EVENT_BUS.get().cloned(),
        // Every OTHER field edge v38.0.0 added to a host-set surface, named so
        // the next adopt diffs against a list rather than a memory:
        // `ReplicationRuntimeConfig::membership_widener` (set, above) is the
        // only new runtime field; `SealedContentWiring` is unchanged; and
        // `PullConfig::dag_adopt_batch_chunks` (CIRISEdge#765, the batched DAG
        // adopt) keeps edge's default of 16 through `..PullConfig::default()`
        // in `backend::spawn_puller_with` — the default is the measured one
        // (CIRISPersist#957's flat per-chunk adopt time at 2 GiB).
        //
        // edge v38.1.0: NO new host-set field. The pending-KeyGrant emitter
        // (CIRISEdge#775) is runtime-owned — spawned per sealed-content engine,
        // so it runs because `sealed_content` is set above — and its wake and
        // release-kick plumbing (`with_key_grant_wake`, `install_release_kick`)
        // is wired by the runtime itself. The one host fact #768 needed, the
        // backend's own node key, is set at boot (`arm_backend_node_key`).
        ..ReplicationRuntimeConfig::default()
    };
    let runtime = ReplicationRuntime::start(
        directory,
        transport as Arc<dyn ciris_edge::transport::Transport>,
        peers,
        runtime_config,
        Some(self_provider),
    )
    .await;

    // Wire the runtime's registry into the Edge's inbound dispatch (CIRISEdge#119) —
    // EXACTLY ONCE on the single long-lived runtime (set-once OnceLock; never
    // rebuild the runtime). Safe post-boot on the embedded path (see the fn doc).
    edge.install_replication_routing(&runtime);

    tracing::info!(
        initiator_peers = desired.len(),
        key_grant_door = true,
        "CEG-driven replication runtime started + routed into the shared Edge ({} consent-derived \
         Initiator peers; reconciler converges the rest at runtime via set_peers — no restart, \
         CIRISEdge#173 resolved). key_grant_door=true: key_grant rows project their wraps \
         through Engine::apply_replicated_key_grant (CIRISPersist#848) — a member reads \
         NotGranted with the row present only when the wrap was not addressed to it",
        desired.len(),
    );
    anyhow::Ok(Arc::new(runtime))
        })
        .await?;
    Ok(Some(Arc::clone(runtime)))
}

/// The one shared **Reticulum** edge runtime over the Engine's `SqliteBackend`
/// (directory + queue) and the node's transport-signing identity. The federation
/// signer is wired into the authenticated-announce path (AV-42); the transport-
/// tier RET dual-key identity load-or-generates at `ret_identity_path`.
/// Bridge the edge's Reticulum **announce-event bus** to `tracing`. Every
/// inbound announce the transport processes is logged — rooted (`Info`) with
/// the peer `key_id`, or rejected/failed (`Warning`/`Error`) with the reason —
/// so RNS rooting is observable in `ciris-server.log` instead of silent. This
/// is the diagnosability half of the rooting fix: the original `rooting: None`
/// gap was invisible precisely because announce processing logged nothing.
///
/// Runs for the process lifetime; the task exits when the bus is dropped
/// (transport teardown) or on a closed channel. A lagged receiver logs the
/// drop count rather than aborting — announces are periodic, so a missed batch
/// is re-emitted on the next `ANNOUNCE_INTERVAL`.
pub(crate) fn spawn_announce_logger(bus: Arc<ciris_edge::events::EventBus>) {
    use ciris_edge::events::EventSeverity;
    use tokio::sync::broadcast::error::RecvError;
    let mut rx = bus.subscribe_announces();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => match ev.severity {
                    EventSeverity::Warning | EventSeverity::Error => tracing::warn!(
                        peer = ?ev.peer_key_id,
                        "RNS announce not rooted: {}",
                        ev.message
                    ),
                    // An IGNORED announce is not a rooted peer. Reticulum is a
                    // SHARED network — every neighbour on the same interface
                    // announces, and most of them are not CIRIS nodes, so their
                    // app-data does not parse as an attestation. That is normal
                    // traffic, not an event about us.
                    //
                    // Logging it at INFO under the text "announce rooted (peer now
                    // reachable by key_id)" was doubly wrong: it fired every few
                    // seconds forever, and the headline contradicted its own
                    // payload ("...rooted (peer now reachable): announce IGNORED:
                    // app-data is not a CIRIS attestation"). An operator reading
                    // that reasonably concludes something is broken, or that peers
                    // are being rooted when none are.
                    EventSeverity::Info if is_ignored_announce(&ev.message) => {
                        tracing::debug!(
                            peer = ?ev.peer_key_id,
                            "RNS announce from a non-CIRIS neighbour ignored (normal on a shared \
                             Reticulum interface): {}",
                            ev.message
                        );
                    }
                    // NOT "rooted": edge emits this at Info for an ADVISORY
                    // cold-start admit too (the peer_admitted line beside it says
                    // `provenance=Advisory`). The old headline "announce rooted"
                    // read as a trust verdict and misled a #632 RCA. The message
                    // carries edge's own words; the headline claims nothing.
                    EventSeverity::Info => tracing::info!(
                        peer = ?ev.peer_key_id,
                        "RNS announce event (edge's words — NOT a rooting verdict): {}",
                        ev.message
                    ),
                },
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!("announce-logger lagged; dropped {n} announce events");
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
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
static HOST_EVENT_BUS: std::sync::OnceLock<Arc<ciris_edge::events::EventBus>> =
    std::sync::OnceLock::new();

pub(crate) fn spawn_event_bus_logger(bus: Arc<ciris_edge::events::EventBus>) {
    use ciris_edge::events::{EventKind, EventSeverity};
    use tokio::sync::broadcast::error::RecvError;
    let mut rx = bus.subscribe_all();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    // The announce logger already narrates AnnounceReceived.
                    if matches!(ev.kind, EventKind::AnnounceReceived) {
                        continue;
                    }
                    // A room-join row admitted (edge 45.2.0): one per roster,
                    // KeyPackage, Welcome... in a 12-person join; debug only.
                    if matches!(ev.kind, EventKind::RowAdmitted { .. }) {
                        tracing::debug!(kind = ?ev.kind, "edge-event: row admitted");
                        continue;
                    }
                    let dest = ev.destination_hash.as_deref().map(hex::encode);
                    let link = ev.link_id.as_deref().map(hex::encode);
                    match ev.severity {
                        EventSeverity::Warning | EventSeverity::Error => tracing::warn!(
                            kind = ?ev.kind,
                            peer = ?ev.peer_key_id,
                            dest = ?dest,
                            link = ?link,
                            "edge-event: {}",
                            ev.message
                        ),
                        EventSeverity::Info => tracing::info!(
                            kind = ?ev.kind,
                            peer = ?ev.peer_key_id,
                            dest = ?dest,
                            link = ?link,
                            "edge-event: {}",
                            ev.message
                        ),
                    }
                }
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!("event-bus logger lagged; dropped {n} events");
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
}

/// The device this node reports to link shaping (CC 5.4.3), and the policy it
/// runs. An operator's `CIRIS_DEVICE_KIND` (`server`, `home`, `phone`) wins and
/// runs that device's fleet default. Otherwise every node runs its platform's
/// fleet default (a home node on a desktop OS, a phone on Android/iOS), and the
/// canonical runs a server's — a Linux host would otherwise call itself `home`.
///
/// Steward 2026-11-09 (0.5.245): canonical shaping ON, on edge v44.1.1's 1,400 B
/// shaped frame and contact-first lane. Measured A/B (native `person_store` +
/// `av_call`, relayed through the canonical; seconds seen / keyed):
///
/// | edge     | canonical | stranger adds seeded | seeded adds stranger |
/// |----------|-----------|----------------------|----------------------|
/// | v44.1.0  | shaped    | 58.5 / 72.6          | —                    |
/// | v44.1.0  | off       | 15.4 / 29.2          | 49 / 88              |
/// | v44.1.1  | shaped    | 15.4 / 29.0          | 54.5 / 92.8          |
/// | v44.1.1  | off       | 15.4 / 29.9          | 49.4 / 86.7          |
///
/// A live call through the shaped canonical heard 300/300 frames each way
/// (max 42 ms). The seeded-adds-stranger direction misses 30 s with shaping
/// off too: that is not the shaper (followups 0.5.246). The late joiner's
/// ~730 s backlog is the same either way.
async fn shaping_device(
    engine: &Arc<Engine>,
    cfg: &ServerConfig,
) -> (
    ciris_edge::transport::link_shaping::DeviceState,
    ciris_edge::transport::link_shaping::ShapingPolicy,
) {
    use ciris_edge::transport::link_shaping::{DeviceKind, DeviceState, ShapingPolicy};
    let chosen = std::env::var("CIRIS_DEVICE_KIND").ok();
    if let Some(v) = chosen
        .as_deref()
        .filter(|v| DeviceKind::parse(v.trim()).is_none())
    {
        tracing::warn!(value = %v, "CIRIS_DEVICE_KIND is not server/home/phone; ignored");
    }
    let (device, policy, why) = match chosen.as_deref().map(str::trim).and_then(DeviceKind::parse) {
        Some(k) => {
            let d = DeviceState::of(k);
            (d, ShapingPolicy::for_device(&d), "CIRIS_DEVICE_KIND")
        }
        None => {
            let me = crate::node_key::wire_identity().unwrap_or(&cfg.key_id);
            if engine.is_canonical(me).await.unwrap_or(false) {
                let d = DeviceState::of(DeviceKind::Server);
                (
                    d,
                    ShapingPolicy::for_device(&d),
                    "the canonical: a server (steward 2026-11-09)",
                )
            } else if crate::host_kind::ServerTier::detect(&cfg.data_dir).qualifies {
                // Server tier (Eric, 2026-11-10): a data disk of at least 1 TB
                // and not a personal install. Blessed or not, it is a server.
                let d = DeviceState::of(DeviceKind::Server);
                (
                    d,
                    ShapingPolicy::for_device(&d),
                    "server tier: a data disk of at least 1 TB, not a personal install",
                )
            } else {
                let d = DeviceState::of(DeviceKind::platform_default());
                (d, ShapingPolicy::for_device(&d), "platform default")
            }
        }
    };
    tracing::info!(
        kind = ?device.kind, why,
        class = ?policy.class, scope = ?policy.scope, bytes_per_s = policy.bytes_per_s,
        "link shaping: device and policy"
    );
    (device, policy)
}

/// The room groups a call keys from (CIRISEdge#805 item 5): the same durable MLS
/// store the chat driver opens for this node. Read only when a call joins.
fn room_groups_for(key_id: &str) -> Arc<ciris_edge::mls::CohortGroups> {
    let me = crate::node_key::wire_identity().unwrap_or(key_id);
    // The SAME registry the chat driver takes its room groups from
    // (`mls_state::groups_for`): one live handle per room, so a call follows
    // the room's commits.
    crate::mls_state::groups_for(me)
}

async fn build_edge(
    engine: &Arc<Engine>,
    cfg: &ServerConfig,
    transport_node: bool,
    store_and_forward: bool,
    resolved: &crate::config_reconcile::ResolvedConfig,
    signer: Arc<dyn HardwareSigner>,
    pqc: Arc<dyn PqcSigner>,
) -> Result<Edge> {
    let backend = engine
        .sqlite_backend()
        .context("Engine must be SQLite-backed for the relay")?
        .clone();
    // The edge transport signer wraps the SAME sealed-Ed25519 federation key as
    // the Engine PLUS the ML-DSA-65 PQC half — so every federation envelope the
    // node emits carries a FULL HYBRID signature (Ed25519 + ML-DSA-65). One
    // federation identity per node (distinct from the RNS transport-tier identity
    // held in the keystore below).
    //
    // On a split home the wire identity is the NODE key, and the transport signs
    // with it. Signing with the actor while advertising the node is a node nobody
    // can attribute: every peer's rooting refuses the mismatch and drops its
    // frames, with nothing wrong on this side but one log line. That was the
    // no-AI hand-off, where the fold's edge carries the node key and this boot
    // came up as the actor (five-platform run 41905966241).
    let signer = match crate::node_key::held_node_edge_signer() {
        Some(node) if crate::node_key::wire_identity() == Some(node.key_id.as_str()) => node,
        _ => Arc::new(EdgeSigner::new(cfg.key_id.clone(), signer, Some(pqc))),
    };
    if let Some(wire) = crate::node_key::wire_identity() {
        anyhow::ensure!(
            wire == signer.key_id,
            "this node advertises {wire} but would sign as {}: no peer could attribute it, so \
             the transport refuses to start",
            signer.key_id
        );
    }

    // Hardware-backed transport-identity keystore (verify v5.2.0 #68 / edge #99):
    // TPM-sealed when available (the `tpm` feature + hardware), encrypted software
    // otherwise — auto-detects, never errors on absent hardware. Setting it on
    // ReticulumAuth makes ReticulumTransport::new adopt an existing
    // `ret_identity_path` *.rid byte-identically (archiving it to *.migrated-<ts>),
    // or generate-and-store the transport identity in the keystore.
    let keyring_dir = cfg.keyring_dir();
    std::fs::create_dir_all(&keyring_dir)
        .with_context(|| format!("create {}", keyring_dir.display()))?;
    let transport_keystore: Arc<dyn TransportIdentityKeystore> = Arc::new(
        BlobTransportKeystore::platform(cfg.keystore_alias.clone(), keyring_dir.clone())
            .map_err(|e| anyhow::anyhow!("open transport-identity keystore: {e}"))?,
    );
    tracing::info!(
        hardware_backed = transport_keystore.is_hardware_backed(),
        dir = %keyring_dir.display(),
        "transport-identity keystore opened"
    );

    // CIRISEdge#168 (v5.0) / CIRISServer#24 — Transport-node mode. When on, the
    // node forwards inbound packets for non-local destinations across its warm
    // interfaces, so a NAT'd/mobile edge that holds one outbound TCPClient link
    // to this public node (0.0.0.0:4242) gets its inbound routed back down that
    // link. Default ON for a fabric node (it IS the NAT-traversal infra); the
    // owner opts out via the `transport.node` config:* object (Phase 2). (Leviculum's builder
    // default is true; edge always calls .enable_transport explicitly, so this
    // value is honoured either way.)
    // A phone holds no listener: client-only interfaces, and no facilitator
    // (a UDP socket is a listener too).
    let client_only = client_only_interfaces(&cfg.bootstrap_peers);
    let serves_facilitator = transport_node && client_only.is_none();
    // CC 5.4.3 (edge v44.1): link shaping at the device's fleet default; the
    // canonical runs it off for 0.5.245 (steward 2026-11-08, see shaping_device).
    let (device, shaping) = shaping_device(engine, cfg).await;
    let ret_config = ReticulumTransportConfig {
        listen_addr: cfg.listen_addr,
        bootstrap_peers: cfg.bootstrap_peers.clone(),
        identity_path: inherited_ret_identity(cfg)?,
        announce_interval: announce_interval(),
        // ADVERTISE the wire identity — what peers are told this node is. On a
        // split node that is the NODE key; everywhere else it is `cfg.key_id`
        // and this is byte-identical to before.
        local_key_id: crate::node_key::wire_identity()
            .unwrap_or(&cfg.key_id)
            .to_owned(),
        // STORE under the original id (CIRISEdge#541, edge v18.10.0). These were
        // one value because they had always been the same value, and they are not
        // the same job: one is what peers are told, the other is where a 64-byte
        // Reticulum keypair lives on local disk.
        //
        // Coupling them across a split is a silent, unrecoverable break: an
        // existing keystore-backed node would MISS its stored entry under the new
        // advertised id, fall through to generate-and-store, and change its
        // destination hash — invalidating every saved peer route, with no error
        // anywhere. The node would come up healthy and unreachable.
        //
        // `None` when nothing moved, so a node that never split is untouched.
        transport_identity_storage_key: (crate::node_key::wire_identity()
            .is_some_and(|w| w != cfg.key_id))
        .then(|| cfg.key_id.clone()),
        local_epoch: 0,
        // Empty = edge's legacy listen + dial path (a fabric node's TCP server
        // on `listen_addr`); a phone's client-only list replaces it.
        interfaces: client_only.unwrap_or_default(),
        enable_transport: transport_node,
        // CIRISEdge#363: 30s bootstrap link keepalive (60s stale = 2× the
        // anti-entropy cadence) so an advisory-admitted link survives long enough
        // to exchange the Key + IdentityOccurrence planes that promote a peer to a
        // KEX'd delivery target — the first-mobile-trace delivery fix. (Clamped
        // into leviculum's valid band edge-side; an override can't escape the
        // DoS bound.)
        link_keepalive: Some(std::time::Duration::from_secs(30)),
        // CIRISEdge#508 item (d) — this is the composition root of the node
        // that actually wedged. leviculum's 256 default is documented as sized
        // for "small std platforms" with servers expected to override, and no
        // edge embedder could take that advice until v18.0.1 exposed the field.
        // Edge clamps into 16..=65_536 so this cannot escape its DoS bound.
        //
        // HEADROOM, NOT A CURE, and #508 says so in its own priority order:
        // capacity is item (d), LAST, behind the completion-mirror eviction of
        // live links and the single mutex that stall the consumer
        // (leviculum#56-#59). On the live canonical the control channel was
        // saturated because the consumer could not run, not because 256 was
        // too small — a larger channel would have delayed the flood, not
        // stopped it.
        control_channel_capacity: Some(4096),
        // CIRISEdge#499 — scope-native addressing. A canonical/serve node MUST
        // stay federation-visible: `false` makes it point-to-point only, and
        // edge warns that flipping a deployed node to invisible on upgrade
        // silently removes it from the mesh. This node announces by design.
        federation_visible: true,
        // CIRISEdge#492 (v17.5.0) — legacy-path posture. `interfaces` is empty
        // above, so the legacy `listen_addr` + `bootstrap_peers` path is what
        // runs and these two govern it.
        //
        // Both `None` = pre-v17.5.0 behaviour, unchanged. A substrate adopt is
        // the wrong place to move a fabric node's network posture.
        //
        // `ifac: None` at THIS layer. Not "no IFAC" as a policy — the member-only
        // posture and its rotating PQC passphrase are EDGE's to hold
        // (CIRISEdge#492 + persist v34's `key_grant` TransitMembership scope,
        // rotated by supersession). The composition root declaring an IFAC here
        // would be a second place that decides who may transit, competing with
        // the layer that actually distributes the material — and a passphrase
        // spelled in two places is the shape this codebase keeps paying for.
        //
        // Contrast the lens relay, which sets `transit: Some(false)`: that is a
        // node declaring it relays for NOBODY, which is its own fact to state.
        // Whom we relay FOR is edge's.
        ifac: None,
        // `transit: None` = leviculum's default (relay-by-default). Relay stays
        // ON here deliberately: this node IS the NAT-traversal infra, and a
        // mobile edge holding one outbound link to 0.0.0.0:4242 gets its inbound
        // routed back down that link only because this port carries transit.
        // `Some(false)` would silently strand every NAT'd peer.
        //
        // Distinct from `enable_transport` above — that is the node-wide
        // Transport-node mode; this is the legacy path's relay posture. Two axes,
        // not one knob spelled twice.
        transit: None,
        // CIRISEdge#805 item 8 / #915: direct links through NAT. Every server is
        // a facilitator (steward, 2026-10-28): a fabric node serves one on UDP
        // beside its TCP listener, so two NAT'd peers that share a room can
        // learn their public addresses from it and take a direct path. Every
        // node with a bootstrap peer proposes through it (see `direct_links`),
        // and accepts an upgrade only from a room peer or a consented contact.
        // Fixed at node build: leviculum takes it before the transport starts,
        // never later.
        direct_links: direct_links(
            serves_facilitator,
            cfg.listen_addr.port(),
            &cfg.bootstrap_peers,
        ),
        // CC 5.4.3 (edge v44.1): link shaping at the device's fleet default
        // (`shaping_device`): the canonical runs it off for 0.5.245, a home node
        // only its layer links, a phone per its network and opt-ins.
        shaping,
        device,
        // Edge v44 defaults (FSD/CIRIS_MESH.md R2): roster relays first. Forwarding
        // does not close on load (steward 2026-11-06): first contact is the role a
        // loaded relay keeps, and shedding is the levers' job.
        steer_roster_relays: true,
        relay_establish_budget: std::time::Duration::from_secs(5),
        forward_admission: Default::default(),
    };
    // CIRISServer#125 — gate the Reticulum announce's federation-IDENTITY
    // attestation on the `net.announce_ownership` opt-in (default FALSE). The
    // `ReticulumAuth.signer` is used ONCE at construction to sign edge's own
    // announce attestation (the AV-42 binding `key_id → transport destination` that
    // rooting peers verify). When the owner has NOT announced (self-scoped default),
    // we wire `None`: the transport still brings up + announces its raw destination
    // hash (so transport-node forwarding / NAT-traversal / link establishment all
    // work), but the announce carries NO identity attestation → rooting peers drop
    // it (fail-honest) → the node is not federation-identity-discoverable. The
    // promote op (POST /v1/federation/announce) sets `net.announce_ownership=true`;
    // this is BOOT-STRUCTURAL (the attestation is built once at transport
    // construction), so the authenticated announce takes effect on the NEXT boot.
    // This does NOT touch the envelope-signing path: the Edge builder's `.signer(…)`
    // below still wires the SAME signer for federation envelope signatures.
    // Edge v7.0+ requires the federation signer for BOTH the announce attestation
    // (AV-42 app-data) AND the explicit-hash destination derivation. Setting signer=None
    // was valid in v6.x for "no attestation in announce", but now hard-fails at transport
    // construction. The signer is always wired.
    //
    // Privacy is delivered by the OWNER BINDING being `cohort_scope: self` by default
    // (not by suppressing the transport announce). The announce attests the NODE key
    // (ciris-client-XXX) — NOT the owner's fed-ID; the owner identity is invisible until
    // promoted via POST /v1/federation/announce (cohort_scope: federation).
    if resolved.announce_ownership {
        tracing::info!(
            "net.announce_ownership=true — owner binding promoted to federation scope; \
             federation-identity-discoverable"
        );
    } else {
        tracing::info!(
            "net.announce_ownership=false (self-scoped default) — owner binding is private \
             (cohort_scope: self); transport announces the NODE key for routing but the OWNER \
             identity is not federation-visible. Promote via POST /v1/federation/announce."
        );
    }
    // ── Announce rooting (the AV-42 authenticated cold-start) ──────────────
    // The persist `federation_keys` directory IS the edge's `RootingDirectory`
    // — `ciris_edge::verify` blanket-implements `RootingDirectory` for any
    // `FederationDirectory`, so `backend` (the shared `SqliteBackend`) drops in
    // directly. This is load-bearing: on every inbound announce the edge calls
    // `root_binding(key_id, claimed_ed25519)` against this directory, verifies
    // the AV-42 attestation, and records `key_id → transport-identity` so the
    // peer becomes addressable by `key_id` over RNS. With `rooting: None` the
    // edge DROPS every announce ("no rooting directory configured") and NO peer
    // is EVER reachable by key_id — the mesh-relay times out even though the
    // peer's key record is right there in the directory. That silent gap was
    // the root cause of the mesh-seed relay timeouts; wiring it here is the fix.
    // Rooting is announce-driven and self-heals: a peer re-roots within one
    // ANNOUNCE_INTERVAL (300 s) — sooner on link reconnect — after any restart.
    let rooting: Arc<dyn ciris_edge::RootingDirectory> = backend.clone();

    // ── Observability: surface every announce root/reject in the node log ──
    // The reason the rooting gap was invisible for so long is that announce
    // processing emitted NOTHING to the log. Wire the edge announce-event bus
    // and bridge it to `tracing`, so "did peer X root, or why was it rejected?"
    // is answerable from `ciris-server.log` instead of a mystery. Subscribe
    // BEFORE the transport starts so no early announce is missed.
    let event_bus = Arc::new(ciris_edge::events::EventBus::default());
    // The replication runtime announces room-join rows on this same bus
    // (edge 45.2.0 `RowAdmitted`, CIRISEdge#1029); it starts later.
    let _ = HOST_EVENT_BUS.set(Arc::clone(&event_bus));
    spawn_announce_logger(Arc::clone(&event_bus));
    spawn_event_bus_logger(Arc::clone(&event_bus));

    let ret_auth = ReticulumAuth {
        signer: Some(Arc::clone(&signer)),
        rooting: Some(rooting),
        // `resolver` stays `None` BY DESIGN, not oversight. An out-of-band
        // `PeerResolver` must return the peer's 64-byte Reticulum transport
        // identity (x25519‖ed25519); that is conveyed ONLY inside the
        // authenticated announce that `rooting` above already consumes, and is
        // NOT stored in `federation_keys` (which holds the fed *signing* key).
        // So `rooting` covers 100% of key_id addressing; a standalone resolver
        // would need edge to expose the rooted identity for persistence and
        // would add a second, weaker (non-announce-verified) trust path.
        resolver: None,
        event_bus: Some(Arc::clone(&event_bus)),
        transport_identity_keystore: Some(transport_keystore),
        ..ReticulumAuth::default()
    };
    let mut transport = ReticulumTransport::new(ret_config, ret_auth)
        .await
        .map_err(|e| anyhow::anyhow!("build reticulum transport: {e}"))?;

    // CIRISEdge#169 (v5.0, §24 propagation) / CIRISServer#24 — store-and-forward.
    // Messages addressed to a currently-unreachable (asleep/offline) mobile edge
    // are queued in a bounded per-destination store and drained on the
    // destination's wake-up fetch, instead of failing. We use edge's own
    // reference `MemoryStoreAndForward` (bounded: 256 entries/dest, 64 MiB total,
    // 7-day TTL — its `StoreAndForwardConfig::default`); a persist-backed queue
    // is a future upgrade. `PendingOrLive` makes a send to an unreachable
    // destination fall back to the queue (returning `Queued`) rather than error.
    // APNs push-to-wake is a mobile/bridge concern and stays out of scope here.
    if store_and_forward {
        let saf: Arc<dyn StoreAndForward> =
            Arc::new(MemoryStoreAndForward::new(StoreAndForwardConfig::default()));
        transport = transport.with_store_and_forward(saf, PendingDelivery::PendingOrLive);
    }
    let transport = Arc::new(transport);
    tracing::info!(
        transport_node,
        store_and_forward,
        "reticulum NAT-traversal infra configured (CIRISServer#24): transport-node forwarding + store-and-forward propagation"
    );
    let mut builder = Edge::builder()
        .directory(backend.clone())
        // CIRISEdge#683/#727: first contact (a never-seen device's key record),
        // the requester's introductions and the owner-binding rung all read
        // edge's FEDERATION directory. It was never wired here, so every one of
        // them answered "first contact needs a federation directory" or quietly
        // skipped — the add-device flow (#177) found it on its first run.
        .federation_directory(engine.federation_directory())
        .queue(backend)
        .signer(signer)
        // The TYPED reticulum path (not the generic `.transport(Arc<dyn Transport>)`):
        // it both wires the transport for run/dispatch AND records it so
        // `Edge::local_transport_pubkey()` / `local_dest_hash()` resolve — which
        // populate the RET-transport role of GET /v1/identity.
        .reticulum_transport(transport)
        // CIRISEdge#805 item 5: the room groups a call keys from (edge's
        // `join_call`). The same durable MLS store the chat driver opens for
        // this node; read only when a call joins.
        .room_groups(room_groups_for(&cfg.key_id))
        // THE SERVE SIDE OF THE BLOB SWARM (CIRISEdge#55). A peer that holds a
        // row pointing at bytes this node has asks for them with a
        // `BlobChunkFetch`; without a source wired here edge drops it —
        // `BlobChunkFetch received but no BlobChunkSource wired; dropping` —
        // and the peer's puller times out on a holder that answered nothing.
        // That is what the first scope-native chat fetch did on 0.5.213
        // (CIRISServer#612): every blob-backed body this node authored was
        // held, announced, routed to, and never served. Persist's source
        // answers through the gated peer-serve door (store gate + AV-13 caps)
        // and, with the register the apply path writes withdrawals to, refuses
        // a blob whose every reference has been withdrawn (CIRISEdge#606).
        .blob_chunk_source(Arc::new(crate::backend::ServerBlobChunkSource::new(engine)));
    tracing::info!(
        "blob chunk source wired — this node SERVES the bytes it holds to a peer's \
         BlobChunkFetch through persist's gated peer-serve door, answers the blob's SCOPE \
         from its referencing row (edge's own BlobMeaning, so pull and serve agree) and \
         refuses a blob whose references were all withdrawn (CIRISEdge#55 / #499 / #606). \
         Without this line in a boot log every blob-backed body this node authors is \
         held, announced, routed to, and never served"
    );

    // CIRISServer 0.5.58 — attach a serial LoRa/RNode radio transport when
    // `net.radio.enabled` is set (Transport card). SERIAL-CAPABLE TARGETS ONLY
    // (matches the `serialport`/`mod radio` gate): macOS, Windows, linux-gnu
    // x86_64/aarch64. Excluded on armv7/musl (no cross libudev) + android/ios
    // (sandboxed — that's the host-app shim path). A driver-open failure is logged
    // and the node continues on Reticulum alone (never fatal to boot).
    #[cfg(any(
        target_os = "macos",
        target_os = "windows",
        all(
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    if resolved.radio_enabled && !resolved.radio_serial_port.trim().is_empty() {
        let params = crate::radio::RadioParams {
            serial_port: resolved.radio_serial_port.clone(),
            frequency_hz: resolved.radio_frequency_hz,
            bandwidth_hz: resolved.radio_bandwidth_hz,
            spreading_factor: resolved.radio_spreading_factor,
            coding_rate: resolved.radio_coding_rate,
            tx_power_dbm: resolved.radio_tx_power_dbm,
        };
        match crate::radio::build_packet_radio_transport(&params, Arc::clone(engine)) {
            Ok(radio) => {
                builder = builder.transport(radio as Arc<dyn ciris_edge::transport::Transport>);
                tracing::info!(
                    port = %resolved.radio_serial_port,
                    freq_hz = resolved.radio_frequency_hz,
                    sf = resolved.radio_spreading_factor,
                    "attached serial LoRa/RNode radio transport to the Edge"
                );
            }
            Err(e) => tracing::error!(
                error = %e, port = %resolved.radio_serial_port,
                "radio transport open FAILED — continuing on Reticulum only"
            ),
        }
    }
    // On non-serial-capable targets (armv7/musl/android/ios) the radio attach is
    // compiled out, so `resolved` would be unused there — silence it.
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        all(
            target_os = "linux",
            target_env = "gnu",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )))]
    let _ = resolved;

    // ── ARM SCOPE-NATIVE ADDRESSING (CIRISServer#451 item 2) ───────────────
    //
    // Group addresses derive from directory state and are NEVER announced
    // (CC 5.4.6, default-deny for unregistered destinations). Until this is
    // installed the scope gates are deliberately DEFAULT-OPEN — edge is
    // explicit that the arming event is the server's call, not an upstream
    // wait, so leaving it unarmed is a decision to keep every scope addressed
    // by one `sha256(fed_pubkey)[..16]` that an observer can link across every
    // context the node participates in.
    //
    // THE TRADE, because this node is on the paying side of it. Edge draws the
    // line at federation visibility: a node that is NOT federation-visible is
    // point-to-point anyway and gains unlinkable per-context addresses for
    // nothing. A node that IS visible — this one — moves its SCOPED flows off
    // the federation plane onto one-hop delivery. That is a real cost and the
    // reason edge keeps this separate from `federation_visible` rather than
    // riding it.
    //
    // Armed deliberately: the fleet upgrades together before trace testing, so
    // there is no window where an armed node and an unarmed peer disagree about
    // where a scoped flow is addressed.
    //
    // `DEFAULT_CONVERGENCE_WINDOW` (300s) is how long a superseded epoch stays
    // reachable after a rotation. Seal earlier and a peer that has not re-keyed
    // is cut off; later and a rotated-away address stays live longer. Taking
    // edge's default rather than inventing a number we have no measurement for.
    let builder =
        builder.scope_native_addressing(ciris_edge::scope_lifecycle::DEFAULT_CONVERGENCE_WINDOW);

    let edge = builder
        .build()
        .map_err(|e| anyhow::anyhow!("build shared Edge: {e}"))?;
    tracing::info!(
        convergence_secs = ciris_edge::scope_lifecycle::DEFAULT_CONVERGENCE_WINDOW.as_secs(),
        "scope-native addressing ARMED — scoped flows are one-hop and their \
         destinations are never announced (CC 5.4.6)"
    );
    // CIRISEdge#499 — the third verb of the plane the line above armed. A
    // group's superseded epoch stays reachable for the convergence window and
    // is then SEALED; edge's contract is that the host calls `seal_due` on a
    // timer ("…and on a timer: life.seal_due(Instant::now())"). Install and
    // advance happen where rooms are keyed (`contacts_chat::ensure_room_addresses`);
    // nothing else calls this, so without it a rotated-away address would stay
    // live forever. Named phase + jitter per `loop_cadence` (CIRISServer#575).
    spawn_scope_seal_loop(&edge);
    tracing::info!(ret = %cfg.listen_addr, "shared reticulum edge runtime built");
    Ok(edge)
}

/// The scope-address seal pass (CIRISEdge#499), for whichever Edge carries a
/// scope lifecycle — the one `build_edge` armed, or the agent's Edge armed by
/// `Edge::arm_fold_host` in the fold. No lifecycle, no loop.
fn spawn_scope_seal_loop(edge: &Edge) {
    if let Some(life) = edge.scope_lifecycle().cloned() {
        crate::workload::spawn_loop("scope_seal", async move {
            let period = std::time::Duration::from_secs(60);
            let mut schedule = crate::loop_cadence::Cadence::new("scope_seal", period);
            loop {
                schedule.tick().await;
                let out = life.seal_due(std::time::Instant::now());
                if out.sealed > 0 || out.unretired > 0 {
                    tracing::info!(
                        sealed = out.sealed,
                        unretired = out.unretired,
                        "scope-address seal pass: superseded epochs past the convergence \
                         window retired (CIRISEdge#499)"
                    );
                }
            }
        });
    }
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
    hints: &[(String, ciris_persist::federation::types::TransportHint)],
) -> Vec<std::net::SocketAddr> {
    let mut out = Vec::new();
    for (key_id, h) in hints {
        if h.kind != "ip" {
            continue;
        }
        match h.destination.parse::<std::net::SocketAddr>() {
            Ok(addr) => out.push(addr),
            Err(e) => tracing::warn!(
                canonical = %key_id,
                dest = %h.destination,
                error = %e,
                "canonical ip transport hint is not host:port — skipping"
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

/// Authority slice — folds in at **Server 0.6** (CIRISRegistry#76). Attaches to
/// the shared Edge (the node's single identity) + serves the registry trust
/// surface over the shared Engine. SCAFFOLD. (0.5 is config-as-CEG; registry is 0.6.)
async fn compose_registry(_edge: &Edge, _engine: &Arc<Engine>, _cfg: &ServerConfig) -> Result<()> {
    todo!("registry slice (Server 0.6) — pin ciris-registry-core (history: CIRISRegistry#76) + attach to the shared Edge")
}

/// Consensus slice — folds in at **Server 1.0** (CIRISNodeCore#38). `install(&edge)`
/// on the shared Edge + the WBD `route_deferral` / Wise-Authority surface. SCAFFOLD.
async fn compose_node(_edge: &Edge, _engine: &Arc<Engine>, _cfg: &ServerConfig) -> Result<()> {
    todo!("node slice (Server 1.0) — pin ciris-node-core (tracked: CIRISNodeCore#38) + install(&edge)")
}

#[cfg(test)]
mod bootstrap_hint_tests {
    use super::ip_addrs_from_hints;
    use ciris_persist::federation::types::TransportHint;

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
    use ciris_persist::prelude::{Engine, LocalSigner};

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
            .register_federation_key(ciris_persist::federation::SignedKeyRecord {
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
    use ciris_edge::transport::transit_kex_custody::seed_path as seed;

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
            ciris_edge::transport::direct_path::DirectAccept::RoomPeers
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
