//! The public **adapter seam** — a Rust mirror of CIRISAgent's
//! `BaseAdapterProtocol`, so a downstream crate (e.g. CIRISStatus) can be
//! "ciris-server + an adapter": it contributes HTTP routes + a background
//! lifecycle task to the SAME shared core (one persist `Engine` + one Reticulum
//! `Edge`) the composition root already builds, instead of re-composing the
//! substrate itself (MISSION §1.2 — no core builds its own Edge).
//!
//! The agent's adapter contract (Python) is:
//!   `start()` / `stop()` / `get_config()` / `get_status()` /
//!   `get_services_to_register()` / `run_lifecycle(agent_task)`, with a `runtime`
//!   handle to the shared core. The Rust equivalents on ciris-server are the
//!   methods of [`Adapter`] below; [`AdapterContext`] is the `runtime` handle.
//!
//! This is **additive**: `serve()` keeps booting with the [`NoopAdapter`], so the
//! default behavior and all existing tests are unchanged.

use std::sync::Arc;

use crate::config::ServerConfig;
use crate::gone::persist::prelude::Engine;

/// The shared-core handle an [`Adapter`] receives — the Rust mirror of the
/// agent adapter's `runtime` argument. Carries the ONE persist [`Engine`] (the
/// shared corpus), the node's federation `key_id`, and the resolved
/// [`ServerConfig`]. Cheap to clone (the engine is already `Arc`, the rest are
/// owned `String`/config), so it is captured by clone into both the router
/// closure and the lifecycle task.
#[derive(Clone)]
pub struct AdapterContext {
    /// The one shared persist `Engine` (the corpus the whole node reads/writes).
    pub engine: Arc<Engine>,
    /// The node's federation `key_id` (the steward identity attestations are
    /// authored under).
    pub key_id: String,
    /// The fully-resolved node configuration.
    pub cfg: ServerConfig,
    /// The door to the services outside the mesh. What an adapter wants asked of
    /// one, the node asks: it runs the unit, holds the keys and signs what came
    /// back ([`crate::units`]).
    pub units: Arc<dyn ciris_units::Door>,
}

/// Who asked the node to stop, as a brain in this process is told
/// ([`LocalBrain::stop_grace`], [`LocalBrain::before_stop`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOrigin {
    /// SIGINT (Ctrl-C).
    Interrupt,
    /// SIGTERM (`docker stop`, systemd, a launcher's kill).
    Terminate,
    /// A request inside the process: [`crate::node_control::request_shutdown_from`]
    /// and the text it was given (the node's local-shutdown route, an embedding
    /// host, or the brain itself once its own closing is over).
    Requested(&'static str),
}

/// **A brain that runs in this process.**
///
/// [`Adapter::brain_upstream`] describes a brain that listens on an address of
/// its own (the Python agent on `127.0.0.1:8080`). The node asks that address
/// for three things: the brain's half of `GET /v1/system/health`, every request
/// the node does not serve itself, and the writes on `/v1/memory`, whose reads
/// the node serves. A brain written in Rust has no address. This trait is the
/// same three questions asked in process, and one the address could not
/// answer: the brain is told of a stop before the node begins it.
///
/// A serve with a local brain runs an agent, so the home's configured key is
/// the AGENT's: it is registered as `agent` on a new home, and the node takes
/// a key of its own (`crate::node_key::resolve_node_identity`), as it does
/// when the Python agent registers its engine key before it starts the node.
///
/// An adapter names a local brain or an upstream, never both.
#[async_trait::async_trait]
pub trait LocalBrain: Send + Sync {
    /// The brain's whole HTTP surface. The node mounts it where it mounts the
    /// proxy to an upstream: every request the node does not serve itself (no
    /// route, or a route without that method), the writes on the `/v1/memory`
    /// paths and the drawn memory graph go to this router. The node's own
    /// routes are matched first, so nothing of the node's is shadowed and a
    /// route on both sides cannot stop the boot.
    ///
    /// Called once, when the read API is built. Requests can arrive before
    /// [`Adapter::start`] has run; a brain that is still starting answers for
    /// that time itself.
    ///
    /// What the node does before a request reaches this router is what it does
    /// before the proxy: until the node has an owner, and where it listens on
    /// this device only, a caller from elsewhere is refused
    /// ([`crate::proxy::UntilOwned`]); a request that carries
    /// [`crate::proxy::FORWARDED_BY`] is answered 404; and the headers with
    /// which a proxy in front of an agent names a signed-in person are removed.
    /// The memory writes are not held by the first rule, as with an upstream:
    /// the brain checks the caller itself.
    fn router(&self, ctx: &AdapterContext) -> axum::Router;

    /// The brain's half of `GET /v1/system/health`: the object a brain with an
    /// address answers under `data` (`cognitive_state`, `services`,
    /// `cognitive`, `agent_id`, `degraded_mode`, `warnings`). `None` says the
    /// brain did not answer, and health reports it attached and not reachable.
    /// `authorization` is the caller's header, so the brain can word its
    /// warnings for who is asking. Held to three seconds by the node.
    async fn health(&self, authorization: Option<&axum::http::HeaderValue>) -> Option<serde_json::Value>;

    /// How long the brain may take in [`LocalBrain::before_stop`] for a stop
    /// from `origin`. Zero (the default) means the brain is not asked.
    fn stop_grace(&self, origin: StopOrigin) -> std::time::Duration {
        let _ = origin;
        std::time::Duration::ZERO
    }

    /// The node was asked to stop and has not begun to: the read API still
    /// answers, the mesh is up and the store is open. The brain closes what it
    /// has to close (an agent is told of the shutdown and heard) and returns.
    /// The node then stops as it always does, and [`Adapter::stop`] runs at its
    /// usual place, after the listener and the mesh are gone.
    ///
    /// The wait ends with this call, with [`LocalBrain::stop_grace`], or with
    /// another stop trigger (a second Ctrl-C, or a stop of another kind),
    /// whichever comes first. A second SIGTERM ends the process at once, as it
    /// does without a brain. The brain cannot prevent the stop.
    async fn before_stop(&self, origin: StopOrigin) {
        let _ = origin;
    }
}

/// An adapter's runtime status — the mirror of the agent adapter's
/// `get_status()`.
#[derive(Debug, Clone)]
pub struct AdapterStatus {
    /// A stable identifier for this adapter instance.
    pub adapter_id: String,
    /// Whether the adapter's lifecycle is currently running.
    pub running: bool,
}

/// An adapter's static configuration — the mirror of the agent adapter's
/// `get_config()`.
#[derive(Debug, Clone)]
pub struct AdapterConfig {
    /// The adapter's type tag (e.g. `"noop"`, `"status"`).
    pub adapter_type: String,
    /// Whether the adapter is enabled.
    pub enabled: bool,
}

/// The adapter seam — a Rust mirror of CIRISAgent's `BaseAdapterProtocol`.
///
/// An adapter contributes HTTP routes + a background lifecycle task to the shared
/// core. The composition root ([`crate::serve_with_adapter`]) calls these methods
/// in the same order the agent runtime drives a Python adapter: `get_config` /
/// `get_status` for introspection, `get_services_to_register` ([`Adapter::routers`])
/// to fold in the HTTP surface, `start` once before the lifecycle, then
/// `run_lifecycle` for the long-running loop, and finally `stop` on shutdown.
#[async_trait::async_trait]
pub trait Adapter: Send + Sync {
    /// Mirror of the agent adapter's **`get_config()`** — the adapter's static
    /// configuration (type tag + enabled flag).
    fn adapter_config(&self) -> AdapterConfig;

    /// Mirror of the agent adapter's **`get_status()`** — the adapter's current
    /// runtime status.
    fn status(&self) -> AdapterStatus;

    /// Mirror of the agent adapter's **`get_services_to_register()`** — the HTTP
    /// surface the adapter contributes. Each returned [`axum::Router`] is merged
    /// onto the node's read-API listener. Defaults to no routes.
    fn routers(&self, ctx: &AdapterContext) -> Vec<axum::Router> {
        let _ = ctx;
        Vec::new()
    }

    /// **The folded brain's base URL, when one is attached** (CIRISServer#390).
    ///
    /// A node that proxies an agent serves BOTH surfaces on one port, and the
    /// universal client decides node-vs-agent from `/v1/system/health`
    /// (`cognitive_state`, or a non-empty service map). But health is a
    /// SUBSTRATE path — the node answers it natively and never proxies it — so a
    /// folded agent reported as a bare NODE, and the client hid the very surface
    /// it was connected to.
    ///
    /// Returning the upstream here lets the health handler ASK the brain and
    /// merge its cognitive half in, so one base URL answers both meanings. The
    /// alternative (proxying the health path wholesale) would lose the node's
    /// own liveness on the same path — the endpoint has to be the UNION, because
    /// it is the union that is true.
    ///
    /// `None` (the default) means a bare node: no brain, and health says so.
    fn brain_upstream(&self) -> Option<String> {
        None
    }

    /// **The brain in this process, when there is one** ([`LocalBrain`]).
    ///
    /// The in-process twin of [`Adapter::brain_upstream`]. With a local brain
    /// the node reports an attached agent exactly as it does with an upstream:
    /// the health union, the conformance word
    /// [`crate::proxy::FEATURE_FORWARDS_AGENT`], the data routes that ask
    /// whether an assistant is attached, and the memory writes. `None` (the
    /// default) changes nothing. Naming both a local brain and an upstream is
    /// refused at boot.
    fn local_brain(&self) -> Option<Arc<dyn LocalBrain>> {
        None
    }

    /// **The path prefixes this adapter reverse-proxies** (0.6 rev 21,
    /// CIRISServer#917). Checked at boot, before anything is opened, against
    /// every route the node mounts itself ([`crate::brain_fold::check_prefixes`]):
    /// a node route under a proxied prefix would answer instead of the brain.
    /// Defaults to none.
    fn proxy_prefixes(&self) -> Vec<String> {
        Vec::new()
    }

    /// Mirror of the agent adapter's **`start()`** — one-shot setup run once
    /// before the lifecycle task is spawned. Defaults to a no-op.
    async fn start(&self, ctx: &AdapterContext) -> anyhow::Result<()> {
        let _ = ctx;
        Ok(())
    }

    /// Mirror of the agent adapter's **`run_lifecycle(agent_task)`** — the
    /// long-running background loop. Returns when `shutdown` flips to `true`
    /// (the composition root sends `true` on ctrl-c). Defaults to returning
    /// immediately.
    async fn run_lifecycle(
        &self,
        ctx: &AdapterContext,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let _ = (ctx, &mut shutdown);
        Ok(())
    }

    /// Mirror of the agent adapter's **`stop()`** — teardown run once on
    /// shutdown, after the lifecycle is signalled to stop. Defaults to a no-op.
    async fn stop(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// The default adapter — contributes nothing. `serve()` boots with this, so the
/// node's default behavior is byte-identical to the pre-seam composition.
pub struct NoopAdapter;

#[async_trait::async_trait]
impl Adapter for NoopAdapter {
    fn adapter_config(&self) -> AdapterConfig {
        AdapterConfig {
            adapter_type: "noop".to_string(),
            enabled: true,
        }
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus {
            adapter_id: "noop".to_string(),
            running: false,
        }
    }
}
