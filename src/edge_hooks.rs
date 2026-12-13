//! **Where the node's host-side signals meet edge** (0.6 rev 20, CIRISServer#912;
//! 0.5's `edge_hooks`, `capacity_monitor::PressureSink`).
//!
//! Two seams, each a trait the server drives and edge answers:
//!
//! - [`crate::node_lifecycle::TransportSleep`]: `enter_background` suspends the
//!   transport within the host's deadline, `enter_foreground` resumes it.
//! - [`PressureSink`]: the host's load verdict ([`LoadPressure`]) goes to edge's
//!   service ladder, which picks what to shed.
//!
//! **EDGE-47.0.1 — the binding point.** Edge v47.0.0's `MeshHandle` has neither a
//! suspend/resume pair nor `set_load_pressure`; Eric put both into edge 47.0.1.
//! Until that tag is pinned, [`register_mesh`] binds nothing: no sleep is
//! registered (a background reports `transport: "none_registered"`) and the
//! pressure is held here ([`current`]) and reaches no ladder. A stop and a
//! restart of the mesh are NOT used as a stand-in: every rooms, calls and
//! add-device consumer holds the running `MeshRuntime`. When 47.0.1 lands, the
//! two `EDGE-47.0.1` blocks below become `MeshSleep` / `MeshPressure` over the
//! handle's verbs, registered exactly as 0.5 registered `EdgeSleep` /
//! `EdgePressure`.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};

/// How loaded the host is: the value edge's `set_load_pressure` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoadPressure {
    /// Within budget: full operation.
    Normal,
    /// Over a warning threshold.
    Warning,
    /// Over a critical threshold.
    Critical,
}

impl LoadPressure {
    /// The word the log and the operator read.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Warning,
            2 => Self::Critical,
            _ => Self::Normal,
        }
    }
}

/// Where the pressure goes: edge's `set_load_pressure` (EDGE-47.0.1). Called on
/// every verdict; cheap.
pub trait PressureSink: Send + Sync {
    /// The host's verdict.
    fn set_load_pressure(&self, p: LoadPressure);
}

static SINK: RwLock<Option<Arc<dyn PressureSink>>> = RwLock::new(None);

/// The sink and the held verdict are process-global: unit tests that touch
/// them take this lock (`capacity_monitor`'s tests too).
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Register the sink the pressure is fed to. A later call replaces it; the
/// pressure held now is fed to it at once.
pub fn set_sink(s: Arc<dyn PressureSink>) {
    s.set_load_pressure(current());
    *SINK.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(s);
}

/// Forget the sink (a mesh that stopped; tests).
pub fn clear_sink() {
    *SINK.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Whether a sink is registered.
#[must_use]
pub fn sink_registered() -> bool {
    SINK.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
}

/// The host's last verdict.
#[must_use]
pub fn current() -> LoadPressure {
    LoadPressure::from_u8(CURRENT.load(Ordering::Relaxed))
}

/// The host's verdict: held, logged on a change, and fed to the sink. Returns
/// whether a sink took it.
pub fn report_pressure(p: LoadPressure) -> bool {
    let was = LoadPressure::from_u8(CURRENT.swap(p as u8, Ordering::Relaxed));
    if was != p {
        tracing::info!(was = was.as_str(), now = p.as_str(), "LOAD PRESSURE changed");
    }
    let sink = SINK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    match sink {
        Some(s) => {
            s.set_load_pressure(p);
            true
        }
        None => false,
    }
}

/// Connect the lifecycle and the pressure to this node's mesh. A re-serve
/// replaces both.
///
/// EDGE-47.0.1: edge v47.0.0's `MeshHandle` has no suspend/resume and no
/// `set_load_pressure`, so nothing is bound and the reason is logged. Edge
/// 47.0.1's verbs are `MeshHandle::suspend(&self, Duration) -> bool` (async;
/// true = quiescent before the deadline), `MeshHandle::resume(&self)` (async;
/// reopens, kicks every round coalesced per peer and kind, redials) and
/// `MeshHandle::set_load_pressure(&self, ciris_edge::load_ladder::LoadPressure)
/// -> ServiceTier`. On the 47.0.1 pin, uncomment the `EDGE-47.0.1` block at the
/// end of this file and replace this body with:
///
/// ```text
/// crate::node_lifecycle::set_transport(Arc::new(MeshSleep {
///     mesh: Arc::clone(mesh),
///     runtime: tokio::runtime::Handle::current(),
/// }));
/// set_sink(Arc::new(MeshPressure(Arc::clone(mesh))));
/// ```
pub fn register_mesh(mesh: &Arc<crate::mesh_runtime::MeshRuntime>) {
    crate::node_lifecycle::set_transport(Arc::new(MeshSleep {
        mesh: Arc::clone(mesh),
        runtime: tokio::runtime::Handle::current(),
    }));
    set_sink(Arc::new(MeshPressure(Arc::clone(mesh))));
    tracing::info!(
        "LIFECYCLE: the mesh is bound: a background suspends it and a foreground resumes it; \
         the host's load verdict reaches edge's service ladder (forwarding is never shed)"
    );
}

// ── The binding (edge 47.0.1+: suspend, resume, set_load_pressure) ──────────

/// How long past its own deadline to wait for `suspend` to answer.
const SUSPEND_GRACE: std::time::Duration = std::time::Duration::from_millis(500);
/// How long a foregrounding host waits for the transport before its loops resume.
const RESUME_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Sleeps and wakes the mesh. The host calls these from its lifecycle
/// callback, so the work goes to the node's runtime and the caller waits on
/// a channel, never with `block_on` (0.5's `EdgeSleep`).
pub struct MeshSleep {
    pub mesh: Arc<crate::mesh_runtime::MeshRuntime>,
    pub runtime: tokio::runtime::Handle,
}

impl crate::node_lifecycle::TransportSleep for MeshSleep {
    fn suspend(&self, deadline: std::time::Duration) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        let mesh = Arc::clone(&self.mesh);
        self.runtime.spawn(async move {
            let g = mesh.handle().await;
            let q = match g.as_ref() { Some(h) => h.suspend(deadline).await, None => false };
            let _ = tx.send(q);
        });
        rx.recv_timeout(deadline + SUSPEND_GRACE).unwrap_or(false)
    }
    fn suspend_report(&self, deadline: std::time::Duration) -> crate::node_lifecycle::SuspendOutcome {
        use crate::node_lifecycle::SuspendOutcome;
        let (tx, rx) = std::sync::mpsc::channel();
        let mesh = Arc::clone(&self.mesh);
        self.runtime.spawn(async move {
            let started = std::time::Instant::now();
            let g = mesh.handle().await;
            let q = match g.as_ref() {
                Some(h) => {
                    // Edge's own account of what was still running. Logged
                    // when the suspend FINISHES, which may be after the
                    // host's wait gave up: edge 47.4.x bounds its drain by
                    // the deadline but not its link closes or the transport
                    // stop, so it can overrun (edge's answer, 2026-12-13).
                    // Either way it closes every link and stops the
                    // transport before it returns.
                    let r = h.suspend_report(deadline).await;
                    tracing::info!(
                        took_ms = started.elapsed().as_millis() as u64,
                        deadline_ms = deadline.as_millis() as u64,
                        quiescent = r.quiescent,
                        already_suspended = r.already_suspended,
                        links_open = r.links_open,
                        sends_in_flight = r.sends_in_flight,
                        dials_running = r.dials_running,
                        sessions_running = r.sessions_running,
                        link_tasks_running = r.link_tasks_running,
                        "LIFECYCLE background — the mesh's suspend finished: links closed and the \
                         transport stopped; the counts are what was still running at its deadline"
                    );
                    r.quiescent
                }
                None => false,
            };
            let _ = tx.send(q);
        });
        match rx.recv_timeout(deadline + SUSPEND_GRACE) {
            Ok(true) => SuspendOutcome::Quiescent,
            Ok(false) => SuspendOutcome::NotQuiescent,
            // The suspend is still running on the node's runtime; it is not
            // cancelled, and it logs its own line when it finishes.
            Err(_) => SuspendOutcome::NoAnswer,
        }
    }
    fn resume(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        let mesh = Arc::clone(&self.mesh);
        self.runtime.spawn(async move {
            let g = mesh.handle().await;
            if let Some(h) = g.as_ref() { h.resume().await; }
            let _ = tx.send(());
        });
        if rx.recv_timeout(RESUME_WAIT).is_err() {
            tracing::warn!("LIFECYCLE foreground — the mesh is still reopening; the loops resume anyway");
        }
    }
}

/// Feeds the host's verdict to edge's service ladder (0.5's `EdgePressure`).
pub struct MeshPressure(pub Arc<crate::mesh_runtime::MeshRuntime>);

impl PressureSink for MeshPressure {
    fn set_load_pressure(&self, p: LoadPressure) {
        let p = match p {
            LoadPressure::Normal => ciris_edge::load_ladder::LoadPressure::Normal,
            LoadPressure::Warning => ciris_edge::load_ladder::LoadPressure::Warning,
            LoadPressure::Critical => ciris_edge::load_ladder::LoadPressure::Critical,
        };
        // `with_handle` is a `try_read`: a verdict never waits on the handle.
        let _tier = self.0.with_handle(|h| h.set_load_pressure(p));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake(Mutex<Vec<LoadPressure>>);
    impl PressureSink for Fake {
        fn set_load_pressure(&self, p: LoadPressure) {
            self.0.lock().unwrap().push(p);
        }
    }

    #[test]
    fn the_verdict_reaches_the_registered_sink_and_is_held_without_one() {
        let _g = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        clear_sink();
        assert!(!report_pressure(LoadPressure::Warning), "no sink: held only");
        assert_eq!(current(), LoadPressure::Warning);
        let f = Arc::new(Fake(Mutex::new(Vec::new())));
        set_sink(f.clone());
        assert_eq!(*f.0.lock().unwrap(), vec![LoadPressure::Warning], "a new sink hears the held verdict");
        assert!(report_pressure(LoadPressure::Critical));
        assert!(report_pressure(LoadPressure::Normal));
        assert_eq!(
            *f.0.lock().unwrap(),
            vec![LoadPressure::Warning, LoadPressure::Critical, LoadPressure::Normal]
        );
        clear_sink();
        report_pressure(LoadPressure::Normal);
    }
}
