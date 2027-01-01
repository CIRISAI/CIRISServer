//! **The node sleeps with its phone** (steward 2026-11-01: "we limit our
//! background listener to the clean minimum listener as designed";
//! CIRISServer#24, #530).
//!
//! A phone OS gives a backgrounded app seconds, not minutes, and then
//! suspends or kills it. Android: a service started from the background may
//! not enter the foreground
//! (<https://developer.android.com/develop/background-work/services/fgs/restrictions-bg-start>),
//! a `dataSync` foreground service is stopped after its time limit
//! (<https://developer.android.com/develop/background-work/services/fgs/timeout>),
//! and Doze cuts the network without warning
//! (<https://developer.android.com/training/monitoring-device-state/doze-standby>).
//! iOS suspends a backgrounded app and kills one that holds work past its
//! background task's expiration
//! (<https://developer.apple.com/documentation/backgroundtasks>). Both
//! platforms agree on the shape: **no persistent background work; a push
//! wakes the app, the app pulls, the app sleeps.**
//!
//! So the embedding host tells the node where it is:
//!
//! - [`enter_background`] — every periodic loop (`loop_cadence::Cadence`)
//!   stops at its NEXT tick, and the call waits — up to the host's deadline —
//!   for the passes already running to finish, so nothing is mid-write when
//!   the OS suspends the process. It reports whether they drained.
//! - [`enter_foreground`] — the loops resume at once. Every one of them is
//!   overdue after a sleep, so each runs its catch-up pass immediately (the
//!   `Cadence` overrun rule), on its own slot.
//!
//! The host calls `enter_background` from its lifecycle callback (Android
//! `onStop` / iOS `sceneDidEnterBackground`) inside the time the OS grants —
//! on iOS, inside `beginBackgroundTask` and ending it when this returns
//! (<https://developer.apple.com/documentation/uikit/uiapplication/beginbackgroundtask(withname:expirationhandler:)>).
//!
//! This leaves this device's live calls as `backgrounded` (edge 47's
//! `CallWire::leave_call(true)`, through [`crate::call_routes`]), pauses the
//! SERVER's loops, then the transport through whatever [`set_transport`]
//! registered. [`BackgroundReport`] says whether the transport actually closed,
//! and [`BackgroundReport::transport`] why not.
//!
//! **0.6 rev 20 (CIRISServer#912): edge 47.0.0 has no transport sleep.** 0.5
//! wired `Edge::suspend` / `Edge::resume` and `Edge::set_load_pressure` through
//! `edge_hooks`. Edge v47.0.0's `MeshHandle` exposes neither, and
//! `RnsLink::shutdown` stops the Reticulum node with no way to start it again.
//! Eric put both verbs into edge 47.0.1; the binding point is
//! [`crate::edge_hooks::register_mesh`] (marked `EDGE-47.0.1`), which binds
//! nothing on 47.0.0. So a background pauses the server's loops and leaves
//! calls, the links stay up, and the report says `transport:
//! "none_registered"`. A mesh stop/restart is not used as a stand-in.
//! `FSD/SERVER_0_6_REV20_SERVER_ONLY.md` §1.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tokio::sync::watch;

/// Where the host says the node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The app is in use: every loop runs on its cadence.
    Foreground,
    /// The app is backgrounded: no loop starts a new pass.
    Background,
}

impl Phase {
    /// The word the host and the log read.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Background => "background",
        }
    }
}

fn phase_tx() -> &'static watch::Sender<Phase> {
    static TX: OnceLock<watch::Sender<Phase>> = OnceLock::new();
    TX.get_or_init(|| watch::channel(Phase::Foreground).0)
}

/// The transport's own sleep — edge's `Edge::suspend` / `resume` (agreed with
/// edge 2026-11-01). Compose registers it once the transport exists; tests
/// register a fake. Blocking: the host's lifecycle callback is not async.
pub trait TransportSleep: Send + Sync {
    /// Close links, interfaces and listener within `deadline`; `true` when
    /// everything closed (edge's `SuspendReport::quiescent`).
    fn suspend(&self, deadline: Duration) -> bool;
    /// Bring the transport back.
    fn resume(&self);
    /// [`Self::suspend`], saying which way it failed. The default knows only
    /// what `suspend` returns; a transport that asks another runtime and can
    /// run out of time before the answer says so.
    fn suspend_report(&self, deadline: Duration) -> SuspendOutcome {
        if self.suspend(deadline) {
            SuspendOutcome::Quiescent
        } else {
            SuspendOutcome::NotQuiescent
        }
    }
}

/// How a transport's sleep ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendOutcome {
    /// Everything closed inside the deadline.
    Quiescent,
    /// The transport answered inside the deadline that it had not gone quiet.
    NotQuiescent,
    /// The transport had not answered when the deadline (and its grace)
    /// passed. Its suspend is still running and logs when it finishes (edge
    /// closes every link and stops the transport before it returns).
    NoAnswer,
}

static TRANSPORT: std::sync::RwLock<Option<std::sync::Arc<dyn TransportSleep>>> =
    std::sync::RwLock::new(None);

/// Register the transport `enter_background` / `enter_foreground` sleep and
/// wake. A later call replaces it (a re-serve builds a new transport).
pub fn set_transport(t: std::sync::Arc<dyn TransportSleep>) {
    *TRANSPORT.write().unwrap_or_else(|p| p.into_inner()) = Some(t);
}

/// Forget the registered transport (a mesh that stopped; tests).
pub fn clear_transport() {
    *TRANSPORT.write().unwrap_or_else(|p| p.into_inner()) = None;
}

/// Whether a transport sleep is registered.
#[must_use]
pub fn transport_registered() -> bool {
    transport().is_some()
}

/// [`BackgroundReport::transport`]: the transport closed inside the deadline.
pub const TRANSPORT_SUSPENDED: &str = "suspended";
/// [`BackgroundReport::transport`]: the registered transport did not close in time.
pub const TRANSPORT_NOT_QUIESCENT: &str = "not_quiescent";
/// [`BackgroundReport::transport`]: the registered transport had not answered
/// when the deadline passed; its suspend is still running.
pub const TRANSPORT_NO_ANSWER: &str = "no_answer";
/// [`BackgroundReport::transport`]: nothing is registered (edge 47: no sleep verb).
pub const TRANSPORT_NONE_REGISTERED: &str = "none_registered";

fn transport() -> Option<std::sync::Arc<dyn TransportSleep>> {
    TRANSPORT.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Loops between a tick and their next call to `tick` — i.e. mid-pass.
static IN_PASS: AtomicUsize = AtomicUsize::new(0);

/// The current phase.
#[must_use]
pub fn phase() -> Phase {
    *phase_tx().borrow()
}

/// Whether the app is not in use: then nobody here hears of what arrives.
#[must_use]
pub fn in_background() -> bool {
    phase() == Phase::Background
}

/// The phase as it changes, for a loop that has something else to wait for too
/// (`connect_requests`: coming to the front makes its open requests due).
#[must_use]
pub fn watch_phase() -> watch::Receiver<Phase> {
    phase_tx().subscribe()
}

/// Wait until the node is in the foreground. Returns at once when it is.
pub async fn foreground() {
    let mut rx = phase_tx().subscribe();
    let _ = rx.wait_for(|p| *p == Phase::Foreground).await;
}

/// Held by a loop for the length of one pass (from a tick returning to the
/// loop's next `tick` call). Counts the loop as in flight.
pub struct PassGuard(());

impl PassGuard {
    pub(crate) fn begin() -> Self {
        IN_PASS.fetch_add(1, Ordering::SeqCst);
        Self(())
    }
}

impl Drop for PassGuard {
    fn drop(&mut self) {
        IN_PASS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Loops currently mid-pass.
#[must_use]
pub fn in_pass() -> usize {
    IN_PASS.load(Ordering::SeqCst)
}

/// What [`enter_background`] did, for the host and the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundReport {
    /// Every in-flight pass finished inside the deadline.
    pub drained: bool,
    /// Passes still running when the call returned (0 when drained).
    pub still_in_pass: usize,
    /// How long the call waited.
    pub waited: Duration,
    /// The registered transport closed everything inside the deadline. `false`
    /// when none is registered, as on a node with no transport.
    pub transport_suspended: bool,
    /// Why, in one word: [`TRANSPORT_SUSPENDED`], [`TRANSPORT_NOT_QUIESCENT`],
    /// [`TRANSPORT_NO_ANSWER`] or [`TRANSPORT_NONE_REGISTERED`].
    pub transport: &'static str,
    /// Live calls this device left as `backgrounded` before the loops paused.
    pub calls_left: usize,
}

/// Background the node: no loop starts a new pass, and the call waits up to
/// `deadline` for the passes already running to finish. Idempotent.
///
/// Blocking (a short poll), so the host can call it from its lifecycle
/// callback with the interpreter lock released; it runs no tokio itself.
#[must_use]
pub fn enter_background(deadline: Duration) -> BackgroundReport {
    let start = Instant::now();
    // A live call first (CSD-134): the others are told `left: backgrounded`
    // rather than hearing this device stall when its links close.
    let calls_left = crate::call_routes::leave_all_backgrounded_blocking(deadline / 2);
    if calls_left > 0 {
        tracing::info!(calls_left, "LIFECYCLE background — left this device's calls as backgrounded");
    }
    let was = phase_tx().send_replace(Phase::Background);
    while in_pass() > 0 && start.elapsed() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let drained = in_pass() == 0;
    // The loops first (they may be mid-send), then the transport, with what is
    // left of the host's deadline.
    let (transport_suspended, transport_word) = match transport() {
        None => (false, TRANSPORT_NONE_REGISTERED),
        Some(t) => match t.suspend_report(deadline.saturating_sub(start.elapsed())) {
            SuspendOutcome::Quiescent => (true, TRANSPORT_SUSPENDED),
            SuspendOutcome::NotQuiescent => (false, TRANSPORT_NOT_QUIESCENT),
            SuspendOutcome::NoAnswer => (false, TRANSPORT_NO_ANSWER),
        },
    };
    let report = BackgroundReport {
        drained,
        still_in_pass: in_pass(),
        waited: start.elapsed(),
        transport_suspended,
        transport: transport_word,
        calls_left,
    };
    if report.drained {
        tracing::info!(
            was = was.as_str(),
            waited_ms = report.waited.as_millis() as u64,
            transport_suspended = report.transport_suspended,
            transport = report.transport,
            "LIFECYCLE background — every periodic loop is paused at its next tick and no \
             pass is running; transport_suspended says whether the transport closed too"
        );
    } else {
        tracing::warn!(
            was = was.as_str(),
            still_in_pass = report.still_in_pass,
            deadline_ms = deadline.as_millis() as u64,
            "LIFECYCLE background — the deadline passed with passes still running; they \
             finish if the OS lets the process run, and no new pass starts"
        );
    }
    report
}

/// The devices that were woken for a message of this one and did not say yet that
/// they have it, and until when each is waited for (CIRISServer#1182).
static OWED: std::sync::Mutex<std::collections::BTreeMap<String, Instant>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

fn owed() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<String, Instant>> {
    OWED.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `node` is being woken and will come for a message: wait for it, at most `so_long`.
pub(crate) fn owes(node: &str, so_long: Duration) {
    owed().insert(node.to_owned(), Instant::now() + so_long);
}

/// `node` has it, or will not come.
pub(crate) fn has_it(node: &str) {
    owed().remove(node);
}

/// How long the app should let this node run before [`enter_background`]: a device
/// that was woken for a message may still come for it. Zero: it may sleep now.
/// Shrinks to zero by itself; ask again every second or so, as it may be over sooner.
#[must_use]
pub fn stay_awake_for() -> Duration {
    let now = Instant::now();
    let mut o = owed();
    o.retain(|_, until| *until > now);
    o.values().max().map_or(Duration::ZERO, |until| until.saturating_duration_since(now))
}

/// When this node last came back from the background (ms); 0: never.
static BACK_SINCE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// See [`BACK_SINCE_MS`].
pub(crate) fn back_since_ms() -> u64 {
    BACK_SINCE_MS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Foreground the node: every paused loop resumes and runs its overdue pass at
/// once. Idempotent.
pub fn enter_foreground() {
    BACK_SINCE_MS.store(
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        std::sync::atomic::Ordering::Relaxed,
    );
    // The transport first, so the loops' catch-up passes have a link to use.
    if let Some(t) = transport() {
        t.resume();
    }
    let was = phase_tx().send_replace(Phase::Foreground);
    tracing::info!(
        was = was.as_str(),
        "LIFECYCLE foreground — every periodic loop resumes and runs its catch-up pass now"
    );
}
