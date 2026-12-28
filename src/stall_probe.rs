//! **The stall probe**: three clocks that say which part of the node stopped.
//!
//! A phone on agent 3.0.8 / server 0.6.11 (2026-12-13) had requests to the
//! node's own port time out at 30 s in the first minute after start, and the
//! logs could not say whether the process was not running, the node's runtime
//! was not scheduling, or the store was slow. Each of these now leaves a line:
//!
//! - a plain OS thread sleeps one second at a time and reports a wake that is
//!   a second or more late: **the process was not scheduled** (frozen,
//!   suspended, or starved of CPU);
//! - a task on the node's runtime does the same: **the runtime's workers were
//!   busy or blocked** when only this one is late;
//! - every fifth beat that task times one point read of the store: **the
//!   store was slow** when neither clock is late and this is.
//!
//! Every line carries `at_ms` (Unix ms, taken when it was measured) because an
//! embedding host relays node lines through its own logging and may stamp them
//! late, and the lifecycle phase, because a late wake across a background is
//! the OS suspending the app and not a fault.
//!
//! On by default. `CIRIS_STALL_PROBE=0` turns it off.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::gone::persist::prelude::Engine;

/// The beat.
const BEAT: Duration = Duration::from_secs(1);
/// A wake this late is reported.
const LATE: Duration = Duration::from_secs(1);
/// The store is read on every this-many-th beat.
const STORE_EVERY: u64 = 5;
/// A store read this slow is reported.
const STORE_SLOW: Duration = Duration::from_secs(1);
/// A store read is given up on after this long (and reported).
const STORE_GIVE_UP: Duration = Duration::from_secs(30);
/// The environment variable that turns the probe off (`0`).
pub const ENV: &str = "CIRIS_STALL_PROBE";

/// The current serve's generation: a re-serve starts a new runtime task and
/// the old one ends at its next beat.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The OS thread is started once per process.
static THREAD_STARTED: AtomicBool = AtomicBool::new(false);

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn enabled() -> bool {
    std::env::var(ENV).map(|v| v.trim() != "0").unwrap_or(true)
}

/// How late a wake was, when it is late enough to report.
#[must_use]
pub fn late_by(slept: Duration) -> Option<Duration> {
    let over = slept.saturating_sub(BEAT);
    (over >= LATE).then_some(over)
}

/// Start the probe for this serve. Call from the node's runtime. Idempotent
/// per serve; a later serve replaces the runtime task.
pub fn start(engine: &Arc<Engine>) {
    if !enabled() {
        tracing::info!("stall probe: off ({ENV}=0)");
        return;
    }
    if !THREAD_STARTED.swap(true, Ordering::SeqCst) {
        let spawned = std::thread::Builder::new()
            .name("ciris-stall-probe".into())
            .spawn(|| loop {
                let t = Instant::now();
                std::thread::sleep(BEAT);
                if let Some(over) = late_by(t.elapsed()) {
                    tracing::warn!(
                        thread_lag_ms = over.as_millis() as u64,
                        at_ms = now_ms(),
                        phase = crate::node_lifecycle::phase().as_str(),
                        "STALL thread: a plain OS thread woke late — the process was not \
                         scheduled for that long"
                    );
                }
            });
        if let Err(e) = spawned {
            THREAD_STARTED.store(false, Ordering::SeqCst);
            tracing::warn!(error = %e, "stall probe: the OS thread could not start");
        }
    }
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let weak: Weak<Engine> = Arc::downgrade(engine);
    tokio::spawn(async move {
        let mut beat: u64 = 0;
        loop {
            let t = Instant::now();
            tokio::time::sleep(BEAT).await;
            if GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            if let Some(over) = late_by(t.elapsed()) {
                tracing::warn!(
                    runtime_lag_ms = over.as_millis() as u64,
                    at_ms = now_ms(),
                    phase = crate::node_lifecycle::phase().as_str(),
                    "STALL runtime: a task on the node's runtime woke late — with no STALL \
                     thread line beside it, the runtime's workers were busy or blocked"
                );
            }
            beat += 1;
            if beat % STORE_EVERY != 0 {
                continue;
            }
            let Some(engine) = weak.upgrade() else { return };
            let dir = engine.federation_directory();
            let t = Instant::now();
            // A point read of a statement id nothing holds: one reader
            // connection, one index probe.
            let read = tokio::time::timeout(STORE_GIVE_UP, dir.edition2_statement(&[0u8; 32])).await;
            let took = t.elapsed();
            if read.is_err() || took >= STORE_SLOW {
                tracing::warn!(
                    store_read_ms = took.as_millis() as u64,
                    gave_up = read.is_err(),
                    at_ms = now_ms(),
                    phase = crate::node_lifecycle::phase().as_str(),
                    "STALL store: one point read of the store was slow"
                );
            }
        }
    });
    tracing::info!(
        beat_ms = BEAT.as_millis() as u64,
        late_ms = LATE.as_millis() as u64,
        "stall probe: on — STALL thread / STALL runtime / STALL store lines name what stopped"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wake_on_time_is_not_reported() {
        assert_eq!(late_by(Duration::from_millis(1000)), None);
        assert_eq!(late_by(Duration::from_millis(1999)), None);
    }

    #[test]
    fn a_wake_a_second_late_is_reported_with_its_lag() {
        assert_eq!(late_by(Duration::from_millis(2000)), Some(Duration::from_millis(1000)));
        assert_eq!(late_by(Duration::from_millis(31_600)), Some(Duration::from_millis(30_600)));
    }
}
