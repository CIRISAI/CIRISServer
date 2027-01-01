//! **The store's upkeep** (persist 63.1): `maintain()` on a schedule, on every
//! host.
//!
//! The server never called persist's maintenance, so nothing bounded the
//! store's write-ahead log or refreshed its statistics while a node ran
//! (CIRISServer#1025: three long-running nodes filled their disk with a WAL
//! twenty times the database). Here the node runs it:
//!
//! - every [`EVERY`] while the disk is fine;
//! - once at once when [`crate::disk_watch`] reaches [`Level::Low`], then at
//!   most every [`EVERY_WHILE_LOW`] while it stays low (a VACUUM needs room
//!   for its copy; persist skips one that would not fit and says why).
//!
//! Each report is logged: the WAL before and after, whether a VACUUM ran or
//! why it was skipped (`busy`, `wal_over_ceiling`, `free_space_low`, ...),
//! and the store's footprint by file. A WAL truncation that did not go
//! through (`blocked`, `failed`, `full`) warns; so does a due VACUUM skipped
//! for a reason other than `busy` (persist shortens the WAL either way).

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::disk_watch::Level;
use crate::gone::persist::prelude::Engine;

/// Between two runs while the disk is fine.
pub const EVERY: Duration = Duration::from_secs(15 * 60);
/// Between two runs while the disk stays low.
pub const EVERY_WHILE_LOW: Duration = Duration::from_secs(3600);
/// So long at most a run that is due waits for a call to end.
pub const WAITS_FOR_A_CALL: Duration = Duration::from_secs(2 * 3600);
/// Between two looks at the disk's level (as often as the disk watch).
const LOOK_EVERY: Duration = Duration::from_secs(15);

/// Whether a run is due now: `last` is the last run (`None`: none yet), `was`
/// the level at the last look, `level` the level now.
#[must_use]
pub fn due(last: Option<Instant>, now: Instant, was: Level, level: Level) -> bool {
    let low = level >= Level::Low;
    if low && was < Level::Low {
        // Reached Low: once at once.
        return true;
    }
    let every = if low { EVERY_WHILE_LOW } else { EVERY };
    last.is_none_or(|at| now.saturating_duration_since(at) >= every)
}

/// Whether a run that is due waits: this device is in a call. The store has one
/// writer, and a new key of the call is kept before it is sent, so it would stand
/// behind the run's steps (Edge, 2027-01-01). Never while the disk is low, and not
/// for ever.
#[must_use]
pub fn waits(due_since: Instant, now: Instant, level: Level, in_a_call: bool) -> bool {
    in_a_call && level < Level::Low && now.saturating_duration_since(due_since) < WAITS_FOR_A_CALL
}

/// One run: `maintain()` on the engine's store, its report logged.
pub async fn run_once(engine: &Engine) {
    use ciris_persist::maintenance::MaintenanceService as _;
    let report = engine.maintenance().maintain().await;
    match report {
        Ok(r) => log_report(&r),
        Err(e) => tracing::warn!(error = %e, "store maintenance failed; tried again at the next run"),
    }
}

fn log_report(r: &ciris_persist::maintenance::MaintenanceReport) {
    let v = &r.vacuum;
    let f = &r.footprint;
    let skipped = v.skipped_reason.as_deref().unwrap_or("");
    // persist 63.1 shortens the WAL even when it skips the VACUUM for lack
    // of space; "full" is a truncation the full disk refused.
    let wal_stuck = matches!(v.wal_truncation.as_str(), "blocked" | "failed" | "full");
    macro_rules! report {
        ($lvl:ident, $msg:literal) => {
            tracing::$lvl!(
                elapsed_ms = r.elapsed_ms,
                dialect = %v.dialect,
                vacuumed = v.vacuumed,
                optimized = v.optimized,
                statistics = %v.statistics,
                skipped,
                wal_truncation = %v.wal_truncation,
                wal_bytes_before = v.wal_bytes_before,
                wal_bytes_after = v.wal_bytes_after,
                space_needed_bytes = v.space_needed_bytes,
                space_free_bytes = ?v.space_free_bytes,
                archived = r.archive.total_removed,
                database_bytes = f.database_bytes,
                wal_bytes = f.wal_bytes,
                shm_bytes = f.shm_bytes,
                temp_bytes = f.temp_bytes,
                total_bytes = f.total_bytes,
                free_inside_bytes = f.free_inside_bytes,
                $msg
            )
        };
    }
    if wal_stuck {
        report!(warn, "store maintenance: the WAL was not shortened");
    } else if !skipped.is_empty() && skipped != "busy" {
        report!(warn, "store maintenance: a VACUUM that was due did not run (the WAL was shortened as far as it could be)");
    } else {
        report!(info, "store maintenance");
    }
}

/// Run the store's upkeep until `stop` turns true (or its sender drops), and not
/// while `in_a_call` says so ([`waits`]).
pub fn spawn(engine: Arc<Engine>, in_a_call: impl Fn() -> bool + Send + 'static, mut stop: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("store_maintenance", async move {
        let mut last: Option<Instant> = None;
        let mut was = Level::Normal;
        let mut since: Option<Instant> = None;
        loop {
            let level = crate::disk_watch::level();
            let now = Instant::now();
            if since.is_none() && due(last, now, was, level) {
                since = Some(now);
            }
            if since.is_some_and(|s| !waits(s, now, level, in_a_call())) {
                (last, since) = (Some(now), None);
                run_once(&engine).await;
            }
            was = level;
            tokio::select! {
                () = tokio::time::sleep(LOOK_EVERY) => {}
                s = stop.changed() => if s.is_err() || *stop.borrow() { break },
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_look_runs_and_then_every_fifteen_minutes() {
        let t0 = Instant::now();
        assert!(due(None, t0, Level::Normal, Level::Normal));
        assert!(!due(Some(t0), t0 + Duration::from_secs(14 * 60), Level::Normal, Level::Normal));
        assert!(due(Some(t0), t0 + EVERY, Level::Normal, Level::Normal));
    }

    #[test]
    fn reaching_low_runs_at_once_then_hourly_while_low() {
        let t0 = Instant::now();
        let soon = t0 + Duration::from_secs(60);
        assert!(due(Some(t0), soon, Level::Normal, Level::Low), "reaching Low runs at once");
        assert!(!due(Some(soon), soon + EVERY, Level::Low, Level::Low), "not every fifteen minutes while low");
        assert!(due(Some(soon), soon + EVERY_WHILE_LOW, Level::Low, Level::VeryLow), "hourly while low");
        assert!(!due(Some(soon), soon + Duration::from_secs(60), Level::Low, Level::Full), "a deeper level is not a new arrival");
    }

    #[test]
    fn a_call_is_waited_for_but_not_on_a_full_disk_nor_for_ever() {
        let t0 = Instant::now();
        let soon = t0 + Duration::from_secs(60);
        assert!(waits(t0, soon, Level::Normal, true) && !waits(t0, soon, Level::Normal, false));
        assert!(!waits(t0, soon, Level::Low, true), "the disk is filling up");
        assert!(!waits(t0, t0 + WAITS_FOR_A_CALL, Level::Normal, true));
    }

    #[test]
    fn space_back_returns_to_fifteen_minutes() {
        let t0 = Instant::now();
        assert!(due(Some(t0), t0 + EVERY, Level::Low, Level::Normal));
    }
}
