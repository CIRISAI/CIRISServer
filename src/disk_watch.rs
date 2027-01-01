//! **The node watches the disk it fills** (CIRISServer#1025).
//!
//! Three long-running 0.5 nodes filled their host's disk twice in a month: the
//! store's write-ahead log (WAL) grew to twenty times the database, and the
//! cap the node had measured the database's pages only. Here the node measures
//! everything it writes, while it runs, and acts in steps as space runs low.
//!
//! One number decides: the space LEFT ([`space_left`]), the smaller of
//!
//! - the free disk, less what writing the WAL back into the database may still
//!   take (a margin: a checkpoint can make the database file grow), and
//! - the room under the node's own cap (`retention.max_disk_gb`, off by
//!   default), which counts the whole [`Footprint`].
//!
//! | [`Level`] | what the node does |
//! |---|---|
//! | `Low` | pauses work nobody waits for (the scorer) |
//! | `VeryLow` | also compresses its old logs and stops fetching files nobody opened; health warns |
//! | `Full` | also refuses files ([`room_for`]) and holds its log back; health is degraded |
//!
//! A file that would not leave the reserve is refused at any level. Messages,
//! withdrawals and deletes are never refused here. Each step is
//! undone when space returns, without a restart. Nothing a person or a peer
//! stored is deleted to make room.
//!
//! What is deleted frees pages inside the database file, which the disk and
//! the footprint do not show. persist 63.1.0 reads them
//! (`Engine::store_space`, `free_inside_bytes`), once per walk of the files
//! ([`DiskWatch::set_free_inside`]). [`space_left`] counts them towards the
//! cap only, never towards the free disk: a new file goes into the WAL
//! first, and that needs real space. Never open the database file here to
//! find out:
//! closing it drops the locks SQLite holds on it in this process.
//!
//! persist 62.10.0's `DiskPressureMonitor` only measures and logs, and free
//! disk alone does not see a cap, so the server does not use it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::config_reconcile::ResolvedConfig;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Between two readings of the free disk.
const EVERY: Duration = Duration::from_secs(15);
/// Between two walks of the node's files.
const WALK_EVERY: Duration = Duration::from_secs(60);
/// Between two runs of a step that is repeated while space stays low.
const AGAIN_EVERY: Duration = Duration::from_secs(3600);
/// A file of `n` bytes is written to the WAL, then to the database, and is
/// held once more while it is sealed or joined.
const WRITTEN_TIMES: u64 = 3;
/// A walk of the node's files ends here (a home an AI shares can hold many).
const WALK_MAX: usize = 100_000;

/// What health says from [`Level::VeryLow`] on.
pub const CODE_DISK: &str = "resource.disk_space";

/// How short of space the node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Normal,
    Low,
    VeryLow,
    Full,
}

impl Level {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Low => "low",
            Self::VeryLow => "very_low",
            Self::Full => "full",
        }
    }
}

/// The space left at which each level begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub low: u64,
    pub very_low: u64,
    /// The reserve: what checkpoints, withdrawals, deletes and a clean stop
    /// need. Persist is measuring the least that is safe; this is a guess on
    /// the generous side until then.
    pub full: u64,
}

impl Limits {
    /// The limits for a disk (or a cap) of `total` bytes: 2 GiB, 1 GiB and
    /// 500 MiB, less under 10 GiB, where those would be most of it.
    #[must_use]
    pub fn for_disk(total: u64) -> Self {
        let full = (total / 20).clamp(128 * MIB, 500 * MIB);
        Self {
            low: (total / 5).min(2 * GIB).max(3 * full),
            very_low: (total / 10).min(GIB).max(2 * full),
            full,
        }
    }

    /// The level at `left` bytes, coming from `was`: it gets worse at the
    /// limit and better only a fifth above it, so it does not flap.
    #[must_use]
    pub fn level(&self, left: u64, was: Level) -> Level {
        let at = |limit: u64, level: Level| {
            let limit = if was >= level { limit + limit / 5 } else { limit };
            left < limit
        };
        if at(self.full, Level::Full) {
            Level::Full
        } else if at(self.very_low, Level::VeryLow) {
            Level::VeryLow
        } else if at(self.low, Level::Low) {
            Level::Low
        } else {
            Level::Normal
        }
    }
}

/// What the node keeps on disk, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct Footprint {
    /// The store's main file (files people sent are in it).
    pub database: u64,
    /// The store's write-ahead log and its index.
    pub wal: u64,
    /// Log files and their archives.
    pub logs: u64,
    /// Everything else in the home: keys, backups, temporary files, and an
    /// AI's own files where it shares the home.
    pub other: u64,
}

impl Footprint {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.database
            .saturating_add(self.wal)
            .saturating_add(self.logs)
            .saturating_add(self.other)
    }

    /// Walk `home` and, where it lies outside it, the store's folder. Links
    /// are not followed; what can't be read counts as nothing.
    #[must_use]
    pub fn measure(home: &Path, db: &Path) -> Self {
        let mut f = Self::default();
        let wal = with_suffix(db, "-wal");
        let index = with_suffix(db, "-shm");
        let folder = crate::config::store_folder(db);
        let mut todo = vec![home.to_path_buf()];
        if let Some(d) = db.parent().filter(|d| !d.starts_with(home)) {
            todo.push(d.to_path_buf());
        }
        let mut seen = 0usize;
        while let Some(dir) = todo.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for e in entries.flatten() {
                seen += 1;
                if seen > WALK_MAX {
                    return f;
                }
                // Of the entry itself, not of what a link names.
                let Ok(m) = e.metadata() else { continue };
                let p = e.path();
                if m.is_dir() {
                    todo.push(p);
                } else if m.is_file() {
                    let slot = if p == db || p.starts_with(&folder) {
                        &mut f.database
                    } else if p == wal || p == index {
                        &mut f.wal
                    } else if p.components().any(|c| c.as_os_str() == "logs") {
                        &mut f.logs
                    } else {
                        &mut f.other
                    };
                    *slot = slot.saturating_add(m.len());
                }
            }
        }
        f
    }
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// The space left for the node to write into: see the module's words.
/// `free_inside` is the store's free pages inside its database file (persist
/// 63.1 `Engine::store_space().free_inside_bytes`; 0 until read). It counts
/// towards the room under the cap only, never towards the free disk: a new
/// file goes into the WAL first, and that needs real space.
#[must_use]
pub fn space_left(free: u64, f: &Footprint, cap: Option<u64>, free_inside: u64) -> u64 {
    let left = free.saturating_sub(f.wal.min(f.database));
    match cap {
        Some(cap) => left.min(cap.saturating_sub(f.total().saturating_sub(free_inside.min(f.database)))),
        None => left,
    }
}

/// Where the sizes come from: the disk, or a test.
pub trait Disk: Send + Sync {
    /// Free and total bytes of the disk the node writes to.
    ///
    /// # Errors
    /// The disk could not be asked.
    fn free_and_total(&self) -> std::io::Result<(u64, u64)>;
    /// What the node keeps there.
    fn footprint(&self) -> Footprint;
    /// The WAL alone, read between two walks.
    fn wal(&self) -> u64;
}

/// The real disk under a node's store.
pub struct NodeDisk {
    pub home: PathBuf,
    pub db: PathBuf,
}

impl Disk for NodeDisk {
    fn free_and_total(&self) -> std::io::Result<(u64, u64)> {
        let at = self.db.parent().unwrap_or(&self.home);
        Ok((fs2::available_space(at)?, fs2::total_space(at)?))
    }
    fn footprint(&self) -> Footprint {
        Footprint::measure(&self.home, &self.db)
    }
    fn wal(&self) -> u64 {
        std::fs::metadata(with_suffix(&self.db, "-wal")).map_or(0, |m| m.len())
    }
}

/// One look at the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub level: Level,
    pub left: u64,
    pub free: u64,
    pub limits: Limits,
    pub footprint: Footprint,
    pub cap: Option<u64>,
}

/// The state a node holds about its disk.
pub struct DiskWatch {
    disk: Box<dyn Disk>,
    held: RwLock<Held>,
}

struct Held {
    cap: Option<u64>,
    /// Free pages inside the database file ([`space_left`]).
    free_inside: u64,
    footprint: Footprint,
    walked: Option<Instant>,
    level: Level,
}

impl DiskWatch {
    #[must_use]
    pub fn new(disk: Box<dyn Disk>) -> Self {
        Self {
            disk,
            held: RwLock::new(Held {
                cap: None,
                free_inside: 0,
                footprint: Footprint::default(),
                walked: None,
                level: Level::Normal,
            }),
        }
    }

    /// The node's own cap, in bytes; `None` for none.
    pub fn set_cap(&self, cap: Option<u64>) {
        self.held.write().unwrap_or_else(std::sync::PoisonError::into_inner).cap = cap;
    }

    /// The store's free pages inside its database file, in bytes, as persist
    /// last read them (63.1 `Engine::store_space`; 0 until read, and on
    /// Postgres). Counted towards the cap only ([`space_left`]).
    pub fn set_free_inside(&self, bytes: u64) {
        self.held.write().unwrap_or_else(std::sync::PoisonError::into_inner).free_inside = bytes;
    }

    /// Look now: the free disk and the WAL every time, the other files once a
    /// minute (a walk: not for an async thread). `None` when the disk can't be
    /// asked (the level is kept).
    pub fn look(&self) -> Option<Reading> {
        self.look_at(true)
    }

    /// [`Self::look`] with the sizes of the last walk.
    pub fn glance(&self) -> Option<Reading> {
        self.look_at(false)
    }

    fn look_at(&self, may_walk: bool) -> Option<Reading> {
        let (free, total) = match self.disk.free_and_total() {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "disk: the free space could not be read; the last level is kept");
                return None;
            }
        };
        let walk = may_walk && {
            let h = self.held.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            h.walked.is_none_or(|at| at.elapsed() >= WALK_EVERY)
        };
        // Not under the lock: a walk can take a moment.
        let walked = walk.then(|| self.disk.footprint());
        let wal = self.disk.wal();
        let mut h = self.held.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(f) = walked {
            h.footprint = f;
            h.walked = Some(Instant::now());
        }
        h.footprint.wal = wal;
        let limits = Limits::for_disk(h.cap.map_or(total, |c| c.min(total)));
        let left = space_left(free, &h.footprint, h.cap, h.free_inside);
        h.level = limits.level(left, h.level);
        Some(Reading { level: h.level, left, free, limits, footprint: h.footprint, cap: h.cap })
    }

    /// The level of the last look.
    #[must_use]
    pub fn level(&self) -> Level {
        self.held.read().unwrap_or_else(std::sync::PoisonError::into_inner).level
    }

    /// Whether a file of `len` bytes may be written: it must leave the
    /// reserve untouched. Asks the disk now, as several files can arrive
    /// between two looks. A file small enough to ride in a message's row
    /// always may.
    #[must_use]
    pub fn room_for(&self, len: u64) -> bool {
        if len <= ciris_persist::ask::produce::FILE_BYTES_IN_ROW_MAX {
            return true;
        }
        self.glance()
            .is_none_or(|r| r.level < Level::Full && r.left.saturating_sub(len.saturating_mul(WRITTEN_TIMES)) >= r.limits.full)
    }
}

static CURRENT: RwLock<Option<Arc<DiskWatch>>> = RwLock::new(None);

/// This process's watch, once a node runs.
#[must_use]
pub fn current() -> Option<Arc<DiskWatch>> {
    CURRENT.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}

/// How short of space this node is; `Normal` before a node runs.
#[must_use]
pub fn level() -> Level {
    current().map_or(Level::Normal, |w| w.level())
}

/// [`DiskWatch::room_for`] of this process's node.
#[must_use]
pub fn room_for(len: u64) -> bool {
    current().is_none_or(|w| w.room_for(len))
}

/// What the operator reads about the node whose files are under `home`. The
/// sizes are the running watch's; with none running, only the disk's.
#[must_use]
pub fn json(home: &Path) -> serde_json::Value {
    let w = current().unwrap_or_else(|| {
        Arc::new(DiskWatch::new(Box::new(NodeDisk { home: home.to_path_buf(), db: home.join(crate::prior_mesh::STORE_FILE) })))
    });
    match w.glance() {
        Some(r) => serde_json::json!({
            "path": "home",
            "level": r.level.as_str(),
            "free_bytes": r.free,
            "left_bytes": r.left,
            "cap_bytes": r.cap,
            "reserve_bytes": r.limits.full,
            "footprint": r.footprint,
            "footprint_bytes": r.footprint.total(),
        }),
        None => serde_json::json!({ "unreadable": "the free disk space could not be read" }),
    }
}

fn cap_of(c: &ResolvedConfig) -> Option<u64> {
    (c.retention_max_disk_gb > 0).then(|| c.retention_max_disk_gb.saturating_mul(1_000_000_000))
}

fn mb(n: u64) -> u64 {
    n / 1_000_000
}

/// Say the level where a person and an operator look. `None` clears it.
fn warning_of(r: &Reading) -> Option<crate::degradation::Warning> {
    use crate::degradation::Warning;
    match r.level {
        Level::Normal | Level::Low => None,
        Level::VeryLow => Some(Warning::advisory(
            CODE_DISK,
            format!("This device is running out of storage space ({} MB left). Free up some space.", mb(r.left)),
        )),
        Level::Full => Some(Warning::critical(
            CODE_DISK,
            format!(
                "This device is almost out of storage space ({} MB left), so it takes no more files. \
                 Messages still work. Free up some space.",
                mb(r.left)
            ),
        )),
    }
}

/// Watch the node's disk until `stop` turns true (or its sender drops).
pub fn spawn(
    home: PathBuf,
    db: PathBuf,
    engine: Arc<crate::gone::persist::prelude::Engine>,
    mut config: watch::Receiver<ResolvedConfig>,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let logs = home.join("logs");
    let w = Arc::new(DiskWatch::new(Box::new(NodeDisk { home, db })));
    w.set_cap(cap_of(&config.borrow_and_update()));
    *CURRENT.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&w));
    crate::workload::spawn_loop("disk_watch", async move {
        let mut was = Level::Normal;
        let mut trimmed: Option<Instant> = None;
        let mut spaced: Option<Instant> = None;
        loop {
            // With each walk of the files: the store's free pages inside its
            // database file (persist 63.1 `Engine::store_space`). Busy or
            // failed keeps the last value; Postgres (`None`) has none.
            if spaced.is_none_or(|at| at.elapsed() >= WALK_EVERY) {
                spaced = Some(Instant::now());
                match engine.store_space().await {
                    Ok(Some(f)) => w.set_free_inside(f.free_inside_bytes),
                    Ok(None) => w.set_free_inside(0),
                    Err(e) => tracing::debug!(error = %e, "disk: the store's free pages were not read; the last value is kept"),
                }
            }
            let seen = Arc::clone(&w);
            let r = tokio::task::spawn_blocking(move || seen.look()).await.ok().flatten();
            if let Some(r) = r {
                step(&r, was);
                if r.level >= Level::VeryLow && trimmed.is_none_or(|at| at.elapsed() >= AGAIN_EVERY) {
                    trimmed = Some(Instant::now());
                    crate::log_retention::trim_now(&logs);
                }
                if (r.level == Level::Full) != (was == Level::Full) {
                    crate::log_retention::hold_for_full_disk(&logs, r.level == Level::Full);
                }
                if was >= Level::VeryLow && r.level < Level::VeryLow {
                    // What was not fetched meanwhile is looked for again.
                    crate::mesh_runtime::wake_store().await;
                }
                was = r.level;
            }
            tokio::select! {
                () = tokio::time::sleep(EVERY) => {}
                c = config.changed() => match c {
                    Ok(()) => w.set_cap(cap_of(&config.borrow_and_update())),
                    Err(_) => tokio::time::sleep(EVERY).await,
                },
                s = stop.changed() => if s.is_err() || *stop.borrow() { break },
            }
        }
        crate::degradation::clear(CODE_DISK);
        let mut cur = CURRENT.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if cur.as_ref().is_some_and(|c| Arc::ptr_eq(c, &w)) {
            *cur = None;
        }
    })
}

/// Log a change of level, and keep health's word current.
fn step(r: &Reading, was: Level) {
    match warning_of(r) {
        Some(w) => crate::degradation::raise(w),
        None => {
            crate::degradation::clear(CODE_DISK);
        }
    }
    if r.level == was {
        return;
    }
    let f = &r.footprint;
    let (level, left_mb, free_mb, cap_mb) = (r.level.as_str(), mb(r.left), mb(r.free), r.cap.map(mb));
    let (database_mb, wal_mb, logs_mb, other_mb) = (mb(f.database), mb(f.wal), mb(f.logs), mb(f.other));
    if r.level > was {
        tracing::warn!(was = was.as_str(), level, left_mb, free_mb, ?cap_mb, database_mb, wal_mb, logs_mb, other_mb,
            "disk: space is running out");
    } else {
        tracing::info!(was = was.as_str(), level, left_mb, free_mb, ?cap_mb, database_mb, wal_mb, logs_mb, other_mb,
            "disk: space has returned");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A disk whose free space a test sets.
    struct TestDisk {
        free: Arc<AtomicU64>,
        footprint: Footprint,
    }
    impl Disk for TestDisk {
        fn free_and_total(&self) -> std::io::Result<(u64, u64)> {
            Ok((self.free.load(Ordering::SeqCst), 100 * GIB))
        }
        fn footprint(&self) -> Footprint {
            self.footprint
        }
        fn wal(&self) -> u64 {
            self.footprint.wal
        }
    }

    fn watch_of(free: u64, footprint: Footprint) -> (DiskWatch, Arc<AtomicU64>) {
        let free = Arc::new(AtomicU64::new(free));
        (DiskWatch::new(Box::new(TestDisk { free: Arc::clone(&free), footprint })), free)
    }

    #[test]
    fn the_three_nodes_of_december_would_have_been_stopped_in_time() {
        // 0.7 GB of database beside a WAL that grew by 0.7 GB an hour. The old
        // cap saw the database only and never moved.
        let cap = Some(10 * GIB);
        let at = |wal: u64| Footprint { database: 700 * MIB, wal, ..Footprint::default() };
        let l = Limits::for_disk(100 * GIB);
        assert_eq!(l.level(space_left(32 * GIB, &at(64 * MIB), cap, 0), Level::Normal), Level::Normal);
        assert_eq!(l.level(space_left(32 * GIB, &at(9 * GIB), cap, 0), Level::Normal), Level::Full);
        // A cap of 1 GB is usable: the limits shrink with it.
        let l = Limits::for_disk(GIB);
        assert_eq!(l.level(space_left(32 * GIB, &Footprint::default(), Some(GIB), 0), Level::Normal), Level::Normal);
        // Without a cap the free disk decides.
        let l = Limits::for_disk(100 * GIB);
        assert_eq!(l.level(space_left(GIB, &at(14 * GIB), None, 0), Level::Normal), Level::Full);
    }

    #[test]
    fn free_pages_inside_the_store_count_towards_the_cap_only() {
        let f = Footprint { database: 8 * GIB, wal: 0, logs: 0, other: 0 };
        // Under a 10 GB cap with 8 GB used: 2 GB left; 3 GB of it free
        // inside the database file leaves 5 GB under the cap.
        assert_eq!(space_left(100 * GIB, &f, Some(10 * GIB), 0), 2 * GIB);
        assert_eq!(space_left(100 * GIB, &f, Some(10 * GIB), 3 * GIB), 5 * GIB);
        // Never towards the free disk: with no cap, or a disk shorter than
        // the cap, the free disk decides as before.
        assert_eq!(space_left(GIB, &f, None, 3 * GIB), GIB);
        assert_eq!(space_left(GIB, &f, Some(10 * GIB), 3 * GIB), GIB);
        // Free pages never count for more than the database holds.
        assert_eq!(space_left(100 * GIB, &f, Some(10 * GIB), 50 * GIB), 10 * GIB);
    }

    #[test]
    fn the_level_gets_better_only_well_above_its_limit() {
        let l = Limits::for_disk(100 * GIB);
        assert_eq!((l.low, l.very_low, l.full), (2 * GIB, GIB, 500 * MIB));
        assert_eq!(l.level(500 * MIB, Level::Normal), Level::VeryLow);
        assert_eq!(l.level(499 * MIB, Level::Normal), Level::Full);
        assert_eq!(l.level(550 * MIB, Level::Full), Level::Full, "not yet well above");
        assert_eq!(l.level(601 * MIB, Level::Full), Level::VeryLow);
        assert_eq!(l.level(50 * GIB, Level::Full), Level::Normal, "straight back");
        // A small disk keeps its levels apart and its reserve above 128 MiB.
        let s = Limits::for_disk(GIB);
        assert!(s.full >= 128 * MIB && s.full < s.very_low && s.very_low < s.low && s.low < GIB, "{s:?}");
    }

    #[test]
    fn a_file_must_leave_the_reserve_and_small_ones_always_pass() {
        let (w, free) = watch_of(3 * GIB, Footprint::default());
        assert!(w.room_for(100 * MIB));
        free.store(700 * MIB, Ordering::SeqCst);
        assert!(!w.room_for(100 * MIB), "three times 100 MiB would go into the reserve");
        assert!(w.room_for(20 * MIB));
        free.store(10 * MIB, Ordering::SeqCst);
        assert!(!w.room_for(20 * MIB));
        assert!(w.room_for(1_000), "a message is never refused");
        assert_eq!(w.level(), Level::Full);
        // Space returns: no restart.
        free.store(3 * GIB, Ordering::SeqCst);
        assert!(w.room_for(100 * MIB));
        assert_eq!(w.level(), Level::Normal);
    }

    #[test]
    fn the_footprint_counts_every_file_once() {
        let home = std::env::temp_dir().join(format!("disk-watch-{}-{:?}", std::process::id(), std::thread::current().id()));
        let data = home.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(home.join("logs")).unwrap();
        let db = data.join("ciris_engine.db");
        for (p, n) in [
            (db.clone(), 100),
            (data.join("ciris_engine.db-wal"), 2_000),
            (data.join("ciris_engine.db-shm"), 30),
            (home.join("logs/ciris-server.log.2026-12-16"), 400),
            (home.join("backup.tar"), 5),
        ] {
            std::fs::write(p, vec![0u8; n]).unwrap();
        }
        let f = Footprint::measure(&home, &db);
        assert_eq!(f, Footprint { database: 100, wal: 2_030, logs: 400, other: 5 });
        assert_eq!(f.total(), 2_535);
        // The folder of the new store, beside what is left of the old file.
        let folder = crate::config::store_folder(&db);
        std::fs::create_dir_all(folder.join("log")).unwrap();
        std::fs::write(folder.join("log/0001"), vec![0u8; 50]).unwrap();
        assert_eq!(Footprint::measure(&home, &db), Footprint { database: 150, ..f });
        std::fs::remove_dir_all(&folder).unwrap();
        // A store outside the home is counted too, and once.
        let f = Footprint::measure(&home.join("logs"), &db);
        assert_eq!((f.database, f.wal, f.logs), (100, 2_030, 400));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn health_says_it_and_takes_it_back() {
        let r = |level| Reading {
            level,
            left: 400 * MIB,
            free: 400 * MIB,
            limits: Limits::for_disk(100 * GIB),
            footprint: Footprint::default(),
            cap: None,
        };
        assert!(warning_of(&r(Level::Low)).is_none());
        assert!(!warning_of(&r(Level::VeryLow)).unwrap().is_degrading());
        assert!(warning_of(&r(Level::Full)).unwrap().is_degrading());
    }
}
