//! **Capacity monitoring: the node knows when it is overloaded** (steward
//! 2026-11-01: "make sure we can shed load using the same approach agent does
//! with capacity monitoring — edge can help us identify and shed load"; "we
//! degrade from full ops, to audio and files, to supporting basic
//! chat/contacts").
//!
//! The agent's model (`ResourceMonitorService`): sample once a second against
//! a budget; each resource has a warning and a critical threshold; crossing one
//! raises a signal, and the consumer decides what to cut. Here the consumer is
//! edge: `Edge::set_load_pressure(Normal | Warning | Critical)` maps to its
//! service tiers (full ops → audio and files → chat and contacts) and picks the
//! flows to shed, least disruptive first. Edge owns that ladder; this module
//! only says how loaded the host is. Shedding A/V and relay traffic is the
//! node's own transport decision; its federation duty is not shed here (that
//! stays report-then-root-relief, `config:load` → `mesh_config`, CC 4.2.1).
//!
//! **What is sampled** (from `/proc`, where the platform has one; elsewhere
//! the monitor reports `Normal` and says so once):
//!
//! - **Process CPU**, as a share of the cores this process may use.
//! - **The hottest thread's CPU.** A single thread pinned near 100% is how the
//!   canonical's read storms look (2026-10-31, 2026-11-01: one thread at 99%
//!   for hours while the process total stayed modest), and a starved serial
//!   path is overload even with idle cores.
//! - **Resident memory**, as a share of the cgroup limit (or of the machine
//!   when unlimited).
//!
//! Each reading is smoothed over the last [`WINDOW`] samples, so one busy
//! second is not overload. The pressure is the worst level across resources.
//! A level is entered at once and left only after it has stayed below its
//! threshold for [`COOLDOWN`] — the agent's cooldown, so pressure does not
//! flap. (Edge applies its own step-down cooldown on top.)
//!
//! **Its own OS thread**, not a tokio task: a read storm starves the runtime's
//! workers, which is exactly when the monitor must still run.
//!
//! **0.6 rev 21**: ported from 0.5. The verdict goes to
//! [`crate::edge_hooks::report_pressure`], which holds it and feeds rev 20's
//! [`crate::edge_hooks::PressureSink`]. On edge 47.0.0 no sink is bound (the
//! mesh has no `set_load_pressure`, `EDGE-47.0.1`), so the verdict is held and
//! logged; on the 47.0.1 pin `edge_hooks::register_mesh` binds the mesh's
//! ladder and this monitor drives it unchanged.

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How often the host is sampled.
pub const SAMPLE: Duration = Duration::from_secs(1);
/// Samples a reading is averaged over.
pub const WINDOW: usize = 5;
/// How long a level must stay below its threshold before it is left.
pub const COOLDOWN: Duration = Duration::from_secs(30);

pub use crate::edge_hooks::LoadPressure;

/// One resource's thresholds, as fractions (1.0 = all of it).
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub warning: f64,
    pub critical: f64,
}

/// The budget the monitor holds the host to.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Process CPU over the cores it may use.
    pub process_cpu: Limit,
    /// The busiest single thread (1.0 = one full core).
    pub hottest_thread: Limit,
    /// Resident memory over the memory limit.
    pub memory: Limit,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            process_cpu: Limit {
                warning: 0.70,
                critical: 0.90,
            },
            hottest_thread: Limit {
                warning: 0.85,
                critical: 0.97,
            },
            memory: Limit {
                warning: 0.75,
                critical: 0.90,
            },
        }
    }
}

/// One smoothed reading of the host.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Reading {
    pub process_cpu: f64,
    pub hottest_thread: f64,
    pub memory: f64,
}

/// The level a reading puts the host at, and the resource that set it.
#[must_use]
pub fn assess(r: &Reading, b: &Budget) -> (LoadPressure, &'static str) {
    let mut worst = (LoadPressure::Normal, "none");
    for (v, l, name) in [
        (r.process_cpu, b.process_cpu, "process_cpu"),
        (r.hottest_thread, b.hottest_thread, "hottest_thread"),
        (r.memory, b.memory, "memory"),
    ] {
        let level = if v >= l.critical {
            LoadPressure::Critical
        } else if v >= l.warning {
            LoadPressure::Warning
        } else {
            LoadPressure::Normal
        };
        if level > worst.0 {
            worst = (level, name);
        }
    }
    worst
}

/// Enter a higher level at once; leave a level only after `cooldown` below it.
#[derive(Debug)]
pub struct Hysteresis {
    level: LoadPressure,
    below_since: Option<Instant>,
    cooldown: Duration,
}

impl Hysteresis {
    #[must_use]
    pub fn new(cooldown: Duration) -> Self {
        Self {
            level: LoadPressure::Normal,
            below_since: None,
            cooldown,
        }
    }
    /// Feed the level the latest reading assessed at `now`; returns the held level.
    pub fn step(&mut self, assessed: LoadPressure, now: Instant) -> LoadPressure {
        if assessed >= self.level {
            self.level = assessed;
            self.below_since = None;
        } else {
            let since = *self.below_since.get_or_insert(now);
            if now.duration_since(since) >= self.cooldown {
                self.level = assessed;
                self.below_since = None;
            }
        }
        self.level
    }
}

/// The pressure the monitor currently holds ([`crate::edge_hooks::current`]).
#[must_use]
pub fn current() -> LoadPressure {
    crate::edge_hooks::current()
}

/// Whether a level caused by CPU is reported to edge's service ladder.
///
/// OFF on edge 47.1.x/47.2 (measured on the canonical seat, 2026-12-08): at
/// Warning and Critical edge lowers its replication page (64 to 16 or 8), and
/// each page pays a fixed cost before any row (persist rebuilds the audience
/// context per page), so the same feed walk costs 3 to 6 times more CPU. The
/// walk pins a worker, the hottest-thread rule says Critical, the page drops,
/// the worker stays pinned: `mesh_load_page_lowered` rose 9,585 in 22 minutes
/// and the seat sat at 2 to 3.7 cores. A lever that makes the same work cost
/// more is not a shed. Memory is still reported. Turn this on again when
/// edge's lever slows the walk instead of shrinking the page.
pub const REPORT_CPU_TO_EDGE: bool = false;

/// The level the CPU alone puts the host at (0 normal, 1 warning, 2 critical),
/// reported to edge or not. The dashboard reads this, so a hot node is seen
/// even while the ladder is not driven by it.
static CPU_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The CPU's own level, whatever edge was told ([`REPORT_CPU_TO_EDGE`]).
#[must_use]
pub fn cpu_level() -> LoadPressure {
    match CPU_LEVEL.load(std::sync::atomic::Ordering::Relaxed) {
        2 => LoadPressure::Critical,
        1 => LoadPressure::Warning,
        _ => LoadPressure::Normal,
    }
}

/// The verdict for edge from a full assessment: the level and cause as
/// assessed, or with the CPU left out.
#[must_use]
pub fn verdict_for_edge(r: &Reading, b: &Budget, report_cpu: bool) -> (LoadPressure, &'static str) {
    if report_cpu {
        assess(r, b)
    } else {
        assess(&Reading { process_cpu: 0.0, hottest_thread: 0.0, memory: r.memory }, b)
    }
}

// ── /proc sampling ───────────────────────────────────────────────────────────

/// Cumulative CPU ticks (utime + stime) from a `/proc/.../stat` line. Only
/// `/proc` hosts (and the parser test, on every host) call it.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn stat_ticks(stat: &str) -> Option<u64> {
    // The command name is parenthesised and may contain spaces: split after it.
    let rest = &stat[stat.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // After the name: state is field 0, utime field 11, stime field 12.
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod host {
    use super::stat_ticks;
    use std::collections::HashMap;

    pub fn clock_ticks() -> f64 {
        // SAFETY: sysconf reads a process-wide constant.
        let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if t > 0 {
            t as f64
        } else {
            100.0
        }
    }

    pub fn cores() -> f64 {
        std::thread::available_parallelism().map_or(1.0, |n| n.get() as f64)
    }

    pub fn process_ticks() -> Option<u64> {
        stat_ticks(&std::fs::read_to_string("/proc/self/stat").ok()?)
    }

    pub fn thread_ticks() -> HashMap<u64, u64> {
        let mut out = HashMap::new();
        if let Ok(rd) = std::fs::read_dir("/proc/self/task") {
            for e in rd.flatten() {
                let Some(tid) = e.file_name().to_str().and_then(|s| s.parse().ok()) else {
                    continue;
                };
                if let Some(t) = std::fs::read_to_string(e.path().join("stat"))
                    .ok()
                    .and_then(|s| stat_ticks(&s))
                {
                    out.insert(tid, t);
                }
            }
        }
        out
    }

    /// Resident memory, bytes.
    pub fn rss_bytes() -> Option<u64> {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        // SAFETY: sysconf reads a process-wide constant.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Some(rss_pages * u64::try_from(page).unwrap_or(4096))
    }

    /// The resident bytes the kernel cannot drop: anonymous and shared
    /// memory (`RssAnon` + `RssShmem` in `/proc/self/status`). Resident FILE
    /// pages are left out: they are the mapped store and the binary, clean
    /// pages the kernel gives back under pressure. Counting them had
    /// canonical-1 report `memory=78%` and shed by tier with 400 MB of a
    /// 2 GiB limit actually held (2026-12-10).
    #[must_use]
    pub fn held_bytes_of(status: &str) -> Option<u64> {
        let kb = |name: &str| -> Option<u64> {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        };
        Some((kb("RssAnon:")? + kb("RssShmem:").unwrap_or(0)) * 1024)
    }

    /// Held bytes ([`held_bytes_of`]) over the memory limit (cgroup v2, else
    /// the machine). Where the kernel does not split resident memory by
    /// kind, all of it counts.
    pub fn memory_share() -> Option<f64> {
        let held = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| held_bytes_of(&s))
            .or_else(rss_bytes)?;
        #[allow(clippy::cast_precision_loss)]
        let rss = held as f64;
        let limit = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .or_else(|| {
                let m = std::fs::read_to_string("/proc/meminfo").ok()?;
                let kb: f64 = m
                    .lines()
                    .find(|l| l.starts_with("MemTotal:"))?
                    .split_whitespace()
                    .nth(1)?
                    .parse()
                    .ok()?;
                Some(kb * 1024.0)
            })?;
        (limit > 0.0).then(|| rss / limit)
    }
}

/// The process's latest reading, for `GET /v1/node/telemetry/otlp/metrics`
/// (0.6.5: canonical-1's CPU after the 0.6.4 roll was found by `strace`, not
/// from a dashboard; these gauges are what a dashboard needed).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProcessGauges {
    /// Process CPU as a share of all cores (0..1), over the last second.
    pub cpu_share: f64,
    /// The busiest thread's CPU, as a share of one core.
    pub hottest_thread: f64,
    /// Resident memory over the limit (cgroup, else the machine).
    pub memory_share: f64,
    /// Resident memory, bytes.
    pub rss_bytes: u64,
    /// The process's thread count.
    pub threads: u64,
    /// The cores the process may run on.
    pub cores: f64,
}

static LAST: std::sync::Mutex<Option<ProcessGauges>> = std::sync::Mutex::new(None);

/// The latest [`ProcessGauges`]; `None` before the monitor's second sample,
/// with the monitor off, or on a platform without `/proc`.
#[must_use]
pub fn last() -> Option<ProcessGauges> {
    *LAST.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Raw per-second readings, before smoothing.
struct Sampler {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    last: Option<(Instant, u64, std::collections::HashMap<u64, u64>)>,
}

impl Sampler {
    fn new() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            last: None,
        }
    }

    /// `None` until two samples exist, and always on a platform without `/proc`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn sample(&mut self) -> Option<Reading> {
        let now = Instant::now();
        let proc_t = host::process_ticks()?;
        let threads = host::thread_ticks();
        let prev = self.last.replace((now, proc_t, threads.clone()));
        let (t0, p0, th0) = prev?;
        let secs = now.duration_since(t0).as_secs_f64().max(1e-3);
        let hz = host::clock_ticks();
        let process_cpu = (proc_t.saturating_sub(p0) as f64 / hz / secs) / host::cores();
        let hottest_thread = threads
            .iter()
            .filter_map(|(tid, t)| th0.get(tid).map(|t0| t.saturating_sub(*t0)))
            .max()
            .map_or(0.0, |d| d as f64 / hz / secs);
        let memory = host::memory_share().unwrap_or(0.0);
        *LAST.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ProcessGauges {
            cpu_share: process_cpu,
            hottest_thread,
            memory_share: memory,
            rss_bytes: host::rss_bytes().unwrap_or(0),
            threads: threads.len() as u64,
            cores: host::cores(),
        });
        Some(Reading {
            process_cpu,
            hottest_thread,
            memory,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn sample(&mut self) -> Option<Reading> {
        None
    }
}

fn smooth(window: &VecDeque<Reading>) -> Reading {
    let n = window.len().max(1) as f64;
    let mut r = Reading::default();
    for w in window {
        r.process_cpu += w.process_cpu / n;
        r.hottest_thread += w.hottest_thread / n;
        r.memory += w.memory / n;
    }
    r
}

/// Start the monitor once per process. `CIRIS_CAPACITY_MONITOR=0` turns it off.
pub fn start() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if std::env::var("CIRIS_CAPACITY_MONITOR").as_deref() == Ok("0") {
        return;
    }
    STARTED.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("ciris-capacity".into())
            .spawn(run);
    });
}

/// Smoothing, assessment and hysteresis over raw readings: one sample in,
/// the held level out, reported to [`crate::edge_hooks::report_pressure`].
pub struct Monitor {
    budget: Budget,
    window: VecDeque<Reading>,
    hold: Hysteresis,
    /// [`REPORT_CPU_TO_EDGE`], held per monitor so a test sets it.
    report_cpu: bool,
}

impl Monitor {
    #[must_use]
    pub fn new(budget: Budget, cooldown: Duration) -> Self {
        Self {
            budget,
            window: VecDeque::with_capacity(WINDOW),
            hold: Hysteresis::new(cooldown),
            report_cpu: REPORT_CPU_TO_EDGE,
        }
    }

    /// The same monitor with the CPU reported to edge, or not.
    #[must_use]
    pub fn reporting_cpu(mut self, report: bool) -> Self {
        self.report_cpu = report;
        self
    }

    /// Take one raw reading at `now`: smooth, assess, hold, then report the
    /// held level (logged on a change, fed to the sink every sample).
    pub fn feed(&mut self, r: Reading, now: Instant) -> LoadPressure {
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(r);
        let smoothed = smooth(&self.window);
        // The CPU's own level: always known and said, reported to edge only
        // when [`REPORT_CPU_TO_EDGE`].
        let (cpu, cpu_cause) = assess(&Reading { memory: 0.0, ..smoothed }, &self.budget);
        let cpu_was = cpu_level();
        CPU_LEVEL.store(cpu as u8, std::sync::atomic::Ordering::Relaxed);
        if cpu != cpu_was && !self.report_cpu {
            let line = format!(
                "CAPACITY cpu {} → {} — cause={cpu_cause} process_cpu={:.0}% hottest_thread={:.0}% \
                 (seen, NOT reported to edge: its page lever makes a replication walk cost more)",
                cpu_was.as_str(),
                cpu.as_str(),
                smoothed.process_cpu * 100.0,
                smoothed.hottest_thread * 100.0,
            );
            if cpu > cpu_was {
                tracing::warn!("{line}");
            } else {
                tracing::info!("{line}");
            }
        }
        let (assessed, cause) = verdict_for_edge(&smoothed, &self.budget, self.report_cpu);
        let held = self.hold.step(assessed, now);
        // A rig holds a relay at a level without having to load it.
        #[cfg(feature = "test-anchor")]
        let held = match std::env::var("CIRIS_TEST_LOAD_PRESSURE").as_deref() {
            Ok("warning") => LoadPressure::Warning,
            Ok("critical") => LoadPressure::Critical,
            _ => held,
        };
        let was = crate::edge_hooks::current();
        if held != was {
            let line = format!(
                "CAPACITY {} → {} — cause={cause} process_cpu={:.0}% hottest_thread={:.0}% memory={:.0}% \
                 (edge sheds by tier: full ops → audio and files → chat and contacts; bound={})",
                was.as_str(),
                held.as_str(),
                smoothed.process_cpu * 100.0,
                smoothed.hottest_thread * 100.0,
                smoothed.memory * 100.0,
                crate::edge_hooks::sink_registered(),
            );
            if held > was {
                tracing::warn!("{line}");
            } else {
                tracing::info!("{line}");
            }
        }
        crate::edge_hooks::report_pressure(held);
        held
    }
}

fn run() {
    let mut sampler = Sampler::new();
    let mut monitor = Monitor::new(Budget::default(), COOLDOWN);
    let mut warned_unavailable = false;
    loop {
        // A backgrounded phone node samples nothing (node_lifecycle).
        if crate::node_lifecycle::phase() == crate::node_lifecycle::Phase::Background {
            std::thread::sleep(SAMPLE * 5);
            continue;
        }
        std::thread::sleep(SAMPLE);
        let Some(r) = sampler.sample() else {
            if !warned_unavailable && cfg!(not(any(target_os = "linux", target_os = "android"))) {
                warned_unavailable = true;
                tracing::info!(
                    "capacity monitor: no /proc on this platform — pressure stays normal"
                );
            }
            continue;
        };
        monitor.feed(r, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worst_resource_sets_the_level() {
        let b = Budget::default();
        let calm = Reading {
            process_cpu: 0.2,
            hottest_thread: 0.3,
            memory: 0.4,
        };
        assert_eq!(assess(&calm, &b).0, LoadPressure::Normal);
        // The canonical's storm: modest process total, one thread pinned.
        let spin = Reading {
            hottest_thread: 0.99,
            ..calm
        };
        assert_eq!(
            assess(&spin, &b),
            (LoadPressure::Critical, "hottest_thread")
        );
        let mem = Reading {
            memory: 0.8,
            ..calm
        };
        assert_eq!(assess(&mem, &b), (LoadPressure::Warning, "memory"));
    }

    /// The memory share counts what the process HOLDS, not the store file the
    /// kernel has mapped for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn memory_held_leaves_out_resident_file_pages() {
        let status = "Name:\tciris-server\nVmRSS:\t 1370000 kB\nRssAnon:\t  400000 kB\n\
                      RssFile:\t  876000 kB\nRssShmem:\t    2000 kB\nThreads:\t40\n";
        assert_eq!(host::held_bytes_of(status), Some(402_000 * 1024));
        assert_eq!(host::held_bytes_of("VmRSS:\t 10 kB\n"), None, "an old kernel: the caller falls back to all of it");
    }

    #[test]
    fn a_level_is_entered_at_once_and_left_only_after_the_cooldown() {
        let t0 = Instant::now();
        let mut h = Hysteresis::new(Duration::from_secs(30));
        assert_eq!(h.step(LoadPressure::Critical, t0), LoadPressure::Critical);
        assert_eq!(
            h.step(LoadPressure::Normal, t0 + Duration::from_secs(10)),
            LoadPressure::Critical,
            "inside the cooldown the level holds"
        );
        assert_eq!(
            h.step(LoadPressure::Critical, t0 + Duration::from_secs(20)),
            LoadPressure::Critical
        );
        assert_eq!(
            h.step(LoadPressure::Normal, t0 + Duration::from_secs(25)),
            LoadPressure::Critical,
            "a fresh spike restarts the cooldown"
        );
        assert_eq!(
            h.step(LoadPressure::Normal, t0 + Duration::from_secs(56)),
            LoadPressure::Normal,
            "30 s calm after the last spike: the level is left"
        );
    }

    #[test]
    fn the_monitor_feeds_its_held_verdict_to_the_sink() {
        use std::sync::{Arc, Mutex};
        struct Fake(Mutex<Vec<LoadPressure>>);
        impl crate::edge_hooks::PressureSink for Fake {
            fn set_load_pressure(&self, p: LoadPressure) {
                self.0.lock().unwrap().push(p);
            }
        }
        let _g = crate::edge_hooks::TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::edge_hooks::clear_sink();
        crate::edge_hooks::report_pressure(LoadPressure::Normal);
        let fake = Arc::new(Fake(Mutex::new(Vec::new())));
        crate::edge_hooks::set_sink(fake.clone());
        let t0 = Instant::now();
        let mut m = Monitor::new(Budget::default(), Duration::from_secs(30)).reporting_cpu(true);
        let calm = Reading { process_cpu: 0.1, hottest_thread: 0.1, memory: 0.1 };
        let spin = Reading { hottest_thread: 1.0, ..calm };
        assert_eq!(m.feed(calm, t0), LoadPressure::Normal);
        // Smoothed over the window: one pinned second is not overload…
        assert_eq!(m.feed(spin, t0 + Duration::from_secs(1)), LoadPressure::Normal);
        // …a pinned thread for the whole window is.
        for i in 2..7 {
            m.feed(spin, t0 + Duration::from_secs(i));
        }
        assert_eq!(current(), LoadPressure::Critical);
        // Calm again: held through the cooldown, then left.
        for i in 7..12 {
            m.feed(calm, t0 + Duration::from_secs(i));
        }
        assert_eq!(current(), LoadPressure::Critical, "inside the cooldown");
        assert_eq!(m.feed(calm, t0 + Duration::from_secs(60)), LoadPressure::Normal);
        let seen = fake.0.lock().unwrap().clone();
        assert_eq!(seen.first(), Some(&LoadPressure::Normal), "the sink hears the held verdict at once");
        assert!(seen.contains(&LoadPressure::Critical), "{seen:?}");
        assert_eq!(seen.last(), Some(&LoadPressure::Normal), "{seen:?}");
        crate::edge_hooks::clear_sink();
    }

    /// The seat's loop (2026-12-08): a replication walk pins a worker, the
    /// verdict goes Critical, edge shrinks its page, the walk costs more. With
    /// the CPU held back edge hears Normal, the CPU's level is still known,
    /// and memory still reaches the ladder.
    #[test]
    fn a_pinned_thread_is_seen_but_not_reported_to_edge() {
        use std::sync::{Arc, Mutex};
        struct Fake(Mutex<Vec<LoadPressure>>);
        impl crate::edge_hooks::PressureSink for Fake {
            fn set_load_pressure(&self, p: LoadPressure) {
                self.0.lock().unwrap().push(p);
            }
        }
        let _g = crate::edge_hooks::TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::edge_hooks::clear_sink();
        crate::edge_hooks::report_pressure(LoadPressure::Normal);
        let fake = Arc::new(Fake(Mutex::new(Vec::new())));
        crate::edge_hooks::set_sink(fake.clone());
        let t0 = Instant::now();
        let mut m = Monitor::new(Budget::default(), Duration::from_secs(30)).reporting_cpu(false);
        let calm = Reading { process_cpu: 0.1, hottest_thread: 0.1, memory: 0.1 };
        let spin = Reading { process_cpu: 1.0, hottest_thread: 1.0, ..calm };
        for i in 0..8 {
            assert_eq!(m.feed(spin, t0 + Duration::from_secs(i)), LoadPressure::Normal);
        }
        assert_eq!(cpu_level(), LoadPressure::Critical, "the CPU's level is still known");
        assert!(fake.0.lock().unwrap().iter().all(|p| *p == LoadPressure::Normal), "edge hears Normal");
        let full = Reading { memory: 1.0, ..spin };
        for i in 8..16 {
            m.feed(full, t0 + Duration::from_secs(i));
        }
        assert_ne!(current(), LoadPressure::Normal, "memory still reaches the ladder");
        crate::edge_hooks::report_pressure(LoadPressure::Normal);
        crate::edge_hooks::clear_sink();
        assert!(!REPORT_CPU_TO_EDGE, "the hold is the shipped setting until edge's page lever changes");
    }

    #[test]
    fn a_proc_stat_line_with_spaces_in_the_name_parses() {
        let line = "1234 (ciris node x) S 1 2 3 4 5 6 7 8 9 10 250 50 0 0 20 0";
        assert_eq!(stat_ticks(line), Some(300));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn the_sampler_reads_this_process() {
        let mut s = Sampler::new();
        assert!(s.sample().is_none(), "the first sample has nothing to diff");
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(300) {
            std::hint::black_box(0u64.wrapping_add(1));
        }
        let r = s.sample().expect("second sample");
        assert!(
            r.hottest_thread > 0.3,
            "a busy loop shows on the hottest thread: {r:?}"
        );
        assert!(r.memory > 0.0 && r.memory < 1.0, "{r:?}");
    }
}
