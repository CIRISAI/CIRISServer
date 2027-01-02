//! **Repetition-collapsing log layer** — "event X occurred Y times in past Z".
//!
//! A refusal storm is not 2,253 facts. It is one fact and a count, and printing
//! it 2,253 times costs the operator the ability to see anything else. Measured
//! on the canonical in a single 30-minute window:
//!
//! ```text
//! delivered envelope REFUSED … kind=Attestation …   2,253
//! link established                                   2,368
//! ```
//!
//! ~4,600 lines carrying perhaps six distinct facts.
//!
//! # Why normalization is the whole problem
//!
//! Those 2,253 refusals are not textually identical — each names its own
//! `content_hash` and attestation id:
//!
//! ```text
//! attestation 1cde0f70-e75c-41ab-… (content_hash=82ca2908…): invalid argument
//! attestation 3f9ab122-01de-4c07-… (content_hash=d0cb3f58…): invalid argument
//! ```
//!
//! A dedup keyed on the raw message therefore collapses NOTHING — every line is
//! unique and the layer is a no-op that looks like it works. [`normalize`] is what
//! makes the two lines above one key: identifier-shaped tokens become `<id>`, bare
//! numbers become `<n>`, and the prose that actually distinguishes one failure
//! mode from another is left alone.
//!
//! # What is deliberately NOT collapsed
//!
//! - The first [`BURST`] occurrences in a window pass through untouched, so a
//!   fault is never invisible — only its repetition is.
//! - The layer's own summaries ([`SUMMARY_TARGET`]), or it would collapse its own
//!   reporting and go silent.
//! - Anything with no `message` field, which is passed through rather than guessed
//!   at.
//!
//! # Placement
//!
//! This suppresses via [`Layer::event_enabled`], which is consulted for the WHOLE
//! subscriber — so it collapses `ciris_edge` and `ciris_persist` output too, which
//! is the point: the storms we most need collapsed originate in the substrate and
//! reach the operator through this process's subscriber.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// Occurrences allowed through per window before collapsing begins.
///
/// Not 1: a lone sample is often ambiguous (which peer? which kind?), and three
/// gives an operator the variation they need to tell a stuck row from a broad
/// storm without paying for thousands.
pub const BURST: u64 = 3;

/// Default summary cadence.
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(300);

/// Target for the layer's own summary events — never collapsed.
pub const SUMMARY_TARGET: &str = "ciris_server::log_dedup";

/// Upper bound on tracked distinct events, so a pathological cardinality (every
/// message unique even after normalization) cannot grow this map without limit.
const MAX_TRACKED: usize = 4096;

/// Fields that name the PEER an event is about. A collapsed line carrying one of
/// them reports how many distinct values it saw (`distinct_peers`), so "link
/// identified, repeated 400 times" also says whether that was one peer or 400:
/// the sample alone named one peer and the rest were gone (canonical sizing,
/// 2026-11-22). The first field present wins; `None` values are not peers.
const PEER_FIELDS: &[&str] = &["peer", "peer_key_id", "peer_id", "identity_hash"];

/// Distinct peer values remembered per collapsed event per window. Past this the
/// summary says `distinct_peers_capped = true` and the count is a floor. Bounded
/// so a storm across every peer of a large mesh costs at most this many hashes
/// per event (8 bytes each), and only on events that carry a peer field.
const DISTINCT_CAP: usize = 1024;

/// Collapse identifier-shaped and numeric tokens so that messages differing only
/// by hash, uuid, or count share one key.
///
/// Tokens are alphanumeric runs; punctuation is preserved verbatim so the shape
/// of the message survives for reading.
///
/// A token is an identifier when it is **hex-shaped** and either long (`>= 8`) or
/// short-but-numeric (`>= 4` with a digit), OR when it is long and contains a
/// digit. Everything else is kept verbatim.
///
/// The two halves of that rule are each load-bearing, and both were found by test
/// rather than by reading:
///
/// - **Hex at length 4** is what makes uuids collapse. A uuid is `8-4-4-4-12`, and
///   with an 8-char floor the three middle groups (`e75c`, `41ab`, `979f`) survive
///   as themselves — so two lines differing only by uuid stay distinct and the
///   layer silently does nothing.
/// - **Treating digits as hex** is what stops one fact splitting into two buckets.
///   A 64-char hash of a small number is all digits; of a larger one it has
///   letters. Routing those to different placeholders gives the same event two
///   keys and prints two bursts instead of one.
///
/// Requiring a digit below length 8 is what keeps prose safe: `beef`, `cafe` and
/// `face` are hex-shaped English and stay themselves, while `4fc6ru` (a short agent
/// stem, not hex) also survives — so genuinely different events stay apart.
#[must_use]
pub fn normalize(msg: &str) -> String {
    fn flush(tok: &mut String, out: &mut String) {
        if tok.is_empty() {
            return;
        }
        let has_digit = tok.chars().any(|c| c.is_ascii_digit());
        let all_digit = tok.chars().all(|c| c.is_ascii_digit());
        let is_hex = tok.chars().all(|c| c.is_ascii_hexdigit());
        let n = tok.len();
        let identifier = (is_hex && (n >= 8 || (n >= 4 && has_digit))) || (n >= 8 && has_digit);
        if identifier {
            out.push_str("<id>");
        } else if all_digit {
            out.push_str("<n>");
        } else {
            out.push_str(tok);
        }
        tok.clear();
    }

    let mut out = String::with_capacity(msg.len());
    let mut tok = String::new();
    for c in msg.chars() {
        if c.is_ascii_alphanumeric() {
            tok.push(c);
        } else {
            flush(&mut tok, &mut out);
            out.push(c);
        }
    }
    flush(&mut tok, &mut out);
    out
}

#[derive(Debug)]
struct Entry {
    seen: u64,
    suppressed: u64,
    first: Instant,
    /// When the event LAST occurred. The summary prints at the window's flush,
    /// so its own timestamp is not when the storm ended: "403 until 01:44:01"
    /// was a flush time for refusals that had stopped at 01:40:51 (CIRISEdge#1029).
    last_at: chrono::DateTime<chrono::Utc>,
    /// The first RAW message — a summary that printed only the normalized form
    /// would have scrubbed the very ids an operator needs to go look something up.
    sample: String,
    target: String,
    level: Level,
    /// Hashes of the distinct peer-field values seen this window (at most
    /// [`DISTINCT_CAP`]); empty when the event carries no peer field.
    peers: std::collections::HashSet<u64>,
    /// More distinct peers arrived than [`DISTINCT_CAP`] holds.
    peers_capped: bool,
}

impl Entry {
    fn note_peer(&mut self, peer: Option<&str>) {
        let Some(p) = peer else { return };
        let mut h = DefaultHasher::new();
        p.hash(&mut h);
        let h = h.finish();
        if self.peers.len() < DISTINCT_CAP {
            self.peers.insert(h);
        } else if !self.peers.contains(&h) {
            self.peers_capped = true;
        }
    }
}

/// Every event this layer has suppressed since start, by `target:LEVEL`.
/// Cumulative and never cleared, unlike the per-window map the flusher drains:
/// the flush summary is itself a log line that can be lost or capped, and
/// silence must be measurable from outside (FSD/UNIFIED_TELEMETRY.md §3.4,
/// "suppression"). Keyed by target, which is a module path, so the key set is
/// bounded by the code, not by the data.
static SUPPRESSED: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

fn count_suppressed(target: &str, level: Level) {
    if let Ok(mut g) = SUPPRESSED.lock() {
        *g.get_or_insert_with(HashMap::new)
            .entry(format!("{target}:{}", level.as_str()))
            .or_default() += 1;
    }
}

/// The cumulative suppression counts, `target:LEVEL` → events suppressed.
#[must_use]
pub fn suppressed_snapshot() -> std::collections::BTreeMap<String, u64> {
    SUPPRESSED
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), *v)).collect())
        })
        .unwrap_or_default()
}

/// Shared collapse state — cloneable so the flusher and the layer share one map.
#[derive(Clone, Default)]
pub struct DedupState(Arc<Mutex<HashMap<u64, Entry>>>);

impl std::fmt::Debug for DedupState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.0.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("DedupState").field("tracked", &n).finish()
    }
}

impl DedupState {
    /// Record one occurrence; `true` means "let this event print".
    fn admit(&self, target: &str, level: Level, msg: &str, peer: Option<&str>) -> bool {
        // DIAGNOSTIC LINES ARE NEVER COLLAPSED (CIRISServer#632). A line that
        // names its own `diag=` field, or is headed `DIAG#`, exists to state a
        // drop's operands per occurrence — the 22 attribution misses this layer
        // folded into "event repeated 25 times" on 2026-09-23 were the whole RCA,
        // and the throttle upstream had already hidden them once. Dedup exists
        // to keep a quiet log readable; a diagnostic is not noise.
        if msg.contains("diag=") || msg.contains("DIAG#") {
            return true;
        }
        let mut key = DefaultHasher::new();
        target.hash(&mut key);
        level.as_str().hash(&mut key);
        normalize(msg).hash(&mut key);
        let key = key.finish();

        let Ok(mut map) = self.0.lock() else {
            return true; // a poisoned lock must never silence logging
        };
        if map.len() >= MAX_TRACKED && !map.contains_key(&key) {
            return true;
        }
        let e = map.entry(key).or_insert_with(|| Entry {
            seen: 0,
            suppressed: 0,
            first: Instant::now(),
            last_at: chrono::Utc::now(),
            sample: msg.to_owned(),
            target: target.to_owned(),
            level,
            peers: std::collections::HashSet::new(),
            peers_capped: false,
        });
        e.seen += 1;
        e.last_at = chrono::Utc::now();
        e.note_peer(peer);
        if e.seen <= BURST {
            true
        } else {
            e.suppressed += 1;
            count_suppressed(target, level);
            false
        }
    }

    /// Emit one summary per collapsed event and clear the window.
    ///
    /// Returns how many summaries were emitted (for tests).
    pub fn flush(&self) -> usize {
        let drained: Vec<Entry> = {
            let Ok(mut map) = self.0.lock() else {
                return 0;
            };
            let keys: Vec<u64> = map.keys().copied().collect();
            let mut out = Vec::new();
            for k in keys {
                if map.get(&k).is_some_and(|e| e.suppressed > 0) {
                    if let Some(e) = map.remove(&k) {
                        out.push(e);
                    }
                } else {
                    map.remove(&k);
                }
            }
            out
        };

        for e in &drained {
            let secs = e.first.elapsed().as_secs();
            // Reported at the collapsed event's OWN level: a summary of warnings
            // logged at info would be filtered out of exactly the deployments that
            // most need it.
            match e.level {
                Level::ERROR => tracing::error!(
                    target: SUMMARY_TARGET,
                    repeated_target = %e.target, total = e.seen, suppressed = e.suppressed,
                    window_secs = secs, sample = %e.sample,
                    distinct_peers = e.peers.len(), distinct_peers_capped = e.peers_capped,
                    last_at = %e.last_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "event repeated {} times in past {}s ({} suppressed{}; last at {})", e.seen, secs, e.suppressed, peers_note(e), e.last_at.format("%H:%M:%S%.3f")),
                Level::WARN => tracing::warn!(
                    target: SUMMARY_TARGET,
                    repeated_target = %e.target, total = e.seen, suppressed = e.suppressed,
                    window_secs = secs, sample = %e.sample,
                    distinct_peers = e.peers.len(), distinct_peers_capped = e.peers_capped,
                    last_at = %e.last_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "event repeated {} times in past {}s ({} suppressed{}; last at {})", e.seen, secs, e.suppressed, peers_note(e), e.last_at.format("%H:%M:%S%.3f")),
                _ => tracing::info!(
                    target: SUMMARY_TARGET,
                    repeated_target = %e.target, total = e.seen, suppressed = e.suppressed,
                    window_secs = secs, sample = %e.sample,
                    distinct_peers = e.peers.len(), distinct_peers_capped = e.peers_capped,
                    last_at = %e.last_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "event repeated {} times in past {}s ({} suppressed{}; last at {})", e.seen, secs, e.suppressed, peers_note(e), e.last_at.format("%H:%M:%S%.3f")),
            }
        }
        drained.len()
    }
}

/// `; N distinct peers` for a summary whose event names a peer, else nothing.
/// `distinct_peers` is 0 exactly when the event carried no peer field.
fn peers_note(e: &Entry) -> String {
    match (e.peers.len(), e.peers_capped) {
        (0, _) => String::new(),
        (n, false) => format!("; {n} distinct peers"),
        (n, true) => format!("; at least {n} distinct peers"),
    }
}

/// The layer. Install ahead of the sinks; it suppresses by returning `false` from
/// [`Layer::event_enabled`].
#[derive(Clone, Debug, Default)]
pub struct DedupLayer {
    state: DedupState,
    /// Every line is printed, so that a run can be counted from its log.
    every_line: bool,
}

/// `CIRIS_TEST_LOG_EVERY_LINE=1` in a build for tests turns the collapsing off: three
/// lines of a kind in five minutes say that something happened, never how often.
fn every_line_wanted() -> bool {
    cfg!(feature = "test-anchor") && std::env::var("CIRIS_TEST_LOG_EVERY_LINE").is_ok_and(|v| v == "1")
}

impl DedupLayer {
    /// Build a layer and hand back the shared state for the flusher.
    #[must_use]
    pub fn new() -> (Self, DedupState) {
        let state = DedupState::default();
        (
            Self {
                state: state.clone(),
                every_line: every_line_wanted(),
            },
            state,
        )
    }
}

/// The event as the layer keys it: the message, then every other field as
/// ` name=value`. Keying on the message ALONE folded every structured event
/// whose message is a constant — `compose phase` with `phase=` naming which,
/// the allocator's trim lines — into one bucket: on the 0.5.223 capped run only
/// the first three of ~24 boot phases reached stdout, the rest (`peering`, the
/// phase the run existed to measure) suppressed as "repeats". Fields go through
/// the same [`normalize`], so counts and ids still collapse; a name does not.
#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: String,
    /// The first [`PEER_FIELDS`] value present, as rendered (`None` skipped).
    peer: Option<String>,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            if self.message.is_none() {
                self.message = Some(format!("{value:?}"));
            }
        } else {
            let rendered = format!("{value:?}");
            if self.peer.is_none() && PEER_FIELDS.contains(&field.name()) && rendered != "None" {
                self.peer = Some(rendered.clone());
            }
            let _ = write!(self.fields, " {}={rendered}", field.name());
        }
    }
}

impl MessageVisitor {
    fn rendered(self) -> Option<(String, Option<String>)> {
        let peer = self.peer;
        self.message.map(|m| (m + &self.fields, peer))
    }
}

/// Targets whose events are never collapsed: each is already bounded by its
/// producer, and each exists to be read per occurrence. `compose_status` emits
/// one line per boot phase/mark (~24 + marks per boot); `diag` emits the
/// allocator's trim and peak-rise lines, at most one per trim period at info.
/// `ciris_edge::edge` logs each reply that answered no round.
const NEVER_COLLAPSED: &[&str] = &[
    SUMMARY_TARGET,
    "ciris_server::compose_status",
    "ciris_server::diag",
    // Connect requests: one line per change of stage, and either side's log
    // alone must tell the story. A collapsed one is the line that was needed
    // (0.7.7; the fields that differ are ids and counts, which `normalize`
    // folds into one key).
    crate::connect_requests::LOG_TARGET,
    // A dropped reply is read per occurrence: collapsing hid 11 of 14 in the run
    // that needed them timed.
    "crate::gone::edge::edge",
    // ALM decisions are read as a sequence (who was admitted, shed, re-parented,
    // and why): collapsing kept 3 per key per 5 min and hid the shed that the
    // first N>3 relay run needed traced (2026-11-10). DEBUG-only at edge, so
    // they cost nothing unless asked for.
    "edge.alm.decision",
    "edge.alm.failover",
];

impl<S: Subscriber> Layer<S> for DedupLayer {
    fn event_enabled(&self, event: &Event<'_>, _ctx: Context<'_, S>) -> bool {
        let meta = event.metadata();
        if self.every_line || NEVER_COLLAPSED.contains(&meta.target()) {
            return true;
        }
        let mut v = MessageVisitor::default();
        event.record(&mut v);
        match v.rendered() {
            Some((msg, peer)) => {
                self.state
                    .admit(meta.target(), *meta.level(), &msg, peer.as_deref())
            }
            None => true,
        }
    }
}

/// Run the periodic flush on a plain OS thread.
///
/// Deliberately NOT a tokio task: logging must not depend on a runtime existing,
/// and `init_tracing` is called from contexts that have none (the Chaquopy/embedded
/// boot among them).
pub fn spawn_flusher(state: DedupState, window: Duration) {
    std::thread::Builder::new()
        .name("log-dedup-flush".into())
        .spawn(move || loop {
            std::thread::sleep(window);
            state.flush();
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The summary events a flush emits, as `(field, value)` maps.
    #[derive(Clone, Default)]
    struct Summaries(Arc<Mutex<Vec<HashMap<String, String>>>>);
    impl<S: Subscriber> Layer<S> for Summaries {
        fn on_event(&self, e: &Event<'_>, _c: Context<'_, S>) {
            struct V(HashMap<String, String>);
            impl Visit for V {
                fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
                    self.0.insert(f.name().to_owned(), format!("{v:?}"));
                }
            }
            if e.metadata().target() == SUMMARY_TARGET {
                let mut v = V(HashMap::new());
                e.record(&mut v);
                self.0.lock().unwrap().push(v.0);
            }
        }
    }

    /// Emit `n` "link identified" lines shaped exactly like the edge-event bus
    /// logger's (`peer = ?Option<String>`), cycling over `peers` distinct peers,
    /// flush, and return the one summary.
    fn link_storm(n: usize, peers: usize) -> HashMap<String, String> {
        use tracing_subscriber::prelude::*;
        let (dedup, state) = DedupLayer::new();
        let got = Summaries::default();
        let sub = tracing_subscriber::registry().with(dedup).with(got.clone());
        tracing::subscriber::with_default(sub, || {
            for i in 0..n {
                let peer = Some(format!("{:032x}", i % peers));
                tracing::info!(kind = "LinkEstablished", peer = ?peer, "edge-event: link identified");
            }
            state.flush();
        });
        let mut all = got.0.lock().unwrap().clone();
        assert_eq!(all.len(), 1, "one collapsed event, one summary: {all:?}");
        all.remove(0)
    }

    #[test]
    fn a_collapsed_link_line_says_how_many_peers_it_was() {
        // The canonical-sizing gap (2026-11-22): "link identified" x400 printed
        // ONE sample peer, so log-derived peer counts were a floor.
        let s = link_storm(400, 37);
        assert_eq!(s["total"], "400");
        assert_eq!(s["distinct_peers"], "37");
        assert_eq!(s["distinct_peers_capped"], "false");
        assert!(
            s["message"].contains("37 distinct peers"),
            "{}",
            s["message"]
        );
        // One peer repeating is told apart from many.
        assert_eq!(link_storm(50, 1)["distinct_peers"], "1");
    }

    /// The lines a connect request is followed by are never folded into a
    /// count: they differ in ids and numbers only, which is what `normalize`
    /// takes away, and each is the one somebody needs.
    #[test]
    fn the_lines_of_a_connect_request_are_never_collapsed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tracing_subscriber::prelude::*;
        #[derive(Clone, Default)]
        struct Printed(Arc<AtomicUsize>);
        impl<S: Subscriber> Layer<S> for Printed {
            fn on_event(&self, e: &Event<'_>, _c: Context<'_, S>) {
                if e.metadata().target() == crate::connect_requests::LOG_TARGET {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let (dedup, state) = DedupLayer::new();
        let printed = Printed::default();
        let sub = tracing_subscriber::registry().with(dedup).with(printed.clone());
        tracing::subscriber::with_default(sub, || {
            for i in 0..20 {
                tracing::info!(target: crate::connect_requests::LOG_TARGET, "connect request ab12cd34 to BobKey: finding_keys, {i} s");
            }
            assert_eq!(state.flush(), 0, "nothing was held back");
        });
        assert_eq!(printed.0.load(Ordering::Relaxed), 20);
    }

    #[test]
    fn a_summary_says_when_the_event_last_happened_not_just_when_it_flushed() {
        // `last_at` is printed to the millisecond; `before` is not, so in the
        // same millisecond it read as later (a CI-only red).
        let before = chrono::Utc::now() - chrono::Duration::milliseconds(1);
        let s = link_storm(20, 2);
        let last = chrono::DateTime::parse_from_rfc3339(&s["last_at"]).expect("rfc3339 last_at");
        assert!(last >= before, "{s:?}");
        assert!(s["message"].contains("last at "), "{}", s["message"]);
    }

    #[test]
    fn distinct_peers_past_the_cap_is_a_floor_and_says_so() {
        let s = link_storm(DISTINCT_CAP + 200, DISTINCT_CAP + 200);
        assert_eq!(s["distinct_peers"], DISTINCT_CAP.to_string());
        assert_eq!(s["distinct_peers_capped"], "true");
        assert!(s["message"].contains("at least"), "{}", s["message"]);
    }

    #[test]
    fn an_event_with_no_peer_field_reports_zero_and_no_note() {
        use tracing_subscriber::prelude::*;
        let (dedup, state) = DedupLayer::new();
        let got = Summaries::default();
        let sub = tracing_subscriber::registry().with(dedup).with(got.clone());
        tracing::subscriber::with_default(sub, || {
            for _ in 0..10 {
                // `peer = None` is not a peer.
                let peer: Option<String> = None;
                tracing::warn!(peer = ?peer, "noisy line");
            }
            state.flush();
        });
        let s = got.0.lock().unwrap()[0].clone();
        assert_eq!(s["distinct_peers"], "0");
        assert!(!s["message"].contains("distinct"), "{}", s["message"]);
    }

    #[test]
    fn suppressed_events_are_counted_cumulatively_by_target_and_level() {
        let s = DedupState::default();
        let target = "dedup_count_probe_target";
        let before = suppressed_snapshot()
            .get(&format!("{target}:WARN"))
            .copied()
            .unwrap_or(0);
        for _ in 0..(BURST + 5) {
            s.admit(target, Level::WARN, "the same storm line", None);
        }
        // Clearing the window must not clear the measurement.
        s.flush();
        let after = suppressed_snapshot()[&format!("{target}:WARN")];
        assert_eq!(after - before, 5, "every suppressed event, and only those");
    }

    /// Counts the events that reach a sink behind the dedup layer.
    struct Counting(Arc<std::sync::atomic::AtomicUsize>);
    impl<S: Subscriber> Layer<S> for Counting {
        fn on_event(&self, _e: &Event<'_>, _c: Context<'_, S>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn printed(emit: impl FnOnce()) -> usize {
        use tracing_subscriber::prelude::*;
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dedup, _state) = DedupLayer::new();
        let sub = tracing_subscriber::registry()
            .with(dedup)
            .with(Counting(Arc::clone(&n)));
        tracing::subscriber::with_default(sub, emit);
        n.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[test]
    fn a_constant_message_with_different_fields_is_not_a_repeat() {
        // The 0.5.223 capped run: `compose phase` printed for 3 of ~24 phases.
        let phases = ["a", "b", "c", "d", "e", "f", "g", "peering"];
        assert_eq!(
            printed(|| {
                for p in phases {
                    tracing::info!(phase = p, rss_kb = 123_456, "a constant message");
                }
            }),
            phases.len(),
            "each named field value is its own event"
        );
        // A count alone still collapses: the storm rule is unchanged.
        assert_eq!(
            printed(|| {
                for i in 0..10 {
                    tracing::warn!(peer = "x", n = 1_000 + i, "a constant message");
                }
            }),
            BURST as usize,
        );
    }

    #[test]
    fn a_diag_field_and_the_bounded_targets_are_never_collapsed() {
        assert_eq!(
            printed(|| {
                for _ in 0..10 {
                    tracing::warn!(diag = "drop", "operands");
                }
            }),
            10,
            "`diag=` as a FIELD — the form the #632 rule names — was invisible to a message-only key"
        );
        assert_eq!(
            printed(|| {
                for _ in 0..10 {
                    tracing::info!(target: "ciris_server::diag", why = "period", "trim");
                }
            }),
            10
        );
    }

    #[test]
    fn normalize_collapses_the_ids_that_made_every_refusal_unique() {
        // The two production lines this layer exists for.
        let a = "attestation 1cde0f70-e75c-41ab-979f-3ee5cf517d26 carries no signed asserted_at \
                 (content_hash=82ca290850de6e1235818af44df347e1f01d58991f112a8447374f13be0d7cea)";
        let b = "attestation 3f9ab122-01de-4c07-8a11-1122334455ff carries no signed asserted_at \
                 (content_hash=d0cb3f58804ef4907969f5a3906561297afa92275850ca152630845548a8e371)";
        assert_eq!(normalize(a), normalize(b));
        assert_ne!(a, b, "the raw lines differ — that is the whole problem");
    }

    #[test]
    fn normalize_keeps_genuinely_different_failures_apart() {
        let refused = normalize("delivered envelope REFUSED kind=Attestation reason=invalid");
        let established = normalize("link established peer=abc");
        assert_ne!(refused, established);
        // Different refusal KINDS must not merge — the kind is the diagnosis.
        assert_ne!(
            normalize("delivered envelope REFUSED kind=Attestation"),
            normalize("delivered envelope REFUSED kind=Key"),
        );
    }

    #[test]
    fn uuid_inner_groups_collapse_too() {
        // Regression: an 8-char floor leaves a uuid's `8-4-4-4-12` middle groups
        // intact, so uuid-bearing lines never merge and the layer no-ops.
        assert_eq!(
            normalize("id 1cde0f70-e75c-41ab-979f-3ee5cf517d26 refused"),
            normalize("id 3f9ab122-01de-4c07-8a11-1122334455ff refused"),
        );
    }

    #[test]
    fn one_hash_column_is_one_bucket_whatever_the_value() {
        // Regression: a 64-char hash of a small number is all digits, of a larger
        // one has letters. Different placeholders ⇒ two keys ⇒ two bursts.
        assert_eq!(
            normalize(&format!("content_hash={:064x}", 1)),
            normalize(&format!("content_hash={:064x}", 4242)),
        );
    }

    #[test]
    fn hex_shaped_english_is_not_an_identifier() {
        // `beef`/`cafe`/`face` are pure hex. Collapsing them would merge unrelated
        // prose, so a short token must ALSO carry a digit to count as an id.
        let n = normalize("the cafe served dead beef to a face");
        assert!(!n.contains("<id>"), "{n}");
    }

    #[test]
    fn prose_and_short_stems_survive_normalization() {
        let n = normalize("refusal=federation_invalid_argument peer=echo-core-jm2jy2-eb3rmqnkln");
        assert!(n.contains("federation_invalid_argument"), "{n}");
        assert!(n.contains("jm2jy2"), "short agent stem must survive: {n}");
        assert!(
            n.contains("<id>"),
            "the occurrence suffix must collapse: {n}"
        );
    }

    #[test]
    fn burst_passes_then_collapses() {
        let s = DedupState::default();
        let msg = "delivered envelope REFUSED content_hash=82ca290850de6e12";
        for i in 1..=BURST {
            assert!(
                s.admit("t", Level::WARN, msg, None),
                "occurrence {i} must print"
            );
        }
        for _ in 0..100 {
            assert!(
                !s.admit("t", Level::WARN, msg, None),
                "repeats must collapse"
            );
        }
    }

    #[test]
    fn a_storm_of_unique_hashes_still_collapses() {
        // The regression that a raw-message dedup would fail: 500 lines, every one
        // textually distinct, all one fact.
        let s = DedupState::default();
        let mut printed = 0;
        for i in 0..500 {
            let msg = format!("attestation refused (content_hash={i:064x})");
            if s.admit("edge", Level::WARN, &msg, None) {
                printed += 1;
            }
        }
        assert_eq!(printed, BURST as usize, "only the burst should print");
    }

    #[test]
    fn distinct_targets_do_not_share_a_bucket() {
        let s = DedupState::default();
        let msg = "same text";
        for _ in 0..(BURST + 5) {
            s.admit("edge", Level::WARN, msg, None);
        }
        assert!(
            s.admit("persist", Level::WARN, msg, None),
            "another target starts its own burst"
        );
    }

    #[test]
    fn the_layers_own_summaries_are_never_collapsed() {
        // Guards the silence failure: if summaries were deduped the layer would
        // stop reporting exactly when a storm made it useful.
        let s = DedupState::default();
        for _ in 0..50 {
            s.admit("x", Level::WARN, "noise", None);
        }
        assert_eq!(s.flush(), 1, "one collapsed event ⇒ one summary");
        assert_eq!(s.flush(), 0, "window cleared");
    }

    #[test]
    fn flush_reports_the_full_count_not_just_the_suppressed_half() {
        let s = DedupState::default();
        for _ in 0..10 {
            s.admit("x", Level::WARN, "noise", None);
        }
        let map = s.0.lock().unwrap();
        let e = map.values().next().unwrap();
        assert_eq!(e.seen, 10);
        assert_eq!(e.suppressed, 10 - BURST);
    }

    #[test]
    fn a_poisoned_map_never_silences_logging() {
        let s = DedupState::default();
        let s2 = s.clone();
        let _ = std::thread::spawn(move || {
            let _g = s2.0.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert!(
            s.admit("t", Level::WARN, "anything", None),
            "fail OPEN — a broken dedup must print, not swallow"
        );
    }

    #[test]
    fn unbounded_cardinality_cannot_grow_the_map_without_limit() {
        let s = DedupState::default();
        for i in 0..(MAX_TRACKED + 500) {
            // `word{i}` normalizes to itself for small i, so each is distinct.
            s.admit(
                "t",
                Level::WARN,
                &format!("distinct message number {i} xyz"),
                None,
            );
        }
        assert!(s.0.lock().unwrap().len() <= MAX_TRACKED);
    }
}

#[cfg(test)]
mod real_log_measurement {
    use super::*;
    use std::collections::HashSet;

    /// Measure the collapse ratio on a real captured node log.
    ///
    /// Skips when `CIRIS_LOG_SAMPLE` is unset so CI stays hermetic; run it against
    /// a captured log to check the normalizer against production text rather than
    /// against fixtures written by the same hand that wrote the rule.
    #[test]
    fn collapse_ratio_on_a_real_log() {
        let Ok(path) = std::env::var("CIRIS_LOG_SAMPLE") else {
            return;
        };
        let text = std::fs::read_to_string(&path).expect("read sample");
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let raw: HashSet<&str> = lines.iter().copied().collect();
        let norm: HashSet<String> = lines.iter().map(|l| normalize(l)).collect();

        let state = DedupState::default();
        let printed = lines
            .iter()
            .filter(|l| state.admit("real", Level::WARN, l, None))
            .count();

        println!(
            "lines={} distinct_raw={} distinct_normalized={} would_print={} reduction={:.1}%",
            lines.len(),
            raw.len(),
            norm.len(),
            printed,
            100.0 - (printed as f64 / lines.len() as f64) * 100.0
        );
        assert!(norm.len() <= raw.len());
    }
}
