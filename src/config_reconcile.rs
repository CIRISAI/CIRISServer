//! The **CEG-driven config reconciler** (Server 0.5 Phase 2) — the controller
//! loop that resolves ciris-server's runtime-tunable knobs from the corpus's
//! signed `config:*` CEG objects and publishes a live [`ResolvedConfig`] snapshot
//! consumers read.
//!
//! ## Architecture rule (mirrors [`crate::replication_reconcile`])
//!
//! **The API never touches the runtime — it writes CEG; the runtime is
//! CEG-driven.** `POST /v1/config` (see [`crate::config_api`]) only ever writes a
//! signed `config:{key}:v1` object to the corpus ([`crate::graph_config::set_config`])
//! and nudges this loop via a [`tokio::sync::Notify`]. The `config:{key}:v1` objects in
//! the corpus ARE the desired runtime configuration; this loop is the single
//! place that re-resolves them and republishes the live snapshot.
//!
//! ## What is hot vs boot-structural
//!
//! Each tick [`resolve`]s every migrated knob (typed read with a baked default
//! fallback) and `watch::Sender::send_replace`s the new [`ResolvedConfig`]:
//!
//!   - **scorer.{cadence_secs,window,sample_gate,target_n_eff,min_feature_dim,n_eff_floor,active_lookback_days}** — fully HOT: the
//!     scorer reads `*rx.borrow()` each cycle, so a `POST /v1/config` retunes the
//!     next scoring pass with no restart.
//!   - **replication.reconcile_secs** — HOT-ish: the replication reconciler reads
//!     the live snapshot to compute its sleep, so a change applies on the next
//!     tick (no restart).
//!   - **retention.{cadence_secs,max_age_days,max_disk_gb,audit_log_max_age_days}**
//!     — fully HOT: [`crate::retention_loop`] reads the live snapshot each pass
//!     and re-arms its timer mid-sleep when the cadence changes, so tightening a
//!     bound on a node that is filling its disk takes effect without a restart
//!     (which is the only moment anyone will ever touch these).
//!   - **transport.{node,store_and_forward}** — BOOT-STRUCTURAL: the Reticulum
//!     transport is built once at boot from the resolved snapshot. Changing these
//!     in CEG takes effect on the next boot (the value now lives in CEG, not env).
//!   - **mode** — BOOT-STRUCTURAL (informational posture; resolved at boot).
//!
//! The loop is robust: a corpus read error logs + skips the tick and never panics
//! the controller (the consumers keep the last good snapshot).
//!
//! ## Cadence
//!
//! The config reconciler ticks on its OWN fixed cadence
//! ([`CONFIG_RECONCILE_SECS`]) rather than `replication.reconcile_secs` — config
//! resolution is cheap and decoupled from the replication topology cadence — plus
//! the `Notify` nudge for prompt convergence after a write.

use std::sync::Arc;
use std::time::Duration;

use crate::gone::persist::prelude::Engine;
use tokio::sync::{watch, Notify};

use crate::graph_config;

// ── Baked default constants (the value when the config:* key is absent) ────────

/// Default for `transport.node` — a public fabric node binding `0.0.0.0:4242`
/// SHOULD relay (it IS the NAT-traversal infra). Was `CIRIS_SERVER_TRANSPORT_NODE`.
pub const DEFAULT_TRANSPORT_NODE: bool = true;
/// Default for `transport.store_and_forward` — hold mail for asleep edges. Was
/// `CIRIS_SERVER_STORE_AND_FORWARD`.
pub const DEFAULT_STORE_AND_FORWARD: bool = true;
/// Default for `scorer.cadence_secs` — hourly (the score→emit pass is negligible
/// load, short enough that a fresh corpus produces a capacity row promptly).
/// How often the capacity scorer sweeps the corpus.
///
/// **60s, not the previous 3600.** The old value carried a rationale that
/// contradicted itself — "short enough that a fresh corpus produces a capacity
/// row promptly" — while making a first-run agent wait up to an hour to see any
/// score at all. That is not a happy path; it is a happy path with an hour-long
/// hole in the middle, and it made every trace-delivery investigation slower
/// because "no score yet" and "no score ever" looked identical for 60 minutes.
///
/// A pass is cheap and BOUNDED regardless of corpus size: one `LIMIT
/// scorer_window` (500) paged read, grouped by `trace_id`, with feature
/// extraction over those rows only. It does not walk the corpus. So the cadence
/// was never the thing protecting load — `scorer_window` is.
///
/// Noise is prevented by the SAMPLE GATE, not by the clock: below
/// `scorer_sample_gate` (20) surviving rows the scorer emits NOTHING
/// (Indeterminate, CIRISServer#757), so sweeping more often cannot manufacture
/// signal from a thin corpus. It only shortens the wait once a corpus is
/// genuinely scoreable.
pub const DEFAULT_SCORER_CADENCE_SECS: u64 = 60;
/// Default for `scorer.window` — the measure_n_eff.py default window cap.
pub const DEFAULT_SCORER_WINDOW: i64 = 500;
/// Default for `scorer.sample_gate` — measure_n_eff.py refuses fewer than 20
/// ROWS. A row count, compared against the surviving feature rows, never
/// against `n_eff` (CIRISServer#757: it was compared against an effective rank
/// bounded by 11, so every score ever issued was 0.0). RATCHET's measured knee
/// on the 6,465 production rows is also N≈20.
pub const DEFAULT_SCORER_SAMPLE_GATE: u32 = 20;
/// Default for `scorer.target_n_eff` — the `n_eff_pr` at which capacity
/// saturates at 1.0. RATCHET's value (CIRISServer#757,
/// `RATCHET/experiments/capacity_rows/proposed_values.json`): the p95 of the
/// plateau at the 20-row gate, 4.48, 95% CI [3.78, 5.10], n=56. The withdrawn
/// 8.0 sat above every observation (max 5.31). Estimated mostly on
/// unclaimed-bootstrap subjects and on windows that included mock-LLM traces
/// (CIRISPersist#1040); recalibrate after the purge.
pub const DEFAULT_SCORER_TARGET_N_EFF: f64 = 4.5;
/// Default for `scorer.min_feature_dim` — the fewest features a window must
/// cover to be scored. `n_eff_pr` is bounded by `feature_dim`, so a window
/// covering 2 features has a rank ceiling of 2 by construction (Spearman
/// `n_eff_pr` vs `feature_dim` = 0.74 at N≥20). Below it: Indeterminate.
pub const DEFAULT_SCORER_MIN_FEATURE_DIM: u32 = 4;
/// Default for `scorer.n_eff_floor` — the rank floor the band starts from.
/// Rank 1 is one direction of variance: no independent constraint at all, so
/// `n_eff_pr <= 1.0` scores 0.0 and the band runs linearly from the floor to
/// `target_n_eff`.
pub const DEFAULT_SCORER_N_EFF_FLOOR: f64 = 1.0;
/// Default for `scorer.active_lookback_days` — an agent is ACTIVE, and scored,
/// when it has a trace admitted within this many days. Each active agent is
/// then read on its OWN window of the latest `scorer.window` rows
/// (CIRISServer#758: one shared 500-row page gave each agent only its share,
/// so nobody could reach the row gate once ~25 agents were live). On the
/// canonical, 30 days = 122 agents, 7 days = 56; a per-agent read is ~20 ms.
pub const DEFAULT_SCORER_ACTIVE_LOOKBACK_DAYS: i64 = 30;
/// Default for `replication.reconcile_secs`. Was
/// `CIRIS_SERVER_REPLICATION_RECONCILE_SECS`.
pub const DEFAULT_REPLICATION_RECONCILE_SECS: u64 = 30;

// ── Retention / eviction (CIRISServer#348) ────────────────────────────────────

/// Default for `retention.cadence_secs` — how often the retention loop enforces
/// the policy. HOURLY.
///
/// Eviction is a COARSE clock. Its finest configurable bound is a day
/// (`retention.max_age_days`), so anything faster than hourly is re-asking a
/// question whose answer cannot have changed, against a table scan. And unlike
/// the scorer there is no detection latency to buy: nobody is waiting to see an
/// eviction happen.
pub const DEFAULT_RETENTION_CADENCE_SECS: u64 = 3600;

/// Default for `retention.max_age_days` — the global trace age cap. **90 days.**
///
/// lens-core's own [`RetentionPolicy::default`](ciris_lens_core::RetentionPolicy)
/// is all-`None`, i.e. keep everything forever, and that is the right default for
/// a LIBRARY: it cannot know whether its embedder is a sovereign archive or a Pi.
/// A NODE can. A node with no time bound grows monotonically until the disk fills
/// — measured on the production canonical at 9,811 rows of a single dimension —
/// and the failure mode of an unbounded store is not a slow query, it is a node
/// that stops.
///
/// 90 days is deliberately far wider than any consumer of this data needs: the
/// scorer reads a `scorer.window` (500) row page and never looks at age, and a
/// capacity assertion is valid for 7 days. The bound is here to stop pathological
/// growth, NOT to express a privacy posture — an operator wanting a privacy
/// posture sets a much shorter one, and one wanting a sovereign archive sets
/// `retention.max_age_days = 0` (see [`ResolvedConfig::retention_max_age_days`]).
pub const DEFAULT_RETENTION_MAX_AGE_DAYS: u32 = 90;

/// Default for `retention.max_disk_gb` — **0, meaning no cap of the node's own**.
///
/// The cap counts everything the node keeps on disk: the database, its
/// write-ahead log, logs, backups and temporary files
/// ([`crate::disk_watch`], CIRISServer#1025). At the cap the node refuses
/// files and says so; nothing stored is deleted to get under it. In 0.5 it
/// counted the database's pages only and evicted traces, which could never
/// clear it: SQLite keeps freed pages. With no cap, the free disk decides.
pub const DEFAULT_RETENTION_MAX_DISK_GB: u64 = 0;

/// Default for `retention.audit_log_max_age_days` — **0, meaning never** (opt-in).
///
/// The audit hash chain MUST stay unbroken, so eviction there is "archive +
/// truncate", never delete — and lens-core's executor cannot yet run the archive
/// (its `cirisaudit` passthrough is off). Baking a default would plan an action
/// on every pass that the executor then declines to perform, which is a standing
/// lie in the log.
pub const DEFAULT_RETENTION_AUDIT_LOG_MAX_AGE_DAYS: u32 = 0;
/// Default for `mode`. Was `CIRIS_SERVER_MODE` / `AGENT_MODE`. CIRISServer is a
/// server: installing the server means a server.
pub const DEFAULT_MODE: &str = "server";

/// Default for `net.listen_addr` — the Reticulum node port. Was
/// `CIRIS_SERVER_LISTEN_ADDR`. Boot-structural (binds the edge).
pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:4242";

// NOTE (0.5.81): the hardcoded `CANONICAL_BOOTSTRAP_PEERS` const is RETIRED. A
// fresh node no longer learns the mesh entry addresses from a compiled-in list —
// it reads them from the BAKED canonical servers' **signed envelope transport
// hints** (CIRISPersist#381): each canonical `KeyRecord` carries its `ip` transport
// hint inside the same accord-scrubbed `registration_envelope` that establishes its
// trust, so who + where arrive together, self-describing, with no invented IP in
// the binary. `compose::canonical_bootstrap_addrs` unions those into the dial set at
// boot; `net.bootstrap_peers` config stays as an optional break-glass override
// (empty default). See `net.bootstrap_peers` in `config.rs`.

/// The config reconciler's own tick cadence (seconds). Config resolution is cheap
/// and decoupled from the replication topology cadence, so it runs on a fixed
/// short period plus the `Notify` nudge.
const CONFIG_RECONCILE_SECS: u64 = 30;

// ── The migrated config keys (config:* dimension keys) ─────────────────────────

/// `transport.node` — Reticulum transport-node (packet forwarding) toggle.
pub const KEY_TRANSPORT_NODE: &str = "transport.node";
/// `transport.store_and_forward` — store-and-forward propagation toggle.
pub const KEY_STORE_AND_FORWARD: &str = "transport.store_and_forward";
/// `transport.port_mapping` — the owner's answer to "open a port on my
/// router" (PCP, NAT-PMP or UPnP-IGD, edge/leviculum). Unset: never asked;
/// then it is on for a server install and off everywhere else
/// ([`crate::self_network::mapping_on`]). Read at mesh start, and an answer
/// given later acts at once (0.7.7).
pub const KEY_PORT_MAPPING: &str = "transport.port_mapping";
/// `scorer.cadence_secs` — how often the capacity scorer runs.
pub const KEY_SCORER_CADENCE_SECS: &str = "scorer.cadence_secs";
/// `scorer.window` — max trace summaries pulled per agent per pass.
pub const KEY_SCORER_WINDOW: &str = "scorer.window";
/// `scorer.sample_gate` — LC-AV-18 sample-size gate.
pub const KEY_SCORER_SAMPLE_GATE: &str = "scorer.sample_gate";
/// `scorer.target_n_eff` — N_eff saturation point (capacity 1.0).
pub const KEY_SCORER_TARGET_N_EFF: &str = "scorer.target_n_eff";
/// `scorer.min_feature_dim` — fewest features a scored window must cover.
pub const KEY_SCORER_MIN_FEATURE_DIM: &str = "scorer.min_feature_dim";
/// `scorer.n_eff_floor` — the rank floor the capacity band starts from.
pub const KEY_SCORER_N_EFF_FLOOR: &str = "scorer.n_eff_floor";
/// `scorer.active_lookback_days` — an agent with a trace this recent is scored.
pub const KEY_SCORER_ACTIVE_LOOKBACK_DAYS: &str = "scorer.active_lookback_days";
/// `scorer.crc_v1e_window_secs` — the length of the crc-v1e evidence window,
/// in seconds. Absent or 0: no length is set and the schema-4 window is not
/// computed. No length is pre-registered under crc-v1e (spec rule 14), so any
/// value set here is the composer's own and is carried on each row as
/// `window_from` / `window_to`.
pub const KEY_SCORER_CRC_V1E_WINDOW_SECS: &str = "scorer.crc_v1e_window_secs";
/// `replication.reconcile_secs` — the replication reconciler cadence.
pub const KEY_REPLICATION_RECONCILE_SECS: &str = "replication.reconcile_secs";
/// `retention.cadence_secs` — how often the retention/eviction loop runs.
pub const KEY_RETENTION_CADENCE_SECS: &str = "retention.cadence_secs";
/// `retention.max_age_days` — global trace age cap (`0` = keep forever).
pub const KEY_RETENTION_MAX_AGE_DAYS: &str = "retention.max_age_days";
/// `retention.max_disk_gb` — soft disk cap (`0` = no disk-pressure eviction).
pub const KEY_RETENTION_MAX_DISK_GB: &str = "retention.max_disk_gb";
/// `retention.audit_log_max_age_days` — audit archival cap (`0` = never).
pub const KEY_RETENTION_AUDIT_LOG_MAX_AGE_DAYS: &str = "retention.audit_log_max_age_days";
/// `mode` — the node transport posture (client/proxy/server).
pub const KEY_MODE: &str = "mode";
/// `net.listen_addr` — the Reticulum node listen address (boot-structural).
pub const KEY_LISTEN_ADDR: &str = "net.listen_addr";
/// `net.bootstrap_peers` — Reticulum mesh entry addresses (boot-structural, list).
pub const KEY_BOOTSTRAP_PEERS: &str = "net.bootstrap_peers";
/// `net.listen_ws` — addresses the Reticulum node listens on for WebSocket
/// links (boot-structural, list; 0.7.7). Never set: a server install listens
/// beside its TCP port and nothing else does
/// ([`crate::config::ws_listen`]). Set to an empty list: nothing listens.
pub const KEY_LISTEN_WS: &str = "net.listen_ws";
/// `net.bootstrap_ws` — `ws://` and `wss://` URLs the node dials beside its
/// TCP bootstrap peers (boot-structural, list; 0.7.7). Empty by default.
pub const KEY_BOOTSTRAP_WS: &str = "net.bootstrap_ws";
/// `federation.canonical_read_urls` (read at call time, string list). Where the
/// producer's delivery receipt asks each canonical for what it holds
/// ([`crate::trace_receipt`]). Unset, the URL is DERIVED from the baked
/// record's `ip` hint (host kept, port → the read API's 4243) and the receipt
/// says so; set it when the canonical's read API is not on that host:port.
pub const KEY_CANONICAL_READ_URLS: &str = "federation.canonical_read_urls";
/// `net.announce_ownership` — the "announce yourself to the federation" opt-in
/// (boot-structural). DEFAULT FALSE: a fresh / self-scoped node does NOT advertise
/// its federation IDENTITY on the Reticulum announce (CIRISServer#125). When the
/// owner promotes (POST /v1/federation/announce), the promote sets this `true`; on
/// the next boot the node wires its federation signer into the announce so its
/// announce carries the AV-42 authenticated identity attestation (peers can root
/// `key_id → destination`). When false the transport still brings up + announces
/// its raw destination hash, but with NO identity attestation → rooting peers drop
/// it (fail-honest) → the node is not federation-identity-discoverable.
pub const KEY_ANNOUNCE_OWNERSHIP: &str = "net.announce_ownership";
/// `net.radio.*` — serial LoRa/RNode radio transport (boot-structural; desktop-only).
pub const KEY_RADIO_ENABLED: &str = "net.radio.enabled";
pub const KEY_RADIO_SERIAL_PORT: &str = "net.radio.serial_port";
pub const KEY_RADIO_FREQUENCY: &str = "net.radio.frequency_hz";
pub const KEY_RADIO_BANDWIDTH: &str = "net.radio.bandwidth_hz";
pub const KEY_RADIO_SF: &str = "net.radio.spreading_factor";
pub const KEY_RADIO_CR: &str = "net.radio.coding_rate";
pub const KEY_RADIO_TXPOWER: &str = "net.radio.tx_power_dbm";
/// Baked LoRa defaults (915 MHz ISM / SF7 / CR4-5 / 17 dBm) — overridden by the
/// `net.radio.*` config:* objects the Transport card writes.
const DEFAULT_RADIO_FREQUENCY_HZ: u32 = 915_000_000;
const DEFAULT_RADIO_BANDWIDTH_HZ: u32 = 125_000;
const DEFAULT_RADIO_SF: u8 = 7;
const DEFAULT_RADIO_CR: u8 = 5;
const DEFAULT_RADIO_TX_POWER_DBM: u8 = 17;
/// `node.alias` — the human-readable alias the node suggests for itself.
pub const KEY_NODE_ALIAS: &str = "node.alias";
/// `auth.admin_key_ids` — admin-eligible federation `key_id`s (auto-mint gate, list).
pub const KEY_ADMIN_KEY_IDS: &str = "auth.admin_key_ids";
/// `auth.oauth_callback_base_url` — the OAuth front-door callback base URL.
pub const KEY_OAUTH_CALLBACK_BASE_URL: &str = "auth.oauth_callback_base_url";

/// The resolved, runtime-tunable configuration — the migrated knobs, read at boot
/// for the initial snapshot AND on every reconcile tick. [`Default`] is the baked
/// defaults (the value when no `config:*` row is present).
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedConfig {
    /// `transport.node` (boot-structural). Reticulum transport-node forwarding.
    pub transport_node: bool,
    /// `transport.store_and_forward` (boot-structural). Mail held for asleep edges.
    pub store_and_forward: bool,
    /// `transport.port_mapping` (read at mesh start). `None`: the owner was
    /// never asked; the mesh maps nothing.
    pub port_mapping: Option<bool>,
    /// `scorer.cadence_secs` (HOT). How often the capacity scorer runs.
    pub scorer_cadence_secs: u64,
    /// `scorer.window` (HOT). Max trace summaries per agent per pass.
    pub scorer_window: i64,
    /// `scorer.sample_gate` (HOT). LC-AV-18 sample-size gate.
    pub scorer_sample_gate: u32,
    /// `scorer.target_n_eff` (HOT). N_eff saturation point.
    pub scorer_target_n_eff: f64,
    /// `scorer.min_feature_dim` (HOT). Fewest features a scored window covers.
    pub scorer_min_feature_dim: u32,
    /// `scorer.n_eff_floor` (HOT). The rank floor the band starts from.
    pub scorer_n_eff_floor: f64,
    /// `scorer.active_lookback_days` (HOT). Who counts as active this pass.
    pub scorer_active_lookback_days: i64,
    /// `scorer.crc_v1e_window_secs` (HOT). `None`: no window length is set.
    pub scorer_crc_v1e_window_secs: Option<u64>,
    /// `replication.reconcile_secs` (HOT-ish — applies next reconcile tick).
    pub replication_reconcile_secs: u64,
    /// `retention.cadence_secs` (HOT). How often the retention loop enforces the
    /// policy; the loop re-arms its timer when this changes.
    pub retention_cadence_secs: u64,
    /// `retention.max_age_days` (HOT). Global trace age cap.
    ///
    /// **`0` means "no time bound"** — the encoding, not a sentinel picked for
    /// convenience. The config store's numeric shape is `i64`; there is no way to
    /// write `null` through it, so "keep forever" needs a value. Zero is the only
    /// one that cannot also be a legitimate cap (a 0-day cap would delete every
    /// trace the instant it lands, which no operator means). It is projected to
    /// `RetentionPolicy::max_age_days = None`.
    pub retention_max_age_days: u32,
    /// `retention.max_disk_gb` (HOT). Soft disk cap; `0` = no disk-pressure
    /// eviction (same zero-means-unbounded encoding as above).
    pub retention_max_disk_gb: u64,
    /// `retention.audit_log_max_age_days` (HOT). Audit archival cap; `0` = never.
    pub retention_audit_log_max_age_days: u32,
    /// `mode` (boot-structural). The node transport posture string.
    pub mode: String,
    /// `net.listen_addr` (boot-structural). The Reticulum node listen address
    /// (the raw `host:port` string; parsed at the build site, baked default on a
    /// malformed value).
    pub listen_addr: String,
    /// `net.bootstrap_peers` (boot-structural). Reticulum mesh entry `host:port`
    /// strings; parsed to `SocketAddr` at the build site (invalid entries skipped
    /// + warned).
    pub bootstrap_peers: Vec<String>,
    /// `net.listen_ws` (boot-structural). `host:port` strings for WebSocket
    /// links, for a client that has no TCP (a browser). The listener speaks
    /// plain `ws://`; for `wss://` a proxy with a certificate stands in front
    /// and this stays on loopback. `None`: never set.
    pub listen_ws: Option<Vec<String>>,
    /// `net.bootstrap_ws` (boot-structural). `ws://` or `wss://` URLs to dial.
    pub bootstrap_ws: Vec<String>,
    /// `net.announce_ownership` (boot-structural). The "announce yourself to the
    /// federation" opt-in (CIRISServer#125). DEFAULT FALSE — a self-scoped node
    /// does not advertise its federation identity. When true, the build site wires
    /// the federation signer into the Reticulum announce attestation (AV-42).
    pub announce_ownership: bool,
    /// `node.alias` (boot-structural). The human-readable alias the node suggests
    /// for itself in its NodeCode (empty = none).
    pub node_alias: String,
    /// `auth.admin_key_ids` (boot-structural). Admin-eligible federation `key_id`s
    /// (the auto-mint eligibility allowlist).
    pub admin_key_ids: Vec<String>,
    /// `auth.oauth_callback_base_url` (boot-structural). The OAuth front-door
    /// callback base URL (empty = the baked localhost default at the build site).
    pub oauth_callback_base_url: String,
    /// `net.radio.enabled` (boot-structural). Attach a serial LoRa/RNode radio
    /// transport to the Edge (desktop nodes only; the android/ios wheels can't
    /// open a serial port, so the attach is cfg-gated off at the build site).
    pub radio_enabled: bool,
    /// `net.radio.serial_port` — the RNode serial device (e.g. `/dev/ttyUSB0`,
    /// `/dev/tty.usbserial-XXXX`, `COM3`). Empty ⇒ no radio attached.
    pub radio_serial_port: String,
    /// `net.radio.frequency_hz` — LoRa centre frequency in Hz.
    pub radio_frequency_hz: u32,
    /// `net.radio.bandwidth_hz` — LoRa bandwidth in Hz.
    pub radio_bandwidth_hz: u32,
    /// `net.radio.spreading_factor` — LoRa SF (7–12).
    pub radio_spreading_factor: u8,
    /// `net.radio.coding_rate` — LoRa CR denominator (5–8).
    pub radio_coding_rate: u8,
    /// `net.radio.tx_power_dbm` — LoRa TX power in dBm.
    pub radio_tx_power_dbm: u8,
}

impl Default for ResolvedConfig {
    fn default() -> Self {
        ResolvedConfig {
            transport_node: DEFAULT_TRANSPORT_NODE,
            store_and_forward: DEFAULT_STORE_AND_FORWARD,
            port_mapping: None,
            scorer_cadence_secs: DEFAULT_SCORER_CADENCE_SECS,
            scorer_window: DEFAULT_SCORER_WINDOW,
            scorer_sample_gate: DEFAULT_SCORER_SAMPLE_GATE,
            scorer_target_n_eff: DEFAULT_SCORER_TARGET_N_EFF,
            scorer_min_feature_dim: DEFAULT_SCORER_MIN_FEATURE_DIM,
            scorer_n_eff_floor: DEFAULT_SCORER_N_EFF_FLOOR,
            scorer_active_lookback_days: DEFAULT_SCORER_ACTIVE_LOOKBACK_DAYS,
            scorer_crc_v1e_window_secs: None,
            replication_reconcile_secs: DEFAULT_REPLICATION_RECONCILE_SECS,
            retention_cadence_secs: DEFAULT_RETENTION_CADENCE_SECS,
            retention_max_age_days: DEFAULT_RETENTION_MAX_AGE_DAYS,
            retention_max_disk_gb: DEFAULT_RETENTION_MAX_DISK_GB,
            retention_audit_log_max_age_days: DEFAULT_RETENTION_AUDIT_LOG_MAX_AGE_DAYS,
            mode: DEFAULT_MODE.to_owned(),
            listen_addr: DEFAULT_LISTEN_ADDR.to_owned(),
            // No baked default — reachability is sourced from the baked canonical
            // records' envelope transport hints (CIRISPersist#381) + optional
            // `net.bootstrap_peers` override. The retired const shipped no IPs anyway.
            bootstrap_peers: Vec::new(),
            listen_ws: None,
            bootstrap_ws: Vec::new(),
            announce_ownership: false,
            node_alias: String::new(),
            admin_key_ids: Vec::new(),
            oauth_callback_base_url: String::new(),
            radio_enabled: false,
            radio_serial_port: String::new(),
            radio_frequency_hz: DEFAULT_RADIO_FREQUENCY_HZ,
            radio_bandwidth_hz: DEFAULT_RADIO_BANDWIDTH_HZ,
            radio_spreading_factor: DEFAULT_RADIO_SF,
            radio_coding_rate: DEFAULT_RADIO_CR,
            radio_tx_power_dbm: DEFAULT_RADIO_TX_POWER_DBM,
        }
    }
}

impl ResolvedConfig {
    /// The replication reconciler's cadence as a [`Duration`], with a `0`/absurd
    /// value clamped to the default (a zero-period interval would busy-spin).
    pub fn replication_reconcile_interval(&self) -> Duration {
        let secs = if self.replication_reconcile_secs == 0 {
            DEFAULT_REPLICATION_RECONCILE_SECS
        } else {
            self.replication_reconcile_secs
        };
        Duration::from_secs(secs)
    }

    /// The scorer cadence as a [`Duration`], with `0` clamped to the default.
    pub fn scorer_cadence(&self) -> Duration {
        let secs = if self.scorer_cadence_secs == 0 {
            DEFAULT_SCORER_CADENCE_SECS
        } else {
            self.scorer_cadence_secs
        };
        Duration::from_secs(secs)
    }

    /// The retention loop's cadence as a [`Duration`], with `0` clamped to the
    /// default (a zero-period interval would busy-spin).
    ///
    /// Note that `0` means the OPPOSITE thing here than it does for the age /
    /// disk BOUNDS: an unbounded cadence is not a coherent request, so zero can
    /// only be a mistake and falls back; an unbounded age cap IS coherent, so
    /// zero is honoured there. Same literal, two different questions — which is
    /// exactly why each one is decoded in its own named accessor rather than by
    /// a shared "0 means off" helper.
    pub fn retention_cadence(&self) -> Duration {
        let secs = if self.retention_cadence_secs == 0 {
            DEFAULT_RETENTION_CADENCE_SECS
        } else {
            self.retention_cadence_secs
        };
        Duration::from_secs(secs)
    }
}

/// Read each migrated `config:*` key via the [`crate::graph_config`] typed
/// accessors and fall back to the baked default per key. **Pure read** (no loop),
/// so it is used both for the boot snapshot and each reconcile tick — and is
/// directly testable.
///
/// A read error on any single key falls back to that key's default (a malformed /
/// missing row must never wedge resolution); the overall call returns a complete
/// [`ResolvedConfig`].
pub async fn resolve(engine: &Arc<Engine>) -> ResolvedConfig {
    let d = ResolvedConfig::default();
    // ONE scan for the whole struct (CIRISServer#557). Twelve per-key getters
    // used to be twelve scans of everything this node ever authored, every
    // tick; a read error falls back to every default, as each key did alone.
    let snap = match graph_config::snapshot(engine).await {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(error = %e, "config resolve: snapshot failed — baked defaults this tick");
            None
        }
    };
    let snap = snap.as_deref();

    let transport_node = snap
        .and_then(|s| s.bool(KEY_TRANSPORT_NODE))
        .unwrap_or(d.transport_node);
    let store_and_forward = snap
        .and_then(|s| s.bool(KEY_STORE_AND_FORWARD))
        .unwrap_or(d.store_and_forward);
    let port_mapping = snap.and_then(|s| s.bool(KEY_PORT_MAPPING)).or(d.port_mapping);
    let scorer_cadence_secs = snap
        .and_then(|s| s.i64(KEY_SCORER_CADENCE_SECS))
        .filter(|s| *s > 0)
        .map(|s| s as u64)
        .unwrap_or(d.scorer_cadence_secs);
    let scorer_window = snap
        .and_then(|s| s.i64(KEY_SCORER_WINDOW))
        .filter(|w| (1..=10_000).contains(w))
        .unwrap_or(d.scorer_window);
    let scorer_sample_gate = snap
        .and_then(|s| s.i64(KEY_SCORER_SAMPLE_GATE))
        .filter(|g| (0..=u32::MAX as i64).contains(g))
        .map(|g| g as u32)
        .unwrap_or(d.scorer_sample_gate);
    let scorer_target_n_eff = snap
        .and_then(|s| s.f64(KEY_SCORER_TARGET_N_EFF))
        .filter(|t| t.is_finite() && *t > 0.0)
        .unwrap_or(d.scorer_target_n_eff);
    // Bounded by the feature matrix's width: a minimum above FEATURE_DIM (11)
    // is a configuration under which no window can ever be scored (Codex on
    // #758), so it falls back rather than silencing the scorer for good.
    let scorer_min_feature_dim = snap
        .and_then(|s| s.i64(KEY_SCORER_MIN_FEATURE_DIM))
        .filter(|g| (1..=11_i64).contains(g))
        .map(|g| g as u32)
        .unwrap_or(d.scorer_min_feature_dim);
    let scorer_n_eff_floor = snap
        .and_then(|s| s.f64(KEY_SCORER_N_EFF_FLOOR))
        .filter(|f| f.is_finite() && *f >= 0.0)
        .unwrap_or(d.scorer_n_eff_floor);
    let scorer_active_lookback_days = snap
        .and_then(|s| s.i64(KEY_SCORER_ACTIVE_LOOKBACK_DAYS))
        .filter(|d| (1..=3_650).contains(d))
        .unwrap_or(d.scorer_active_lookback_days);
    // One minute to ten years; anything else reads as not set.
    let scorer_crc_v1e_window_secs = snap
        .and_then(|s| s.i64(KEY_SCORER_CRC_V1E_WINDOW_SECS))
        .filter(|v| (60..=315_360_000).contains(v))
        .and_then(|v| u64::try_from(v).ok());
    // A band needs width: a target at or below the floor would divide by zero
    // or invert the band. Fall back to BOTH defaults rather than mixing an
    // operator's value with a default it was not chosen against.
    let (scorer_n_eff_floor, scorer_target_n_eff) = if scorer_target_n_eff > scorer_n_eff_floor {
        (scorer_n_eff_floor, scorer_target_n_eff)
    } else {
        (d.scorer_n_eff_floor, d.scorer_target_n_eff)
    };
    let replication_reconcile_secs = snap
        .and_then(|s| s.i64(KEY_REPLICATION_RECONCILE_SECS))
        .filter(|s| *s > 0)
        .map(|s| s as u64)
        .unwrap_or(d.replication_reconcile_secs);
    let retention_cadence_secs = snap
        .and_then(|s| s.i64(KEY_RETENTION_CADENCE_SECS))
        .filter(|s| *s > 0)
        .map(|s| s as u64)
        .unwrap_or(d.retention_cadence_secs);
    // The retention BOUNDS accept `0` (= unbounded) — so the filter is `>= 0`,
    // not `> 0`. Using the cadence's `> 0` filter here would silently fall back
    // to the 90-day default on the one write an operator makes to turn eviction
    // OFF, and their sovereign archive would quietly start deleting.
    let retention_max_age_days = snap
        .and_then(|s| s.i64(KEY_RETENTION_MAX_AGE_DAYS))
        .filter(|days| (0..=u32::MAX as i64).contains(days))
        .map(|days| days as u32)
        .unwrap_or(d.retention_max_age_days);
    let retention_max_disk_gb = snap
        .and_then(|s| s.i64(KEY_RETENTION_MAX_DISK_GB))
        .filter(|g| *g >= 0)
        .map(|g| g as u64)
        .unwrap_or(d.retention_max_disk_gb);
    let retention_audit_log_max_age_days = snap
        .and_then(|s| s.i64(KEY_RETENTION_AUDIT_LOG_MAX_AGE_DAYS))
        .filter(|days| (0..=u32::MAX as i64).contains(days))
        .map(|days| days as u32)
        .unwrap_or(d.retention_audit_log_max_age_days);
    let mode = snap
        .and_then(|s| s.str(KEY_MODE))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(d.mode);
    let listen_addr = snap
        .and_then(|s| s.str(KEY_LISTEN_ADDR))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(d.listen_addr);
    let bootstrap_peers = graph_config::get_str_list(engine, KEY_BOOTSTRAP_PEERS)
        .await
        .ok()
        .flatten()
        .unwrap_or(d.bootstrap_peers);
    let listen_ws = graph_config::get_str_list(engine, KEY_LISTEN_WS).await.ok().flatten().or(d.listen_ws);
    let bootstrap_ws =
        graph_config::get_str_list(engine, KEY_BOOTSTRAP_WS).await.ok().flatten().unwrap_or(d.bootstrap_ws);
    let announce_ownership = snap
        .and_then(|s| s.bool(KEY_ANNOUNCE_OWNERSHIP))
        .unwrap_or(d.announce_ownership);
    // `node.alias` defaults to empty (the build site falls back to key_id).
    let node_alias = snap
        .and_then(|s| s.str(KEY_NODE_ALIAS))
        .unwrap_or(d.node_alias);
    let admin_key_ids = graph_config::get_str_list(engine, KEY_ADMIN_KEY_IDS)
        .await
        .ok()
        .flatten()
        .unwrap_or(d.admin_key_ids);
    let oauth_callback_base_url = snap
        .and_then(|s| s.str(KEY_OAUTH_CALLBACK_BASE_URL))
        .unwrap_or(d.oauth_callback_base_url);
    // net.radio.* — serial LoRa/RNode radio transport (boot-structural; the build
    // site attaches it on desktop only). Integers come in via get_i64 (the config
    // store's numeric shape) and are range-clamped into u32/u8.
    let radio_enabled = snap
        .and_then(|s| s.bool(KEY_RADIO_ENABLED))
        .unwrap_or(d.radio_enabled);
    let radio_serial_port = snap
        .and_then(|s| s.str(KEY_RADIO_SERIAL_PORT))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(d.radio_serial_port);
    let radio_u32 = |v: Option<i64>, dflt: u32| -> u32 {
        v.filter(|n| *n > 0).map(|n| n as u32).unwrap_or(dflt)
    };
    let radio_u8 = |v: Option<i64>, dflt: u8| -> u8 {
        v.filter(|n| *n > 0 && *n <= 255)
            .map(|n| n as u8)
            .unwrap_or(dflt)
    };
    let radio_frequency_hz = radio_u32(
        snap.and_then(|s| s.i64(KEY_RADIO_FREQUENCY)),
        d.radio_frequency_hz,
    );
    let radio_bandwidth_hz = radio_u32(
        snap.and_then(|s| s.i64(KEY_RADIO_BANDWIDTH)),
        d.radio_bandwidth_hz,
    );
    let radio_spreading_factor = radio_u8(
        snap.and_then(|s| s.i64(KEY_RADIO_SF)),
        d.radio_spreading_factor,
    );
    let radio_coding_rate = radio_u8(snap.and_then(|s| s.i64(KEY_RADIO_CR)), d.radio_coding_rate);
    let radio_tx_power_dbm = radio_u8(
        snap.and_then(|s| s.i64(KEY_RADIO_TXPOWER)),
        d.radio_tx_power_dbm,
    );

    ResolvedConfig {
        transport_node,
        store_and_forward,
        port_mapping,
        scorer_cadence_secs,
        scorer_window,
        scorer_sample_gate,
        scorer_target_n_eff,
        scorer_min_feature_dim,
        scorer_n_eff_floor,
        scorer_active_lookback_days,
        scorer_crc_v1e_window_secs,
        replication_reconcile_secs,
        retention_cadence_secs,
        retention_max_age_days,
        retention_max_disk_gb,
        retention_audit_log_max_age_days,
        mode,
        listen_addr,
        bootstrap_peers,
        listen_ws,
        bootstrap_ws,
        announce_ownership,
        radio_enabled,
        radio_serial_port,
        radio_frequency_hz,
        radio_bandwidth_hz,
        radio_spreading_factor,
        radio_coding_rate,
        radio_tx_power_dbm,
        node_alias,
        admin_key_ids,
        oauth_callback_base_url,
    }
}

/// Spawn the config reconcile controller loop. Returns the task handle (held by
/// the caller for the node's lifetime). The loop ticks on the fixed
/// [`CONFIG_RECONCILE_SECS`] cadence, on an explicit `notify` nudge (the config
/// API fires this after writing CEG so the live snapshot converges promptly), and
/// exits when `shutdown` flips to `true`.
///
/// Each tick re-[`resolve`]s and `send_replace`s the new [`ResolvedConfig`] onto
/// `tx`; consumers holding a `watch::Receiver` see the update (the scorer reads it
/// HOT per cycle). A change is logged at info.
pub fn spawn(
    engine: Arc<Engine>,
    tx: watch::Sender<ResolvedConfig>,
    notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("config_reconcile", async move {
        // Phased, not bare `interval`: this loop and the replication reconciler
        // both run at 30 s, so on a plain interval every tick of one landed on a
        // tick of the other — and a collision is the node's own read API
        // stalling, because each tick's reads run inline-sync on the
        // request-serving runtime behind one connection mutex (CIRISServer#575
        // measured `GET /v1/identity` p50 1.1 ms → 780 ms on 6.9% of wall time).
        // `Cadence` keeps the average period and skips missed deadlines exactly
        // as `MissedTickBehavior::Skip` did.
        let mut cadence = crate::loop_cadence::Cadence::new(
            "config_reconcile",
            Duration::from_secs(CONFIG_RECONCILE_SECS),
        );
        let period = cadence.period();
        tracing::info!(
            period_secs = period.as_secs(),
            phase_secs = cadence.phase().as_secs_f64(),
            "CEG-driven config reconciler started (config:* objects are the desired runtime config; \
             API writes CEG, this loop re-resolves + republishes the live snapshot — scorer knobs \
             are hot, transport/mode are boot-structural)"
        );

        // The first immediate interval.tick() implies an initial reconcile; the
        // boot snapshot was already resolved in compose, so this just refreshes it.
        loop {
            tokio::select! {
                _ = cadence.tick() => {}
                _ = notify.notified() => {
                    tracing::debug!("config reconcile nudged (CEG changed) — reconciling now");
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tracing::info!("config reconciler shutting down");
                        return;
                    }
                    continue;
                }
            }

            let resolved = resolve(&engine).await;
            tx.send_if_modified(|current| {
                if *current != resolved {
                    tracing::info!(
                        ?resolved,
                        "config snapshot changed — republished (scorer knobs apply next cycle; \
                         transport/mode apply next boot)"
                    );
                    *current = resolved.clone();
                    true
                } else {
                    false
                }
            });
        }
    })
}
