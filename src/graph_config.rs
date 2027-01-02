//! **Config-as-CEG** (Server 0.5 Phase 1) — a signed, owner-gated config store
//! over the CEG, mirroring CIRISAgent's `GraphConfigService` but with the
//! substrate's hybrid-signature + owner-binding discipline.
//!
//! ## The model (mirrors [`crate::peer`] exactly, different dimension)
//!
//! A config entry is a **self-attested attestation** authored by THIS node
//! (`attesting_key_id == node_key_id`), carried on the key's OWN leaf of the
//! `config:` family — [`config_dimension`]`(key)` = `config:{key}:v1`. The config
//! KEY lives **in the envelope** (`envelope["key"]`) as well, NOT as a federation
//! `subject_key_id` — a config row is about the node's own runtime, not directed
//! at a peer. The full
//! [`ConfigEntry`] (`{key, value, version, updated_by, scope, previous_version}`)
//! rides in the envelope as JSON so it round-trips byte-for-byte.
//!
//! Writes reuse the EXACT signing path [`crate::peer::emit_replication_consent`]
//! uses: `ceg_produce_canonicalize` → `SHA-256` → `engine.sign_hybrid` →
//! `put_attestation`. Reads mirror
//! [`crate::peer::replication_peers_from_consent`]:
//! ONE scan of `list_attestations(attesting = node, dimension_prefixes =
//! ["config:"])`, folded per key into a process snapshot ([`ConfigSnapshot`]).
//!
//! ## Versioning (latest-wins) and renewal (persist v42, CC 3.4.5.1)
//!
//! A `set_config` never mutates a prior row — it appends a NEW row with
//! `version = prev + 1` and `previous_version = <prior row id>`. A read folds all
//! rows for a key and returns the **highest `version`** (latest-wins, ties broken
//! by `asserted_at`).
//!
//! Since persist v42.0.0 (CIRISPersist#814 part 3) the substrate admits ONE live
//! row per `(subject, cohort_scope, leaf)` in the `config:` family, where the
//! leaf is the envelope dimension string: a second plain row is refused, and a
//! renewal must be a `supersedes` whose `references_attestation_id` names the
//! row it replaces on the SAME leaf. So the plane is shaped for it:
//!
//!   * **the leaf is the key** — `config:{key}:v1`, one leaf per key, so two
//!     keys are never two live rows on one leaf;
//!   * **the first write of a key is a `scores` row**, every later write of that
//!     key is a **`supersedes`** naming the newest row on the key's leaf (the
//!     chain head — revoked or not, because the substrate's check does not fold
//!     a recant out of the live set), and the fold reads both types;
//!   * **rows written before 0.5.201** all sit on the single legacy leaf
//!     [`LEGACY_CONFIG_DIMENSION`] (`config:v1`). They still read (same prefix,
//!     same envelope shape). A renewal cannot cross leaves, so the first write of
//!     such a key after the move OPENS the key's own leaf with a `scores` row at
//!     `version = legacy + 1`; the legacy row is shadowed by version, not retired.
//!
//! ## Revocation (stubbed — flagged)
//!
//! Like [`crate::peer::replication_peers_from_consent`], **presence == active**:
//! a `withdraws`/`recants` against a config row's `attestation_id` is honored
//! here (a recanted key reads as absent), via [`config_key_revoked`], which is
//! the same `withdraws`/`recants`-by-the-node + `revocations_for` shape
//! [`crate::auth::ownership::is_steward_bound`]'s `delegation_revoked` uses. There
//! is no substrate `supersede`-aware reader yet (the finer RC29 §5.6.8.15
//! supersede flow is TODO upstream); the version-fold already gives last-write-
//! wins for the common path.
//!
//! ## Scope (declared now; finer enforcement is Phase 2)
//!
//! [`ConfigScope::Identity`] marks an owner-binding-sensitive key; [`ConfigScope::Local`]
//! is owner-runtime-tunable. The **write API** owner-gate (same gate peering
//! uses) is what currently protects every write; per-scope differentiation is a
//! Phase-2 enforcement TODO (see [`crate::config_api`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use crate::gone::persist::federation::envelope::paths;
use crate::gone::persist::federation::types::{attestation_type, cohort_scope};
use crate::gone::persist::federation::EmitAttestationInput;
use crate::gone::persist::prelude::{CallerScope, Engine};

/// The `config:` family prefix every config row rides under (persist's
/// `CONFIG_DIMENSION_PREFIX`; catalogued as `config:{scope}` with the second
/// segment classed `vocab`). The read scans this prefix on the indexed
/// `dimension` column; the write puts each key on its own leaf below it.
pub const CONFIG_DIMENSION_PREFIX: &str = "config:";

/// The ONE leaf every config row rode on before 0.5.201 (`config:v1`). Read for
/// compatibility — a node's corpus carries these rows for as long as it keeps
/// its history — never written: persist v42 admits one live row per leaf, and
/// this leaf already holds one per key ever written.
pub const LEGACY_CONFIG_DIMENSION: &str = "config:v1";

/// The leaf a config key lives on: `config:{key}:v1`. **Versioned** (`:v1`) to
/// satisfy persist's `DimensionAdmissionPolicy { require_version_segment: true }`,
/// exactly like [`crate::peer::CONSENT_DIMENSION`]; keyed per config key because
/// persist v42 (CIRISPersist#814 part 3, CC 3.4.5.1) keys the config live set by
/// the leaf, and a key is the unit this plane renews. `config:` is reserved as a
/// SELF-REPORT (attester = subject, or its owner), which every write here is.
#[must_use]
pub fn config_dimension(key: &str) -> String {
    format!("{CONFIG_DIMENSION_PREFIX}{key}:v1")
}

/// Whether an envelope dimension is a config row this plane reads: any leaf of
/// the `config:` family — a per-key leaf or the legacy single leaf.
#[must_use]
pub fn is_config_dimension(dimension: Option<&str>) -> bool {
    dimension.is_some_and(|d| d.starts_with(CONFIG_DIMENSION_PREFIX))
}

/// A config key must be able to name a leaf: one `vocab` segment of
/// `config:{key}:v1` under CC 3.1.7 R3 (lowercase ASCII letters, digits, `_`,
/// `.`, `-`; first character a letter or digit; never `:`, which would split the
/// segment). persist v42 refuses a malformed segment at the door (CIRISPersist#815,
/// "a wrong-case segment is malformed, never a sibling"), so the refusal is made
/// here first, with the reason. Every key this node writes today fits
/// (`net.radio.tx_power_dbm`, `federation.peer_sideband.<key_id>`, …).
pub fn config_key_is_a_leaf(key: &str) -> Result<()> {
    let first_ok = key
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok = key
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
    if first_ok && rest_ok {
        return Ok(());
    }
    anyhow::bail!(
        "config key {key:?} cannot name a leaf: a key is one `vocab` segment of \
         `config:{{key}}:v1` (CC 3.1.7 R3 — lowercase ASCII letters, digits, `_`, `.`, `-`, \
         starting with a letter or digit; no `:`), because persist v42 keys the config live \
         set by the leaf (CIRISPersist#814 part 3)"
    )
}

/// The `cohort_scope` EVERY config row is authored at (CIRISServer#324). `self` —
/// a config row is a self-report about THIS node's own runtime, so it is normatively
/// `cohort_scope::self` (CC 4.4.3.4.3; `FSD/namespace_supersets.json` `config:*`
/// invariant): one of the two scopes persist's `cohort_scope::is_structurally_invisible`
/// protects (`SELF | FAMILY`), making the row structurally invisible — no
/// `holds_bytes:sha256:*` directory attestation, not cohort-replicable. `federation`
/// (the pre-#324 assigned-but-wrong value) is the ONE scope that protection does NOT
/// cover, which had left every node-local config key (`auth.admin_key_ids`,
/// `net.bootstrap_peers`, `federation.peer_sideband.<peer>`, …) directory-advertised
/// and replicable.
///
/// BOTH producer sites route through this ONE const so they cannot drift:
/// [`config_envelope`]'s inline envelope JSON AND — load-bearingly —
/// [`set_config`]'s typed `EmitAttestationInput::cohort_scope` (the field persist's
/// admission, `is_structurally_invisible`, the DEK cascade, and the directory projection
/// actually read; the envelope JSON alone lands in `EnvelopeCore::extra` and is never
/// lifted onto the row, T3's #324 finding). Single source of truth so the §5
/// conformance check ([`crate::field_conformance::check_config_cohort_scope_self`])
/// asserts on the value this repo actually emits — repointing it at `federation`
/// reds that check, exactly the regression it exists to catch.
pub const CONFIG_COHORT_SCOPE: &str = cohort_scope::SELF;

/// A typed config value — the Rust mirror of CIRISAgent's `GraphConfigService`
/// discriminated value union. Serialized **untagged** so the envelope JSON
/// carries the natural JSON shape (`"x"`, `7`, `1.5`, `true`, `[...]`, `{...}`)
/// and round-trips byte-for-byte through `ceg_produce_canonicalize`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConfigValue {
    /// A tombstone (JSON `null`) — the canonical "deleted" marker. A `DELETE`
    /// writes a new version carrying this; the latest-wins fold makes the key read
    /// as absent ([`get_config`]/[`list_configs`] skip a Null-valued latest). Mirrors
    /// CIRISAgent's "set to None as deletion" (the agent will adopt THIS Rust impl as
    /// the common one). Declared FIRST so the untagged matcher maps `null` here before
    /// any value arm (no value arm matches `null` anyway).
    Null,
    /// A boolean. (Declared BEFORE the integer arms: serde's untagged matcher
    /// tries variants top-down, and a JSON `true`/`false` must not be coerced
    /// into an integer arm.)
    Bool(bool),
    /// A signed 64-bit integer.
    I64(i64),
    /// A 64-bit float.
    F64(f64),
    /// A UTF-8 string.
    Str(String),
    /// A heterogeneous JSON array.
    List(Vec<serde_json::Value>),
    /// A JSON object.
    Dict(serde_json::Map<String, serde_json::Value>),
}

impl ConfigValue {
    /// The string value, iff this is a [`ConfigValue::Str`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ConfigValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    /// The integer value, iff this is a [`ConfigValue::I64`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            ConfigValue::I64(i) => Some(*i),
            _ => None,
        }
    }
    /// The float value, iff this is a [`ConfigValue::F64`] (or an [`ConfigValue::I64`]
    /// widened to `f64` — the natural numeric read).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            ConfigValue::F64(f) => Some(*f),
            ConfigValue::I64(i) => Some(*i as f64),
            _ => None,
        }
    }
    /// The boolean value, iff this is a [`ConfigValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            ConfigValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// The list value as `Vec<String>`, iff this is a [`ConfigValue::List`] —
    /// every element coerced to its string form (a JSON string yields its inner
    /// value; other scalars yield their JSON text). Non-list values yield `None`.
    /// Used by the boot reads for list-valued config:* keys (`net.bootstrap_peers`,
    /// `auth.admin_key_ids`).
    pub fn as_str_list(&self) -> Option<Vec<String>> {
        match self {
            ConfigValue::List(items) => Some(
                items
                    .iter()
                    .map(|v| match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect(),
            ),
            _ => None,
        }
    }
}

/// Where a config key lives on the trust/authority spectrum.
///
/// - [`ConfigScope::Local`] — owner-runtime-tunable knobs (cadences, limits).
/// - [`ConfigScope::Identity`] — owner-binding-sensitive (touches identity /
///   ownership). Declared now; finer per-scope enforcement is a Phase-2 TODO —
///   today BOTH are protected by the same write-API owner-gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigScope {
    /// Owner-runtime-tunable.
    #[default]
    Local,
    /// Owner-binding-sensitive (declared; Phase-2 enforcement TODO).
    Identity,
}

/// A resolved config entry — the latest-wins fold of a key's `config:*` rows.
/// Mirrors CIRISAgent's `ConfigNode`: the key, its typed value, a monotonically
/// increasing `version`, who wrote it, its scope, and the prior row id it chains
/// from (`None` for the first write).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigEntry {
    /// The config key (e.g. `replication.reconcile_secs`).
    pub key: String,
    /// The typed value.
    pub value: ConfigValue,
    /// Monotonic version (first write = 1, then +1 per write).
    pub version: u64,
    /// The identity that authored the write (the owner/user identity, or the
    /// node key_id when the API uses the node's authority).
    pub updated_by: String,
    /// The key's trust/authority scope.
    pub scope: ConfigScope,
    /// The `attestation_id` of the prior version's row, or `None` for the first.
    pub previous_version: Option<String>,
}


/// Parse a stored config row's envelope back into a [`ConfigEntry`].
/// Returns `None` for a row whose envelope is not a well-formed config entry
/// (defensive — a malformed row is skipped, not fatal).
fn entry_from_envelope(env: &serde_json::Value) -> Option<ConfigEntry> {
    let key = env.get("key")?.as_str()?.to_owned();
    let value: ConfigValue = serde_json::from_value(env.get("value")?.clone()).ok()?;
    let version = env.get("version")?.as_u64()?;
    let updated_by = env.get("updated_by")?.as_str()?.to_owned();
    let scope: ConfigScope = serde_json::from_value(env.get("scope")?.clone()).ok()?;
    let previous_version = env
        .get("previous_version")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Some(ConfigEntry {
        key,
        value,
        version,
        updated_by,
        scope,
        previous_version,
    })
}

/// A stored config row paired with the substrate row id + assertion time, so the
/// version-fold can break version ties deterministically and chain `previous_version`.
#[derive(Debug, Clone)]
struct StoredRow {
    attestation_id: String,
    asserted_at: chrono::DateTime<chrono::Utc>,
    entry: ConfigEntry,
}

/// The newest row on one key's leaf (see [`ConfigSnapshot::heads`]).
#[derive(Debug, Clone)]
struct ChainHead {
    attestation_id: String,
    version: u64,
    asserted_at: chrono::DateTime<chrono::Utc>,
}

/// How long a loaded [`ConfigSnapshot`] serves reads before the next read
/// re-scans (CIRISServer#557).
///
/// Every in-process write door invalidates the snapshot explicitly
/// ([`set_config`], [`delete_config`], and `attest`'s withdraw/recant emits),
/// so this bound only governs writes this process cannot see: the
/// `ciris-server config set` CLI running against the same store, a revocation
/// landing by a door that forgot to call [`invalidate`]. Two seconds is long
/// enough that a consumer's burst of fifty reads is one scan, and short enough
/// that an external write is live before anyone notices it was not.
pub const CONFIG_SNAPSHOT_TTL: std::time::Duration = std::time::Duration::from_secs(2);

/// How many times the config plane has been SCANNED from the store. A test
/// asserts that fifty reads move it by one; an operator can read it beside
/// the per-scan log line to see whether a consumer is defeating the cache.
pub static SCANS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The config plane as of one scan: every live `config:*` row this node
/// authored, folded for revocations, with the newest version per key
/// resolvable without touching the store again.
///
/// This is the shape that makes the cost visible (CIRISServer#557): one
/// `load`, then any number of reads that are lookups. The per-key
/// [`get_config`] / [`get_i64`] family still exists for callers that read one
/// value once; they share this snapshot through the process cache, so fifty
/// of them in a row are ALSO one scan — but a consumer that resolves a struct
/// should hold a snapshot and say so.
#[derive(Debug)]
pub struct ConfigSnapshot {
    node_key_id: String,
    rows: Vec<StoredRow>,
    /// Per key, the newest row on the key's OWN leaf whether or not it is still
    /// live — the row the next renewal must supersede (persist v42, CC 3.4.5.1).
    /// A recanted head is still the head: persist's renewal check does not fold
    /// a recant out of the live set, so a plain `scores` after a recant is
    /// refused; a `supersedes` naming the dead row is admitted.
    heads: std::collections::HashMap<String, ChainHead>,
    /// The keys for which claims stand and none is in force ([`Self::undecided`]).
    undecided: std::collections::HashSet<String>,
    loaded_at: std::time::Instant,
    /// Ordinal of the scan that produced this snapshot (see [`SCANS`]).
    pub scan: u64,
}

impl ConfigSnapshot {
    /// The node whose config plane this is.
    #[must_use]
    pub fn node_key_id(&self) -> &str {
        &self.node_key_id
    }

    /// Live rows held (every version of every key that has not been revoked).
    #[must_use]
    pub fn rows(&self) -> usize {
        self.rows.len()
    }

    /// Whether something was said for `key` that gives no single answer: two
    /// claims stand, or the row in force does not read. [`Self::get`] answers as
    /// if nothing had been said, which is right for a default and wrong for a
    /// switch somebody may have thrown (see [`value_strict`]).
    #[must_use]
    pub fn undecided(&self, key: &str) -> bool {
        self.undecided.contains(key)
    }

    /// The newest live entry for `key`, unless it is a tombstone.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&ConfigEntry> {
        latest_for_key(&self.rows, key)
            .filter(|r| !matches!(r.entry.value, ConfigValue::Null))
            .map(|r| &r.entry)
    }

    #[must_use]
    pub fn str(&self, key: &str) -> Option<String> {
        self.get(key)
            .and_then(|e| e.value.as_str().map(str::to_owned))
    }

    #[must_use]
    pub fn i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|e| e.value.as_i64())
    }

    #[must_use]
    pub fn f64(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(|e| e.value.as_f64())
    }

    #[must_use]
    pub fn bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(|e| e.value.as_bool())
    }

    #[must_use]
    pub fn str_list(&self, key: &str) -> Option<Vec<String>> {
        self.get(key).and_then(|e| e.value.as_str_list())
    }

    /// Newest live entry per key, optionally under a key prefix.
    #[must_use]
    pub fn list(&self, prefix: Option<&str>) -> BTreeMap<String, ConfigEntry> {
        let mut out = BTreeMap::new();
        for r in &self.rows {
            if let Some(p) = prefix {
                if !r.entry.key.starts_with(p) {
                    continue;
                }
            }
            if out.contains_key(&r.entry.key) {
                continue;
            }
            if let Some(latest) = latest_for_key(&self.rows, &r.entry.key) {
                if matches!(latest.entry.value, ConfigValue::Null) {
                    continue;
                }
                out.insert(latest.entry.key.clone(), latest.entry.clone());
            }
        }
        out
    }

    fn fresh(&self) -> bool {
        self.loaded_at.elapsed() < CONFIG_SNAPSHOT_TTL
    }
}

/// The cache: one snapshot PER ENGINE, a few at most, replaced on scan,
/// dropped by [`invalidate_engine`] (one engine) or [`invalidate`] (all).
///
/// One slot for the whole process was right for a node (one engine) and
/// wrong for a test binary, where a dozen engines read their config planes on
/// parallel threads: every read from another engine evicted this one's
/// snapshot, so a test counting scans saw a rescan for every neighbour's
/// read (Codex on #570). A small map keyed by engine identity gives each
/// engine its own slot; [`CACHE_SLOTS`] bounds it, evicting the oldest.
/// A `Mutex` rather than an `RwLock`: the critical section is a pointer clone.
type CachedSnapshot = Vec<(usize, Arc<ConfigSnapshot>)>;

/// How many engines keep a snapshot at once. A node has one; the bound exists
/// so a process that churns engines (a test binary, the embedded fold
/// re-serving) cannot grow the map without limit.
const CACHE_SLOTS: usize = 8;

fn cache() -> &'static std::sync::Mutex<CachedSnapshot> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<CachedSnapshot>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// The identity a snapshot is valid for: the `Engine` it was scanned from. A
/// process normally holds one engine, but a test binary holds many at once
/// (one `sqlite::memory:` each), and the embedded fold may re-serve on
/// another home; a snapshot must never answer for a store it did not read.
fn engine_identity(engine: &Engine) -> usize {
    // The address of the `Engine` value itself — for an `Arc<Engine>` this is
    // exactly `Arc::as_ptr`, and it lets a door that holds only `&Engine`
    // (`attest::put`) name the same slot.
    std::ptr::from_ref(engine) as usize
}

/// Drop the cached snapshot: the next read scans. Called by every in-process
/// door that changes the config plane ([`set_config`], the withdraw/recant
/// emits in `attest`), and by compose at serve start so an in-process
/// re-serve on another home never reads the previous node's config.
pub fn invalidate() {
    cache().lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// Drop ONE engine's cached snapshot: the next read on that engine scans;
/// every other engine's snapshot stands. This is the door the config-plane
/// writers use — `set_config`, the withdraw/recant emits in `attest` — because
/// a write to one store says nothing about another's (Codex on #570).
pub fn invalidate_engine(engine: &Engine) {
    let me = engine_identity(engine);
    cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(owner, _)| *owner != me);
}

/// The current config snapshot: cached if fresh, else one scan. THE read
/// door — every getter below goes through it.
pub async fn snapshot(engine: &Arc<Engine>) -> Result<Arc<ConfigSnapshot>> {
    let me = engine_identity(engine);
    let cached = cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .find(|(owner, _)| *owner == me)
        .map(|(_, snap)| Arc::clone(snap));
    if let Some(snap) = cached {
        if snap.fresh() {
            return Ok(snap);
        }
    }
    let snap = Arc::new(live_config_rows(engine).await?);
    {
        let mut slots = cache().lock().unwrap_or_else(|p| p.into_inner());
        slots.retain(|(owner, _)| *owner != me);
        if slots.len() >= CACHE_SLOTS {
            slots.remove(0);
        }
        slots.push((me, Arc::clone(&snap)));
    }
    Ok(snap)
}

/// Read every LIVE (unrevoked) `config:*` row this node authored, parsed into
/// [`StoredRow`]s. Mirrors [`crate::peer::replication_peers_from_consent`]'s read
/// (one prefix scan of the `config:` family, both `scores` and `supersedes`).
/// The config plane's identity — resolved from the ONE authority (the engine's
/// own signer), never caller-supplied. `set_config` emits via
/// `Engine::emit_attestation_self`, which stamps the attester as the signer's
/// DERIVED federation key_id; a caller-passed "node_key_id" on the READ side is
/// therefore an invitation to the CIRISServer#312 disease — and in the embedded
/// fold it accepted: callers passed the config ALIAS, every read filtered by an
/// identity that authored nothing, and `GET /v1/config` returned `{}` over a
/// corpus full of 200-OK signed writes (CIRISServer#315 finding 2). The write
/// and the read now derive the SAME identity from the SAME source, so the fork
/// is structurally unwritable.
pub async fn self_key_id(engine: &Arc<Engine>) -> Result<String> {
    plane_engine(engine)?
        .local_derived_key_id()
        .await
        .map_err(|e| anyhow::anyhow!("resolve config-plane identity: {e}"))
}

/// The capture switch: `true` captures the agent's traces, absent or `false`
/// does not. Written by the owner (`PUT /v1/config/traces.capture`) or by the
/// node for itself at start ([`author_capture_from_setting`]); the owner's
/// row stands over the node's. The agent only reads it.
pub const TRACES_CAPTURE: &str = "traces.capture";

/// The setting a process is started with to have the NODE author
/// [`TRACES_CAPTURE`] for itself (CC 3.1.9, 3.4.5): `true` / `false`.
pub const TRACES_CAPTURE_SETTING: &str = "CIRIS_TRACES_CAPTURE";

/// At start: when the process was configured to capture (or not to), the node
/// writes its own `traces.capture` row under the node's key. No owner session;
/// the setting never arms capture by itself, the signed row does. An owner's
/// row in force is left standing (it wins, either way), a node row that
/// already says the same is left alone, and an unreadable plane writes nothing.
pub async fn author_capture_from_setting(engine: &Arc<Engine>) {
    let want = match std::env::var(TRACES_CAPTURE_SETTING).ok().as_deref().map(str::trim) {
        Some("true" | "1") => true,
        Some("false" | "0") => false,
        Some(other) if !other.is_empty() => {
            tracing::warn!(setting = TRACES_CAPTURE_SETTING, value = other, "not true or false; the capture switch is not written");
            return;
        }
        _ => return,
    };
    // The owner's answer stands over the node's, on or off: a row the owner
    // set (by their own key, or by the node on the owner's session) is never
    // replaced from a start setting.
    match author_in_force(engine, TRACES_CAPTURE).await {
        Ok(Some("owner")) => {
            tracing::info!("the owner's traces.capture answer stands; the node's start setting does not replace it");
            return;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "the capture switch cannot be read; the node writes nothing");
            return;
        }
    }
    match value_strict(engine, TRACES_CAPTURE).await {
        Ok(Some(ConfigValue::Bool(b))) if b == want => return,
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "the capture switch cannot be read; the node writes nothing");
            return;
        }
    }
    let by = match self_key_id(engine).await {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(error = %e, "the capture switch is not written: no node identity");
            return;
        }
    };
    match set_config(engine, TRACES_CAPTURE, ConfigValue::Bool(want), &by, ConfigScope::default()).await {
        Ok(e) => tracing::info!(capture = want, version = e.version, "the node authored traces.capture for itself from its start setting"),
        Err(e) if e.to_string().contains("config.owner_row_in_force") => {
            tracing::info!("the owner's traces.capture row stands; the node's start setting does not replace it");
        }
        Err(e) => tracing::warn!(error = %e, "the node could not author traces.capture"),
    }
}

/// Whose answer the row in force for `key` is: `"node"` (the node wrote it
/// for itself), `"owner"` (signed by another author persist reads as in
/// force for this node, or written by the node on the owner's session: its
/// `updated_by` is the owner's, not the node's), or `None` when no row
/// stands. Errors as [`value_strict`].
pub async fn author_in_force(engine: &Arc<Engine>, key: &str) -> Result<Option<&'static str>> {
    use ciris_persist::ask::claims::ConfigLive;
    let node = self_key_id(engine).await?;
    let live = live_config_settled(engine, &node).await?;
    match live.live.get(key) {
        None | Some(ConfigLive::Unset) => Ok(None),
        Some(ConfigLive::InForce { author, .. }) if *author != node => Ok(Some("owner")),
        Some(ConfigLive::InForce { row, .. }) => match config_row_62(engine, row).await {
            Some((_, entry, _)) if matches!(entry.value, ConfigValue::Null) => Ok(None),
            Some((_, entry, _)) => Ok(Some(if entry.updated_by == node { "node" } else { "owner" })),
            None => bail!("config.row_unreadable: the row in force for {key} does not read as a config entry"),
        },
        Some(ConfigLive::Undecided(claims)) => {
            bail!("config.key_undecided: {key} has {} claims standing and none in force", claims.len())
        }
    }
}

/// The engine that signs and names the config plane: the NODE's. On a split
/// home the engine handed in is the agent's, and node configuration is never
/// signed by an agent's key (CC 3.3.1, 3.1.9); on a standalone node it is the
/// engine itself.
pub(crate) fn plane_engine(engine: &Engine) -> Result<Engine> {
    crate::node_key::node_engine(engine).map_err(|e| anyhow!("config plane: {e}"))
}

/// What stands for `key` on this node's config plane, strictly: `Ok(None)`
/// when no row stands (or a tombstone does), the value when one row is in
/// force (the owner's over the node's, as persist reads it).
///
/// # Errors
/// `config.key_undecided` when two claims stand and neither is in force;
/// `config.row_unreadable` when the row in force does not read as an entry;
/// the read's own failure. A caller that must tell "off" from "cannot tell"
/// uses this, never the snapshot (which answers a default for both).
pub async fn value_strict(engine: &Arc<Engine>, key: &str) -> Result<Option<ConfigValue>> {
    use ciris_persist::ask::claims::ConfigLive;
    let node = self_key_id(engine).await?;
    let live = live_config_settled(engine, &node).await?;
    match live.live.get(key) {
        None | Some(ConfigLive::Unset) => Ok(None),
        Some(ConfigLive::InForce { row, .. }) => match config_row_62(engine, row).await {
            Some((_, entry, _)) if matches!(entry.value, ConfigValue::Null) => Ok(None),
            Some((_, entry, _)) => Ok(Some(entry.value)),
            None => bail!("config.row_unreadable: the row in force for {key} does not read as a config entry"),
        },
        Some(ConfigLive::Undecided(claims)) => {
            bail!("config.key_undecided: {key} has {} claims standing and none in force", claims.len())
        }
    }
}

/// Page size for the filtered config read. `config:*` is a small,
/// node-local plane (a dozen keys on a real node); this is a bound, not a
/// working set.
const CONFIG_READ_LIMIT: i64 = 512;

/// Every live `config:*` row this node authored.
///
/// # Why the filter is in the QUERY (CIRISServer#343)
///
/// This used to be `list_attestations_by(self)` — every attestation the node
/// had ever authored — followed by two `continue`s in Rust. Measured on the
/// production status node 2026-08-02: **9,824** self-authored rows, of which
/// **12** were config; the other 9,811 were `health:liveness:v1`. Each row was
/// loaded and its envelope JSON-parsed to be discarded.
///
/// Worse than a bad constant factor: `Config::resolve` calls a `get_*` fifteen
/// times, each one a full scan — 147,360 row loads to read twelve values — and
/// `refresh_config` runs it every poll cycle, not once at boot. The node spent
/// roughly half its wall clock re-reading its own liveness history. Boot phase
/// `config_resolution` took **152 seconds**.
///
/// It was never a regression; it was linear in a corpus that grows 288 rows a
/// day forever, so it degraded daily and worst on the longest-lived nodes.
///
/// `AttestationFilter` already carried every predicate this needs. The fix is
/// to stop doing the substrate's job in application code.
/// This node's pen: the key the engine signs with.
pub(crate) async fn node_pen(engine: &Engine) -> Result<ciris_persist::ask::produce::Pen> {
    let signer = engine
        .composite_signer("ciris_server.config")
        .map_err(|e| anyhow!("this engine's key: {e}"))?;
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| anyhow!("this engine's composite key: {e}"))?;
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    Ok(ciris_persist::ask::produce::Pen { kid, iss: ciris_verify_core::edition2::identity_ref(&kid) })
}

/// A config entry as a row body. A body carries no null and no float
/// (CC 2.6.1.5), and a config value may be either, so the value travels as
/// its JSON text under `value_json`; the other members are plain. An absent
/// `previous_version` is an absent member.
fn body_of_entry_62(entry: &ConfigEntry) -> Result<ciris_verify_core::cde::Value> {
    let mut j = serde_json::json!({
        "key": entry.key,
        "value_json": serde_json::to_string(&entry.value)?,
        "version": entry.version,
        "updated_by": entry.updated_by,
        "scope": serde_json::to_value(entry.scope)?,
    });
    if let Some(prev) = &entry.previous_version {
        j["previous_version"] = serde_json::Value::String(prev.clone());
    }
    ciris_persist::federation::edition2::group::cbor_of_json(&j)
        .map_err(|e| anyhow!("config.value_unrepresentable: {e}"))
}

/// A config value read from JSON by hand. The untagged derive cannot be used
/// here: with serde_json's arbitrary-precision numbers on (persist 62 turns
/// them on) it reads a float as a one-member map.
fn value_of_json_62(j: &serde_json::Value) -> Option<ConfigValue> {
    use serde_json::Value as J;
    Some(match j {
        J::Null => ConfigValue::Null,
        J::Bool(b) => ConfigValue::Bool(*b),
        J::Number(n) => match n.as_i64() {
            Some(i) => ConfigValue::I64(i),
            None => ConfigValue::F64(n.as_f64()?),
        },
        J::String(s) => ConfigValue::Str(s.clone()),
        J::Array(a) => ConfigValue::List(a.clone()),
        J::Object(o) => ConfigValue::Dict(o.clone()),
    })
}

/// The inverse of [`body_of_entry_62`]; `None` for a body of another shape.
fn entry_of_body_62(body: &ciris_verify_core::cde::Value) -> Option<ConfigEntry> {
    let j = ciris_persist::federation::edition2::ingest::json_of(body);
    Some(ConfigEntry {
        key: j.get("key")?.as_str()?.to_owned(),
        value: value_of_json_62(&serde_json::from_str(j.get("value_json")?.as_str()?).ok()?)?,
        version: j.get("version")?.as_u64()?,
        updated_by: j.get("updated_by")?.as_str()?.to_owned(),
        scope: serde_json::from_value(j.get("scope")?.clone()).ok()?,
        previous_version: j.get("previous_version").and_then(|v| v.as_str()).map(str::to_owned),
    })
}

/// One held config row read back: its statement, entry and signed instant.
async fn config_row_62(
    engine: &Engine,
    row: &ciris_persist::federation::edition2::names::RowId,
) -> Option<(Vec<u8>, ConfigEntry, chrono::DateTime<chrono::Utc>)> {
    let dir = engine.federation_directory();
    let st = dir.edition2_voices(row).await.ok()?.into_iter().next()?;
    let payload = ciris_persist::ask::rows::decode_statement(&st).ok()?.payload;
    let entry = entry_of_body_62(payload.get_text("body")?)?;
    let at = payload.get_text("asserted_at").and_then(ciris_verify_core::cde::Value::as_u64)?;
    let at = chrono::DateTime::from_timestamp_millis(i64::try_from(at).ok()?)?;
    Some((st, entry, at))
}

/// When this node became a person's by a join, in this run of the program.
static OWNER_JUST_BOUND: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// This node was made a person's a moment ago ([`live_config_settled`]).
pub(crate) fn note_owner_just_bound() {
    *OWNER_JUST_BOUND.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::time::Instant::now());
}

/// Persist's reading of this node's config rows. Right after a device joined, the
/// row that proves its owner is held and not proven yet, for up to 14 s, and
/// every write of a setting answered 500 meanwhile (Client, 2026-12-24: the setup
/// step "visible to people you know" read as failed). In that half minute the
/// reading is waited for, at most [`SETTLES_WITHIN`]; at any other time it answers
/// at once, as it always did.
async fn live_config_settled(engine: &Arc<Engine>, node: &str) -> Result<ciris_persist::ask::claims::LiveConfig> {
    use ciris_persist::ask::seats::AskError;
    const JUST_BOUND: std::time::Duration = std::time::Duration::from_secs(30);
    const SETTLES_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);
    let began = std::time::Instant::now();
    let dir = engine.federation_directory();
    loop {
        match ciris_persist::ask::claims::live_config(dir.as_ref(), node).await {
            Ok(l) => return Ok(l),
            Err(AskError::Waiting { .. })
                if began.elapsed() < SETTLES_WITHIN
                    && OWNER_JUST_BOUND
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_some_and(|t| t.elapsed() < JUST_BOUND) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            Err(e) => return Err(anyhow!("live_config: {e}")),
        }
    }
}

/// **The config plane on persist 62** (CIRISServer#899): persist's claim
/// reading (`ask::claims::live_config`) says, per key, the ONE row in force
/// among the rows the node or its owner signed. A key with no single answer
/// (a split claim, or the node and its owner each standing) reads as not set
/// and is named in the log; a baked default applies.
async fn live_rows_62(engine: &Arc<Engine>, node_key_id: &str, scan: u64) -> Result<ConfigSnapshot> {
    use ciris_persist::ask::claims::ConfigLive;
    let live = live_config_settled(engine, node_key_id).await?;
    let mut rows = Vec::new();
    let mut heads = std::collections::HashMap::new();
    let mut undecided = std::collections::HashSet::new();
    for (key, state) in &live.live {
        match state {
            ConfigLive::InForce { row, .. } => {
                let Some((_, entry, asserted_at)) = config_row_62(engine, row).await else {
                    tracing::warn!(key, row = %row.hex(), "config: the row in force does not read as a config entry; the default applies");
                    undecided.insert(key.clone());
                    continue;
                };
                heads.insert(
                    key.clone(),
                    ChainHead { attestation_id: row.hex(), version: entry.version, asserted_at },
                );
                rows.push(StoredRow { attestation_id: row.hex(), asserted_at, entry });
            }
            ConfigLive::Unset => {}
            ConfigLive::Undecided(claims) => {
                tracing::warn!(key, claims = claims.len(), "config: no single claim is in force for this key; the default applies");
                undecided.insert(key.clone());
            }
        }
    }
    Ok(ConfigSnapshot {
        node_key_id: node_key_id.to_owned(),
        rows,
        heads,
        undecided,
        loaded_at: std::time::Instant::now(),
        scan,
    })
}

/// ONE scan of the config plane into a [`ConfigSnapshot`]. Callers go through
/// [`snapshot`], which caches the result; this is the cost the cache amortises.
/// 0.6 rev 16: see [`live_config_rows`].
const CONFIG_PLANE_ON_62_IS_EMPTY: bool = true;

async fn live_config_rows(engine: &Arc<Engine>) -> Result<ConfigSnapshot> {
    use crate::gone::persist::ceg::list::federation::AttestationFilter;

    let t0 = std::time::Instant::now();
    let scan = SCANS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;

    let node_key_id = self_key_id(engine).await?;
    let node_key_id = node_key_id.as_str();

    // 0.6 rev 16: the config plane is empty on persist 62. Its rows were 0.5
    // `scores`/`supersedes` attestations read through `build_caller_admission`
    // + `list_attestations`; persist 62 answers that admission Unsupported
    // (CIRISPersist#329, logged every tick by the reconcile loop and the
    // conformance declaration), and 0.6 has no `config:*` writer (`config set`
    // is not ported). So the snapshot is empty and every knob resolves to its
    // baked default, without the warning. The code below stays for the port.
    if CONFIG_PLANE_ON_62_IS_EMPTY {
        return live_rows_62(engine, node_key_id, scan).await;
    }

    // `AttestationFilter` is #[non_exhaustive] — persist owns its shape and may
    // add predicates. Build-then-set so a new field arrives as a default we did
    // not have to notice, rather than as a compile break on every consumer.
    let mut filter = AttestationFilter::default();
    filter.attesting_key_id = Some(node_key_id.to_owned());
    // The FAMILY prefix, not one exact leaf: since persist v42 every key is
    // its own leaf (`config:{key}:v1`), and the legacy single leaf `config:v1`
    // matches the same prefix, which is how a corpus written before 0.5.201
    // keeps reading. Since persist v42.1.0 (CIRISPersist#817, filed from
    // CIRISServer#557) this handle compiles `dimension_prefixes` to a RANGE on
    // the indexed generated `dimension` column (V137) — the read is
    // index-served, no longer a per-row `json_extract` over everything this
    // node authored — and (#818) compares bytes, not case-folded LIKE. The
    // snapshot cache stays: the point was fifty getters costing one read, and
    // that is true whatever the read costs. No type filter: the first write of
    // a key is a `scores` row and every renewal is a `supersedes` (CC 3.4.5.1);
    // both carry the entry and both are folded below.
    filter.dimension_prefixes = vec![CONFIG_DIMENSION_PREFIX.to_owned()];

    // ── The scope gate is REAL and this read must pass it honestly ──────────
    //
    // `list_attestations` is scope-gated on the row's `cohort_scope`;
    // `list_attestations_by` (what this used to call) is not. `config:*` rows
    // are stamped `cohort_scope=SELF` (SRV-4/#324) — a node's configuration is
    // not federation-visible — and `CallerScope::Unauthenticated` admits only
    // `{affiliations, species, biosphere, federation}`.
    //
    // The first version of this change passed `Unauthenticated` and therefore
    // returned ZERO config rows against a corpus full of them. Nine tests caught
    // it. Same defect class as everything else in this arc — a narrowing that
    // reads as a healthy empty result — and far worse than the 152s it fixed.
    //
    // The honest scope is the node authenticated AS ITSELF: `self` is admitted
    // when `target == admission.identity_key_id`, and a config row's
    // `attested_key_id` IS this node. `build_caller_admission` is the only
    // public path to an admission (AV-44 forge resistance: no public
    // constructor), so this cannot fabricate authority it does not hold.
    let admission = crate::gone::persist::scope::build_caller_admission(engine, &node_key_id.to_owned())
        .await
        .map_err(|e| anyhow::anyhow!("resolve config-plane caller admission: {e}"))?;
    // Every page: the plane is small (a dozen keys, a few versions each) but
    // the bound is a page size, not a promise about the corpus.
    let mut items = Vec::new();
    let mut cursor = None;
    loop {
        let page = engine
            .list_attestations(
                filter.clone(),
                cursor,
                CONFIG_READ_LIMIT,
                CallerScope::Authenticated {
                    admission: admission.clone(),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("list config attestations for {node_key_id}: {e}"))?;
        let got = page.items.len();
        items.extend(page.items);
        match page.next_cursor {
            Some(next) if got > 0 => cursor = Some(next),
            _ => break,
        }
    }

    let revoked = revoked_config_rows(engine, node_key_id).await;
    let held = crate::key_standing::HeldRevocations::for_keys(engine, [node_key_id.to_owned()])
        .await
        .map_err(|e| anyhow::anyhow!("read revocations for the config-plane author: {e}"))?;
    let now = chrono::Utc::now();

    let mut out = Vec::new();
    let mut heads: std::collections::HashMap<String, ChainHead> = std::collections::HashMap::new();
    for a in items {
        let Some(dimension) = a
            .attestation_envelope
            .get(paths::DIMENSION)
            .and_then(|d| d.as_str())
        else {
            continue;
        };
        if !is_config_dimension(Some(dimension)) {
            continue;
        }
        if a.attestation_type != attestation_type::SCORES
            && a.attestation_type != attestation_type::SUPERSEDES
        {
            continue;
        }
        let Some(entry) = entry_from_envelope(&a.attestation_envelope) else {
            continue;
        };
        // The chain head is the newest row on the key's OWN leaf, revoked or
        // not (see `ConfigSnapshot::heads`). A legacy `config:v1` row is never
        // a head: a renewal cannot cross leaves, so the first write after the
        // move opens the key's leaf with a `scores` row instead.
        if dimension == config_dimension(&entry.key) {
            let newer = heads
                .get(&entry.key)
                .is_none_or(|h| (entry.version, a.asserted_at) > (h.version, h.asserted_at));
            if newer {
                heads.insert(
                    entry.key.clone(),
                    ChainHead {
                        attestation_id: a.attestation_id.clone(),
                        version: entry.version,
                        asserted_at: a.asserted_at,
                    },
                );
            }
        }
        if revoked.contains(a.attestation_id.as_str())
            || config_row_revoked_externally(engine, &a.attestation_id).await
        {
            continue;
        }
        {
            // Fold the author's standing (CIRISServer#355): a row asserted after
            // its author's key was revoked is not a live config value.
            let fold = held.statement_standing(&a, now);
            if fold.standing.is_suspect() {
                crate::key_standing::warn_suspect("graph_config", &a, &fold);
                continue;
            }
        }
        out.push(StoredRow {
            attestation_id: a.attestation_id,
            asserted_at: a.asserted_at,
            entry,
        });
    }
    tracing::debug!(
        scan,
        config_rows = out.len(),
        keys = heads.len(),
        elapsed_ms = t0.elapsed().as_millis() as u64,
        ttl_s = CONFIG_SNAPSHOT_TTL.as_secs(),
        "config plane scanned into a snapshot"
    );
    Ok(ConfigSnapshot {
        node_key_id: node_key_id.to_owned(),
        rows: out,
        heads,
        undecided: std::collections::HashSet::new(),
        loaded_at: std::time::Instant::now(),
        scan,
    })
}

/// Every config row id this node has retracted, in ONE pass.
///
/// # Why hoisted (CIRISServer#343, the second half)
///
/// This logic used to live in a per-row `config_key_revoked`, each call doing
/// its own `list_attestations_by(self)`. With twelve config rows that was twelve
/// full scans of every attestation the node ever authored — on the production
/// status node, 9,824 rows each time. Pushing the config filter into the query
/// fixed the outer scan and left this one, so the pass went from fifteen scans
/// to thirteen: a real fix that measured as almost nothing.
///
/// Two filtered reads (withdraws, recants) replace all of them. Both return only
/// retraction rows, which are rare, so the cost is bounded by retractions rather
/// than by corpus size.
async fn revoked_config_rows(
    engine: &Arc<Engine>,
    node_key_id: &str,
) -> std::collections::HashSet<String> {
    use crate::gone::persist::ceg::list::federation::AttestationFilter;

    let mut out = std::collections::HashSet::new();
    let Ok(admission) =
        crate::gone::persist::scope::build_caller_admission(engine, &node_key_id.to_owned()).await
    else {
        return out;
    };
    for kind in [attestation_type::WITHDRAWS, attestation_type::RECANTS] {
        let mut filter = AttestationFilter::default();
        filter.attesting_key_id = Some(node_key_id.to_owned());
        filter.attestation_type = Some(kind.to_owned());
        let Ok(page) = engine
            .list_attestations(
                filter,
                None,
                CONFIG_READ_LIMIT,
                CallerScope::Authenticated {
                    admission: admission.clone(),
                },
            )
            .await
        else {
            continue;
        };
        for a in page.items {
            // A retraction targets the row either via attested_key_id or via its
            // subject_key_ids carrying the row id.
            out.insert(a.attested_key_id.clone());
            for s in a.subject_key_ids {
                out.insert(s);
            }
        }
    }
    out
}

/// A revocation authored by SOMEONE ELSE against this config row.
///
/// Kept per-row because `revocations_for` is a targeted lookup by the row id,
/// not a scan — the thing the hoist above was curing.
///
/// # This gate is inert, and saying so is the point (CIRISServer#355)
///
/// `revocations_for` takes a **`revoked_key_id`**. The revocation plane revokes
/// KEYS, never attestation rows — `federation_revocations` has no column naming
/// a row — so passing an `attestation_id` here can only ever match a key whose
/// id happens to equal a row id, i.e. never. This has therefore always returned
/// `false`, and it reads as a revocation check while being none: the exact
/// present-but-unread shape #355 was filed about, one plane over.
///
/// It is left in place rather than deleted because the intent behind it is
/// real — "someone else revoked this row" — and the substrate does not express
/// it yet; deleting it would erase the ask along with the defect. The check
/// that DOES bite now is the `revoked_after` fold in [`live_config_rows`],
/// which asks the question the revocation plane can actually answer: was this
/// row's author's key revoked from an instant this row falls after.
async fn config_row_revoked_externally(engine: &Arc<Engine>, attestation_id: &str) -> bool {
    matches!(
        engine.federation_directory().revocations_for(attestation_id).await,
        Ok(revs) if !revs.is_empty()
    )
}

/// Fold a key's rows to the latest-wins [`ConfigEntry`] + its row id: highest
/// `version`, ties broken by the later `asserted_at`.
fn latest_for_key<'a>(rows: &'a [StoredRow], key: &str) -> Option<&'a StoredRow> {
    rows.iter().filter(|r| r.entry.key == key).max_by(|a, b| {
        a.entry
            .version
            .cmp(&b.entry.version)
            .then(a.asserted_at.cmp(&b.asserted_at))
    })
}

/// Read the latest [`ConfigEntry`] for `key` (highest version, latest-wins), or
/// `None` if the key has no live row. A recanted/withdrawn key reads as absent
/// (see [`config_key_revoked`]).
pub async fn get_config(engine: &Arc<Engine>, key: &str) -> Result<Option<ConfigEntry>> {
    // Reads the process snapshot ([`snapshot`]): fifty of these in a row are
    // one scan. A consumer resolving a whole struct should hold a
    // [`ConfigSnapshot`] and read from it — same cost, stated at the call site.
    Ok(snapshot(engine).await?.get(key).cloned())
}

/// List the latest [`ConfigEntry`] per key (latest-wins fold), optionally filtered
/// to keys starting with `prefix`. Returns a sorted [`BTreeMap`] keyed by config key.
pub async fn list_configs(
    engine: &Arc<Engine>,
    prefix: Option<&str>,
) -> Result<BTreeMap<String, ConfigEntry>> {
    // Same snapshot as [`get_config`].
    Ok(snapshot(engine).await?.list(prefix))
}

/// Write a config entry: compute `version = current.version + 1` (or `1`),
/// `previous_version = prior row id`, build the `config:{key}:v1` envelope, hybrid-sign
/// it (the SAME path [`crate::peer::emit_replication_consent`] uses), and
/// `put_attestation` the row. Returns the freshly-written [`ConfigEntry`].
///
/// The signing identity is the node's `Engine` signer (`attesting_key_id =
/// node_key_id`) — the node authors the row on the owner's behalf; the API layer
/// ([`crate::config_api`]) enforces the owner-gate. `updated_by` records who
/// directed the write (the authenticated owner/user identity).
pub async fn set_config(
    engine: &Arc<Engine>,
    key: &str,
    value: ConfigValue,
    updated_by: &str,
    scope: ConfigScope,
) -> Result<ConfigEntry> {
    use ciris_persist::ask::claims::{live_config, ConfigLive};
    use ciris_persist::ask::produce::{config_set, ClaimScope, ConfigSet};
    config_key_is_a_leaf(key)?;
    let signing = plane_engine(engine)?;
    let pen = node_pen(&signing).await?;
    let dir = engine.federation_directory();
    let live = live_config(dir.as_ref(), &pen.iss)
        .await
        .map_err(|e| anyhow!("live_config: {e}"))?;
    // The node's own row in force is what a renewal replaces. An owner's row
    // in force is not the node's to replace, and a second standing claim
    // beside it would read as no answer at all.
    let prior = match live.live.get(key) {
        None | Some(ConfigLive::Unset) => None,
        Some(ConfigLive::InForce { row, author }) if *author == pen.iss => {
            Some(config_row_62(engine, row).await.ok_or_else(|| {
                anyhow!("config.prior_unreadable: the row in force for {key} does not read")
            })?)
        }
        Some(ConfigLive::InForce { author, .. }) => {
            bail!("config.owner_row_in_force: {key} is set by {author}; the node does not write beside it")
        }
        Some(ConfigLive::Undecided(_)) => {
            bail!("config.key_undecided: {key} has no single claim in force; withdraw one before setting it")
        }
    };
    let entry = ConfigEntry {
        key: key.to_owned(),
        value,
        version: prior.as_ref().map_or(1, |(_, e, _)| e.version + 1),
        updated_by: updated_by.to_owned(),
        scope,
        previous_version: live.live.get(key).and_then(|l| match l {
            ConfigLive::InForce { row, .. } => Some(row.hex()),
            _ => None,
        }),
    };
    let body = body_of_entry_62(&entry)?;
    let draft = config_set(
        &pen,
        &ConfigSet {
            node: &pen.iss,
            key,
            value: &body,
            scope: ClaimScope::SelfCollective,
            head: None,
            replaces: prior.as_ref().map(|(st, _, _)| st.as_slice()),
            asserted_at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        },
    )
    .map_err(|e| anyhow!("config_set draft: {e}"))?;
    let statement = signing.sign_draft(&draft).await.map_err(|e| anyhow!("sign the config row: {e}"))?;
    engine
        .put_edition2_statement(&statement, None)
        .await
        .map_err(|e| anyhow!("put the config row: {e}"))?;
    invalidate_engine(engine);
    crate::mesh_runtime::wake_store().await;
    Ok(entry)
}

/// Delete a config `key` by writing a tombstone — a new version carrying
/// [`ConfigValue::Null`]. The latest-wins fold makes the key read as absent
/// thereafter ([`get_config`]/[`list_configs`] skip a Null latest). Append-only and
/// signed like any other write (no destructive row removal); the tombstone preserves
/// the key's current [`ConfigScope`] (or the default when the key was absent).
/// Mirrors CIRISAgent's "set to None as deletion" — this Rust impl is the common one.
pub async fn delete_config(
    engine: &Arc<Engine>,
    key: &str,
    updated_by: &str,
) -> Result<ConfigEntry> {
    let scope = get_config(engine, key)
        .await?
        .map(|e| e.scope)
        .unwrap_or_default();
    set_config(engine, key, ConfigValue::Null, updated_by, scope).await
}

/// Typed convenience: the latest string value for `key` (iff it is a [`ConfigValue::Str`]).
pub async fn get_str(engine: &Arc<Engine>, key: &str) -> Result<Option<String>> {
    Ok(get_config(engine, key)
        .await?
        .and_then(|e| e.value.as_str().map(str::to_owned)))
}

/// Typed convenience: the latest integer value for `key` (iff it is a [`ConfigValue::I64`]).
pub async fn get_i64(engine: &Arc<Engine>, key: &str) -> Result<Option<i64>> {
    Ok(get_config(engine, key)
        .await?
        .and_then(|e| e.value.as_i64()))
}

/// Typed convenience: the latest float value for `key` (iff it is a [`ConfigValue::F64`]
/// or an [`ConfigValue::I64`] widened).
pub async fn get_f64(engine: &Arc<Engine>, key: &str) -> Result<Option<f64>> {
    Ok(get_config(engine, key)
        .await?
        .and_then(|e| e.value.as_f64()))
}

/// Typed convenience: the latest boolean value for `key` (iff it is a [`ConfigValue::Bool`]).
pub async fn get_bool(engine: &Arc<Engine>, key: &str) -> Result<Option<bool>> {
    Ok(get_config(engine, key)
        .await?
        .and_then(|e| e.value.as_bool()))
}

/// Typed convenience: the latest list value for `key` as `Vec<String>` (iff it is
/// a [`ConfigValue::List`]). Used by the boot reads for list-valued config:* keys
/// (`net.bootstrap_peers`, `auth.admin_key_ids`).
pub async fn get_str_list(engine: &Arc<Engine>, key: &str) -> Result<Option<Vec<String>>> {
    Ok(get_config(engine, key)
        .await?
        .and_then(|e| e.value.as_str_list()))
}

#[cfg(test)]
mod scope_gate_tests {
    /// **A filtered read must not silently narrow itself out of existence.**
    ///
    /// `list_attestations` is scope-gated on the row's `cohort_scope`;
    /// `list_attestations_by` is not. Swapping one for the other to push a
    /// filter into the query — the right move for #343 — silently changed the
    /// authority model too, and `CallerScope::Unauthenticated` admits only
    /// `{affiliations, species, biosphere, federation}`.
    ///
    /// `config:*` is `cohort_scope=SELF`. So the first version of that change
    /// returned ZERO rows against a corpus full of them, and every config value
    /// read as absent. Nine tests failed — the system working — but the failure
    /// mode is a healthy-looking empty result, and this pins the CAUSE rather
    /// than leaving the next person to rediscover it from nine unrelated
    /// assertions.
    #[test]
    fn the_config_read_is_scoped_as_the_node_itself_not_unauthenticated() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/graph_config.rs"),
        )
        .expect("readable")
        // A Windows checkout carries CRLF and the body is cut at "\n}\n".
        .replace("\r\n", "\n");
        let code = src.split("#[cfg(test)]").next().expect("code");
        let body = code
            .split_once("fn live_config_rows")
            .expect("live_config_rows must exist")
            .1;
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        // Strip comments: the function's own comment DOCUMENTS the
        // Unauthenticated bug by name, and a gate that matches its own
        // explanation is measuring prose, not code — the exact instrument
        // failure the RCA catalogues. Only executable text counts.
        let body: String = body
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        assert!(
            body.contains("build_caller_admission"),
            "the config read must resolve a REAL admission. `self`-scoped rows are admitted only \
             when target == admission.identity_key_id, and build_caller_admission is the only \
             public path to one (AV-44: no public constructor) — which is also what stops this \
             read fabricating authority it does not hold."
        );
        assert!(
            !body.contains("CallerScope::Unauthenticated"),
            "Unauthenticated admits only {{affiliations, species, biosphere, federation}}. \
             config:* is cohort_scope=SELF, so this read would return nothing, every config \
             value would resolve as absent, and the node would silently run on defaults over a \
             corpus of signed writes."
        );
        assert!(
            body.contains("list_attestations(") && !body.contains("list_attestations_by"),
            "the filter must stay IN THE QUERY (#343): list_attestations_by(self) loads every \
             attestation the node ever authored — 9,824 rows scanned fifteen times per resolve \
             to read twelve values, a 152s boot phase, repeated every poll cycle."
        );
    }
}
