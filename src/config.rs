//! Zero-setup configuration for the fabric node.
//!
//! **Server 0.5 — zero env vars.** `ciris-server` boots with NO environment
//! variables. The bootstrap floor is *conventions + a single `--home` flag*
//! (plus `--key-id`); everything else is either a baked constant or a signed
//! `config:*` CEG object (resolved at boot by [`crate::config_reconcile`]).
//!
//! The ONE input is the data root ([`DEFAULT_CIRIS_HOME`], overridable with
//! `--home`). Everything under it is derived by convention:
//!   - `home/data`      — the corpus / SQLite Engine + the lens store gate;
//!   - `home/identity`  — the node + user federation keys, keyring, RET identity;
//!   - `home/claim_pin` — the optional one-time claim-PIN sink (conventional).
//!
//! Installing the server means a server. There is **no refusal gate** — instead
//! heavier features gate behind realistic resource minimums ([`Capabilities`]):
//! the node always runs as a Reticulum node; the lens corpus + read API light up
//! when the host has the disk for them.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;

/// The baked default data root (a **server convention**, not an env). `--home
/// <path>` on the serve path overrides it. Everything the node needs is derived
/// from this single root by convention (see the module docs).
pub const DEFAULT_CIRIS_HOME: &str = "/var/lib/ciris";

/// The baked default federation `key_id` (labels the node's minted federation
/// key). `--key-id <name>` on the serve path overrides it (the status-node deploy
/// passes `--key-id ciris-status`).
///
/// This cannot be a `config:*` CEG read: the key_id labels the federation key
/// that is minted at boot BEFORE the corpus exists.
// TODO(0.6+): derive key_id from the minted identity fingerprint for guaranteed uniqueness
pub const DEFAULT_KEY_ID: &str = "ciris-server";

/// The conventional federation-identity seed filename (under `identity_dir`).
pub(crate) const SEED_FILENAME: &str = "ed25519.seed";
/// The conventional Reticulum transport-identity filename (under `identity_dir`).
const RET_IDENTITY_FILENAME: &str = "reticulum.identity";

/// Minimum free disk (GiB) to run the local lens corpus + read API. Below this
/// the node still runs as a Reticulum relay node.
///
/// **A baked constant, NOT a config knob (Server 0.5 Phase 2).** Unlike the other
/// runtime-tunable knobs, this gate is read by [`Capabilities::detect`] BEFORE the
/// Engine/corpus is open — so it CANNOT be sourced from a `config:*` CEG object
/// (there is no corpus to read yet). It is a **pre-corpus structural gate**:
/// whether the host even mounts a corpus. So it is no longer env, no longer CEG —
/// just this constant. (Acceptable under "no env": a structural pre-corpus value.)
pub const DEFAULT_LENS_STORE_MIN_GIB: u64 = 5;

/// Transport posture (the agent's `AgentMode`). **Orthogonal** to the §3.3
/// self/family/server/agent axis (agency + cohort). CIRISServer defaults to
/// `Server` — installing the server means a server. What the node can *do*
/// scales with [`Capabilities`], never a hard refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Egress-only, no listener.
    Client,
    /// Bidirectional; listens and forwards (the agent's default).
    Proxy,
    /// Always-on public node — CIRISServer's default.
    #[default]
    Server,
}

impl Mode {
    /// Parse a posture string (the value carried by the `mode` config:* key, or a
    /// baked default). Anything else (incl. typos) → server: never silently
    /// downgrade a node's posture on a malformed value.
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "client" => Mode::Client,
            "proxy" => Mode::Proxy,
            _ => Mode::Server,
        }
    }
}

/// Which composed slices are active. **0.1 ships lens-only**; registry (0.6) and
/// node (1.0) fold in as their co-bumps land (CIRISRegistry#76 / CIRISNodeCore#38).
#[derive(Debug, Clone, Copy)]
pub struct Slices {
    pub lens: bool,
    pub registry: bool,
    pub node: bool,
}

impl Default for Slices {
    fn default() -> Self {
        Slices {
            lens: true,
            registry: false,
            node: false,
        }
    }
}

/// Realistic-minimum feature gating. The node always runs as a Reticulum node;
/// resource-hungry features light up only when the host meets their minimums.
#[derive(Debug, Clone, Copy)]
pub struct Capabilities {
    pub disk_free_bytes: u64,
    /// Local lens corpus + read API — needs realistic disk for the growing corpus.
    pub lens_store: bool,
}

impl Capabilities {
    pub fn detect(cfg: &ServerConfig) -> Self {
        let disk_free_bytes = fs2::available_space(&cfg.data_dir).unwrap_or(0);
        let min = cfg.lens_store_min_gib.saturating_mul(1024 * 1024 * 1024);
        Capabilities {
            disk_free_bytes,
            lens_store: disk_free_bytes >= min,
        }
    }

    pub fn disk_free_gib(&self) -> u64 {
        self.disk_free_bytes / (1024 * 1024 * 1024)
    }
}

/// A federation peer the node bidirectionally replicates with under **directed
/// consent** (NOT in-group trust) — the canonical example being Node B
/// (`ciris-status`), which is OUT of the canonical CIRIS infrastructure
/// community.
///
/// **Server 0.5: owner-authored, not env.** A peer is admitted ONLY through
/// `POST /v1/federation/peering` (owner-gated) — the operator supplies the peer's
/// own self-signed `SignedKeyRecord` in the request body. The prior
/// `CIRIS_PEER_B_*` env-seed boot path is deleted (zero env vars); this struct is
/// the in-memory shape the runtime peering handler builds and hands to
/// [`crate::peer::register_peer_key`].
///
/// **admission-gate shape (CEG 1.0-RC29 §5.6.8.15):** A admits B's key through
/// `Engine::register_federation_key`, which is fail-secure — it REQUIRES B's own
/// *self-signed* `SignedKeyRecord` (proof-of-possession). A can no longer mint B's
/// row from raw pubkeys, so the peer carries B's exported `SignedKeyRecord`.
#[derive(Debug, Clone)]
pub struct PeerB {
    /// The peer's federation `key_id` — used for replication-peer wiring; matches
    /// `key_record.record.key_id`.
    pub key_id: String,
    /// The peer's self-signed `SignedKeyRecord` (proof-of-possession). Passed
    /// verbatim to `Engine::register_federation_key`, which verifies the peer's
    /// signature (fail-secure) before admitting the key.
    pub key_record: crate::gone::persist::federation::types::SignedKeyRecord,
}

/// The fully-resolved node configuration.
///
/// Built from the **conventions + CLI** ([`ServerConfig::from_home`]) — NO env.
/// The boot-structural network knobs (`listen_addr`, `bootstrap_peers`) carry
/// baked defaults here and are overwritten from the resolved `config:*` snapshot
/// in [`crate::compose`] once the Engine/corpus is open (Server 0.5).
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The data root (the ONE input — [`DEFAULT_CIRIS_HOME`] or `--home`).
    pub home: PathBuf,
    pub data_dir: PathBuf,
    pub identity_dir: PathBuf,
    /// The node's primary (Reticulum TCP) listen address. Baked default until
    /// overwritten from `config:* net.listen_addr` at boot.
    pub listen_addr: SocketAddr,
    /// Reticulum mesh bootstrap peers — the TCP entry addresses a cold node dials
    /// to join the overlay. Empty by default: the primary source is the baked
    /// canonical servers' signed envelope transport hints (CIRISPersist#381,
    /// unioned in `compose`); `config:* net.bootstrap_peers` is an optional
    /// break-glass override applied on top.
    pub bootstrap_peers: Vec<SocketAddr>,
    /// The **on-disk keystore alias** — the RAW `--key-id` label (e.g.
    /// `ciris-server`). Names the sealed seed / PQC / user / transport keystore
    /// BLOBS (`<alias>.ed25519.seed.blob`, `<alias>.master.key`, `{alias}-pqc`,
    /// `{alias}-user`). It MUST stay the raw label and stable across boots, or the
    /// existing sealed blobs become unreachable → silent re-key / identity loss
    /// (CIRISServer#27, FSD-003). DISTINCT from [`Self::key_id`].
    pub keystore_alias: String,
    /// The **federation-directory / wire** identity. From boot this is the
    /// FSD-003 fingerprinted form
    /// `ciris_persist::federation::key_id::derive_key_id(keystore_alias, ed25519_pubkey)`
    /// = `"<label>-<10char-b32(sha256(pubkey))>"` — collision-free + verifiable
    /// from the pubkey. `from_home` seeds it with the raw label; it is REPLACED
    /// with the derived value in [`crate::compose::serve_with_adapter`] once the
    /// node's federation pubkey is known. NEVER use this to name a keystore blob
    /// (use [`Self::keystore_alias`]).
    pub key_id: String,
    pub occurrence_id: String,
    pub slices: Slices,
    /// Pre-corpus structural gate: minimum free disk (GiB) to mount the lens
    /// corpus. A **baked constant** ([`DEFAULT_LENS_STORE_MIN_GIB`]).
    pub lens_store_min_gib: u64,
    /// Operator diagnostics (`--diagnostics` / `CIRIS_DIAGNOSTICS=1`): mount the
    /// loopback-only `/v1/node/diagnostics/*` routes and record CPU-vs-wall marks
    /// per boot step. OFF by default; boot-structural (read once, at boot). See
    /// `diag.rs` for why this is a runtime switch and not a cargo feature.
    ///
    /// Since 0.5.224 the memory READ (`GET /v1/node/diagnostics/memory`) is
    /// mounted on every node regardless (direct loopback callers only, no
    /// proxied requests; FSD/UNIFIED_TELEMETRY.md). This switch now gates only
    /// the trim door (`POST …/memory/trim`) and the per-step boot marks.
    pub diagnostics: bool,
}

impl ServerConfig {
    /// Build from the **conventions + CLI** — the Server 0.5 zero-env constructor.
    ///
    /// `home` is the data root (`--home` or [`DEFAULT_CIRIS_HOME`]); `key_id` is
    /// the federation key label (`--key-id` or [`DEFAULT_KEY_ID`]). Everything
    /// else is derived by convention or carries a baked default (the network knobs
    /// are overwritten from `config:*` at boot). No environment variable is read.
    pub fn from_home(home: PathBuf, key_id: String) -> Result<Self> {
        let data_dir = home.join("data");
        let identity_dir = home.join("identity");

        // Baked default; overwritten from config:* net.listen_addr at boot.
        let listen_addr = crate::config_reconcile::DEFAULT_LISTEN_ADDR
            .parse()
            .expect("baked DEFAULT_LISTEN_ADDR is a valid host:port");

        // Empty at `from_home`: reachability is sourced at boot from the baked
        // canonical records' envelope transport hints (CIRISPersist#381) + the
        // optional `config:* net.bootstrap_peers` override. No compiled-in IPs.
        let bootstrap_peers = Vec::new();

        // The keystore alias is the RAW `--key-id` label — it names the on-disk
        // sealed keystore blobs and MUST stay stable across boots (re-key risk).
        let keystore_alias = key_id.clone();

        // occurrence_id mirrors the wire identity. At `from_home` time the pubkey
        // is not yet known, so it seeds from the raw label; both `key_id` and
        // `occurrence_id` are replaced with the FSD-003 derived value at boot
        // (see `compose::serve_with_adapter`, CIRISServer#27).
        let occurrence_id = key_id.clone();

        Ok(Self {
            home,
            data_dir,
            identity_dir,
            listen_addr,
            bootstrap_peers,
            keystore_alias,
            key_id,
            occurrence_id,
            slices: Slices::default(),
            lens_store_min_gib: DEFAULT_LENS_STORE_MIN_GIB,
            diagnostics: false,
        })
    }

    /// Convenience: the baked-default node config (home = [`DEFAULT_CIRIS_HOME`],
    /// key_id = [`DEFAULT_KEY_ID`]). Used by the non-serve entry points
    /// (`identity create`) that don't take the serve flags.
    pub fn defaults() -> Result<Self> {
        Self::from_home(
            PathBuf::from(DEFAULT_CIRIS_HOME),
            DEFAULT_KEY_ID.to_string(),
        )
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("ciris_engine.db")
    }

    /// Persist's address of the store: the file of the store until 0.7.13. Since
    /// persist 64 what it holds is moved into the folder beside it at the first
    /// start ([`store_folder`]), and the address stays.
    pub fn dsn(&self) -> String {
        // Until Persist takes the old address for the new store too.
        #[cfg(feature = "ceg")]
        return format!("ceg://{}", store_folder(&self.db_path()).display());
        #[cfg(not(feature = "ceg"))]
        format!("sqlite:///{}", self.db_path().display())
    }

    /// The ed25519 seed both the persist Engine signer and the edge transport
    /// signer load — one federation identity per node (conventional path).
    pub fn seed_path(&self) -> PathBuf {
        self.identity_dir.join(SEED_FILENAME)
    }

    /// The Reticulum transport-tier dual-key identity (`<identity_dir>/<conventional>.rid`
    /// — 64-byte X25519‖Ed25519; distinct from the federation key). On first run
    /// the transport mints it here; an existing deployment's `*.rid` at this
    /// conventional path is adopted byte-identically (preserving the destination
    /// hash), archiving the original to `*.migrated-<ts>`.
    pub fn ret_identity_path(&self) -> PathBuf {
        self.identity_dir.join(RET_IDENTITY_FILENAME)
    }

    /// The conventional one-time claim-PIN sink path (`home/claim_pin`). On a
    /// fresh boot the PIN is ALSO written here (`0600`) for headless ops; it is
    /// never served over HTTP (see [`crate::auth::bootstrap`]).
    pub fn claim_pin_file(&self) -> PathBuf {
        self.home.join("claim_pin")
    }

    /// Storage dir for the hardware-backed transport-identity keystore
    /// (TPM-sealed blob when available; encrypted software blob otherwise).
    pub fn keyring_dir(&self) -> PathBuf {
        self.identity_dir.join("keyring")
    }

    /// The lens read-API HTTP address — the primary (RET) port + 1.
    /// The read API's address: the listen port + 1, on the API host if one
    /// was set ([`set_api_host`]), else on the listen address's IP.
    pub fn read_api_addr(&self) -> SocketAddr {
        SocketAddr::new(
            api_host().unwrap_or_else(|| self.listen_addr.ip()),
            self.listen_addr.port().saturating_add(1),
        )
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        use anyhow::Context;
        // A reset or wipe the last process could not finish (it held its own
        // store open) is finished HERE, before a folder is made or anything
        // in the home is opened: every entry that opens this home passes
        // through this function first.
        crate::system_data::finish_pending(self, crate::system_data::Start::NodeStart)?;
        std::fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("create {}", self.data_dir.display()))?;
        std::fs::create_dir_all(&self.identity_dir)
            .with_context(|| format!("create {}", self.identity_dir.display()))?;
        Ok(())
    }
}

/// Parse a sequence of `host:port` strings into [`SocketAddr`]s, skipping (and
/// warning on) any invalid entry — the same lenient parse the old env path used,
/// reused for both the baked default and the `config:*` boot read.
pub fn parse_bootstrap_peers(entries: impl IntoIterator<Item = String>) -> Vec<SocketAddr> {
    entries
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|p| !p.is_empty())
        .filter_map(|p| match p.parse::<SocketAddr>() {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::warn!(peer = %p, error = %e, "skipping invalid bootstrap peer (must be host:port)");
                None
            }
        })
        .collect()
}

/// Where this node listens for WebSocket links: what its owner set
/// (`net.listen_ws`, an empty list for nowhere), else, on a server install
/// ([`crate::host_kind::is_server_install`]) on its default mesh port, two
/// ports above it (4242 is the mesh, 4243 the read API). Never by itself
/// anywhere else, and not on a node whose ports were named for it: the
/// neighbouring one may be another node's.
#[must_use]
pub fn ws_listen(set: Option<&[String]>, tcp: SocketAddr, server_install: bool) -> Vec<SocketAddr> {
    if let Some(named) = set {
        return parse_bootstrap_peers(named.iter().cloned());
    }
    let default_port = crate::config_reconcile::DEFAULT_LISTEN_ADDR.rsplit(':').next().and_then(|p| p.parse().ok());
    if !server_install || Some(tcp.port()) != default_port {
        return Vec::new();
    }
    tcp.port().checked_add(2).map(|p| SocketAddr::new(tcp.ip(), p)).into_iter().collect()
}

/// The `ws://` and `wss://` URLs among `entries` (`net.bootstrap_ws`), each
/// once; anything else is skipped with a warning, so one bad line does not
/// keep a node off the mesh.
pub fn parse_bootstrap_ws(entries: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in entries {
        let url = e.trim();
        let host = url.strip_prefix("wss://").or_else(|| url.strip_prefix("ws://"));
        match host {
            _ if url.is_empty() => {}
            Some(h) if !h.is_empty() && !h.starts_with('/') => {
                if !out.iter().any(|o| o == url) {
                    out.push(url.to_owned());
                }
            }
            _ => tracing::warn!(peer = %url, "skipping invalid WebSocket peer (must be ws://host or wss://host)"),
        }
    }
    out
}

/// The host the read API binds, when it is not the mesh listen address's
/// (2026-12-14, Eric: a personal install keeps its HTTP API off the LAN). An
/// app that embeds the node (the agent on a phone or desktop, the desktop
/// app) binds it on loopback by default ([`crate::python`]); the standalone
/// binary keeps it on the listen address unless `--api-listen` says
/// otherwise, because a home server's clients on the LAN use it.
static API_HOST: std::sync::OnceLock<std::net::IpAddr> = std::sync::OnceLock::new();

/// Set the read API's host for this process (first call wins).
pub fn set_api_host(ip: std::net::IpAddr) {
    let _ = API_HOST.set(ip);
}

/// The read API's host, if one was set.
#[must_use]
pub fn api_host() -> Option<std::net::IpAddr> {
    API_HOST.get().copied()
}
/// Where the store that `db` is the address of lies since persist 64: the folder
/// beside it.
#[must_use]
pub fn store_folder(db: &std::path::Path) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push(".ceg");
    PathBuf::from(p)
}

