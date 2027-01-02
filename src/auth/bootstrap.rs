//! ROOT-user bootstrap + first-time-setup — the founder-becomes-SYSTEM_ADMIN flow
//! (CIRISServer#19).
//!
//! A faithful port of the agent's three-part ROOT story onto the `wa_cert`
//! substrate:
//!
//! 1. **Baked trust-anchor** — `bootstrap_if_needed` ([`service.py:bootstrap_if_needed`])
//!    loads a baked ROOT public-key seed on first boot when no ROOT WA exists and
//!    stores it as the federation root-of-trust. The PRIVATE key is held OFFLINE by
//!    the founder; the seed carries only the public anchor (the agent's
//!    `seed/root_pub.json`). It then ensures a SYSTEM WA exists as a CHILD of root
//!    (the agent's `_create_system_wa_certificate(root.wa_id)`).
//!
//! 2. **Auto-mint** — `auto_mint_root_if_needed` ([`routes/auth.py:_auto_mint_system_admin_if_needed`]):
//!    when an admin-eligible principal authenticates and holds no ROOT WaCert, mint
//!    it as a ROOT WaCert (the agent's `mint_wise_authority(role=ROOT)`), so the
//!    founder's identity resolves to `UserRole::SystemAdmin`.
//!
//! 3. **First-run claim** — `POST /v1/setup/root` (1-phase, SUBSTRATE-NATIVE):
//!    the literal first-time-setup flow for a FRESH node with NO baked seed. The
//!    claiming party is itself a node running the full substrate (JCS + hybrid
//!    signing), so it has ALREADY built + JCS-canonicalized + hybrid-SIGNED the
//!    `delegates_to(responsible user → THIS node, infra:*)` owner-binding with the
//!    USER's key. The body carries that complete
//!    [`SignedOwnerBinding`](super::ownership::SignedOwnerBinding); this handler
//!    verifies it (Strict, against the user's SUPPLIED pubkeys), registers the
//!    user's key (`identity_type "user"`), persists the genuinely user-signed
//!    `delegates_to`, and binds ROOT to the user — in ONE round-trip (no
//!    `/finalize`, no server-returned bytes-to-sign; the canonicalization +
//!    signing happen in the substrate on the CLAIMING side, never in any app). The
//!    claim is NodeCode-pinned (the claimant proves they reached the intended
//!    node) + claim-PIN-gated (operator presence) and first-run-only — once a ROOT
//!    exists the route is closed (409). The claiming side is driven by
//!    [`crate::claim_remote`] (`POST /v1/setup/claim-remote` on the LOCAL node).
//!
//! Why this makes `POST /v1/federation/peering` reachable: that route is gated by
//! [`federation_admin::require_owner`] on `UserRole::SystemAdmin` + `FullAccess`.
//! `WaRole::Root → UserRole::SystemAdmin` ([`roles::UserRole::from_wa_role`]), so
//! any of the three paths above gives the founder a ROOT WaCert whose session
//! resolves to the owner role — closing the owner-claim gap that blocked peering.
//!
//! ## wa_cert vs the agent's WACertificate
//!
//! The persist `WaCert` row CAN express everything this port needs: `role: Root`,
//! `parent_wa_id` + `parent_signature` (so the SYSTEM WA really is child-of-root),
//! `scopes: ["*"]`, `token_type: standard`, `active`. The one shape difference is
//! cosmetic: the agent's `root_pub.json` carries `scopes_json` (a JSON STRING) and
//! `active: 1` (an INT); persist's `WaCert` carries `scopes` (a JSON VALUE) and
//! `active: bool`. [`RootSeed`] deserializes the agent's exact on-disk shape and
//! converts, so an operator can drop the agent's `seed/root_pub.json` in verbatim.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::{Engine, HybridPolicy};
use crate::gone::persist::wa_cert::{TokenType, WaCert, WaRole};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::store;

/// The agent's `seed/root_pub.json` on-disk shape. Field-compatible with the
/// agent so its seed file drops in verbatim:
/// `scopes_json` is a JSON STRING (`"[\"*\"]"`), `active` is `0|1`, `created` is an
/// RFC-3339 instant (trailing `Z` accepted). All but `wa_id`/`name`/`role`/`pubkey`
/// are optional with agent-faithful defaults.
#[derive(Debug, Clone, Deserialize)]
pub struct RootSeed {
    /// The ROOT WA identifier (e.g. `wa-2025-06-14-ROOT00`).
    pub wa_id: String,
    /// Human-readable name (the agent bakes `"ciris_root"`).
    pub name: String,
    /// Role token — MUST be `root` for a trust anchor (rejected otherwise).
    #[serde(default = "default_role_token")]
    pub role: String,
    /// Base64/base64url Ed25519 public key — the offline-held founder anchor.
    pub pubkey: String,
    /// JWT kid (the agent bakes `"wa-jwt-root00"`).
    #[serde(default)]
    pub jwt_kid: Option<String>,
    /// Scopes as a JSON STRING (`"[\"*\"]"`) — the agent's `_json` column shape.
    #[serde(default)]
    pub scopes_json: Option<String>,
    /// RFC-3339 creation instant (`Z` or `+00:00`). Defaults to now if absent.
    #[serde(default)]
    pub created: Option<String>,
    /// Active flag as an INT (`0|1`) — the agent's SQLite shape. Defaults to active.
    #[serde(default = "default_active_int")]
    pub active: i64,
    /// Token-type token. The agent bakes `"standard"`.
    #[serde(default)]
    pub token_type: Option<String>,
}

fn default_role_token() -> String {
    "root".to_string()
}
fn default_active_int() -> i64 {
    1
}

/// How a bootstrap attempt resolved (for logging + the test assertions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapOutcome {
    /// A ROOT WaCert already existed — no-op (idempotent re-run).
    AlreadyBootstrapped,
    /// A baked seed was loaded and a ROOT WaCert was stored. **Server 0.5: never
    /// produced on the boot path** (which always takes the no-seed claim route);
    /// retained for an explicit seed-import tool ([`root_cert_from_seed`]).
    SeededRoot,
    /// No ROOT and no seed configured — first-run root-claim is available.
    NoSeedAvailable,
    /// Whether there is an owner could not be read ([`at_start`]): no claim is open.
    NotRead,
}

/// What a start makes of it. A record of a sign-in that cannot be read is an error of
/// the whole list (persist 64), and would otherwise keep the node, and the app with it,
/// from ever starting again. So it starts: [`is_first_run`] keeps setup shut for as long
/// as the list cannot be read, and no claim PIN is made. A bad seed still ends the start.
pub fn at_start(read: Result<BootstrapOutcome, BootstrapError>) -> Result<BootstrapOutcome, BootstrapError> {
    match read {
        Err(BootstrapError::Store(e)) => {
            tracing::error!(error = %e, "whether this node has an owner could not be read: it starts, and setup stays shut");
            Ok(BootstrapOutcome::NotRead)
        }
        other => other,
    }
}

/// Errors a bootstrap can surface (kept distinct from a clean no-op).
#[derive(Debug)]
pub enum BootstrapError {
    /// The seed file could not be read.
    Io(std::io::Error),
    /// The seed JSON was malformed.
    Parse(serde_json::Error),
    /// The seed declared a non-root role (a trust anchor MUST be root).
    NotRoot(String),
    /// A substrate store call failed.
    Store(store::StoreError),
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootstrapError::Io(e) => write!(f, "read root seed: {e}"),
            BootstrapError::Parse(e) => write!(f, "parse root seed: {e}"),
            BootstrapError::NotRoot(r) => write!(f, "root seed declares role {r:?}, not \"root\""),
            BootstrapError::Store(e) => write!(f, "store: {e}"),
        }
    }
}
impl std::error::Error for BootstrapError {}

impl From<store::StoreError> for BootstrapError {
    fn from(e: store::StoreError) -> Self {
        BootstrapError::Store(e)
    }
}

/// Parse `scopes_json` (a JSON STRING) into a JSON array, defaulting to `["*"]`
/// (the agent's root scope: full authority). A malformed string falls back to
/// `["*"]` rather than failing the trust-anchor load.
fn scopes_value(scopes_json: Option<&str>) -> serde_json::Value {
    match scopes_json {
        Some(s) => serde_json::from_str::<serde_json::Value>(s)
            .ok()
            .filter(|v| v.is_array())
            .unwrap_or_else(|| serde_json::json!(["*"])),
        None => serde_json::json!(["*"]),
    }
}

/// Parse the agent's `created` string (trailing `Z` → `+00:00`, as the agent
/// rewrites it) into a UTC instant. Falls back to `now` if absent/unparseable.
fn parse_created(created: Option<&str>) -> chrono::DateTime<chrono::Utc> {
    let Some(raw) = created else {
        return chrono::Utc::now();
    };
    let normalized = if let Some(stripped) = raw.strip_suffix('Z') {
        format!("{stripped}+00:00")
    } else {
        raw.to_string()
    };
    chrono::DateTime::parse_from_rfc3339(&normalized)
        .map(|t| t.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now())
}

/// Build a ROOT [`WaCert`] from a parsed seed (the trust-anchor row). `role` is
/// pinned to [`WaRole::Root`]; `token_type` to [`TokenType::Standard`]; `scopes`
/// to the seed's set (default `["*"]`). The pubkey is stored verbatim — it is the
/// founder's OFFLINE-held anchor, never a private key.
///
/// **Server 0.5: a pub utility for an explicit seed-import tool, NOT the boot
/// path** (which always takes the no-seed claim route). See [`load_seed_file`].
pub fn root_cert_from_seed(seed: &RootSeed) -> Result<WaCert, BootstrapError> {
    if seed.role != "root" {
        return Err(BootstrapError::NotRoot(seed.role.clone()));
    }
    let created = parse_created(seed.created.as_deref());
    Ok(WaCert {
        wa_id: seed.wa_id.clone(),
        name: seed.name.clone(),
        role: WaRole::Root,
        pubkey: seed.pubkey.clone(),
        jwt_kid: seed
            .jwt_kid
            .clone()
            .unwrap_or_else(|| format!("{}-jwt", seed.wa_id)),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: None,
        oauth_external_id: None,
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        parent_wa_id: None,
        parent_signature: None,
        scopes: scopes_value(seed.scopes_json.as_deref()),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Standard,
        created,
        last_login: None,
        active: seed.active != 0,
    })
}

/// Read + parse a `root_pub.json`-shaped seed file (the agent's shape).
///
/// **Server 0.5 (zero env): NOT called at boot.** A fresh node has no baked root —
/// it trusts `ciris-canonical` (per the constitution) and the founder claims ROOT
/// via the first-run `POST /v1/setup/root` (NodeCode + one-time PIN) flow. This
/// parser is retained as a pub utility (and for the seed-shape unit tests) so an
/// out-of-band tool can still read the agent's seed shape; the boot path no longer
/// pre-seeds a root from env or file.
pub fn load_seed_file(path: &Path) -> Result<RootSeed, BootstrapError> {
    let content = std::fs::read_to_string(path).map_err(BootstrapError::Io)?;
    serde_json::from_str(&content).map_err(BootstrapError::Parse)
}

/// Build a SYSTEM WA child-of-root row from a seeded ROOT (port of
/// `_create_system_wa_certificate`). Retained as a pub utility for an explicit
/// seed-import tool; **not called on the zero-env boot path** (which always takes
/// the no-seed claim route). See [`load_seed_file`].
pub fn system_wa_cert(root_wa_id: &str) -> WaCert {
    let now = chrono::Utc::now();
    WaCert {
        wa_id: "wa-system-00".to_string(),
        name: "ciris_system".to_string(),
        role: WaRole::Authority,
        // The substrate requires a non-empty pubkey. No keypair is minted on this
        // side — a deterministic placeholder marks the row as keyless (the fabric
        // is the single token issuer; this WA has no per-WA JWT).
        pubkey: format!("system-of:{root_wa_id}"),
        jwt_kid: "wa-jwt-system00".to_string(),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: None,
        oauth_external_id: None,
        oauth_links: None,
        veilid_id: None,
        auto_minted: true,
        parent_wa_id: Some(root_wa_id.to_string()),
        parent_signature: None,
        scopes: serde_json::json!(["*"]),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Standard,
        created: now,
        last_login: None,
        active: true,
    }
}

/// **`bootstrap_if_needed`** — the startup ROOT bootstrap.
///
/// **Server 0.5 (zero env): always the no-seed (claim) path.** The prior env-seed
/// pre-seed branch (`CIRIS_ROOT_SEED_PATH` / `CIRIS_ROOT_PUBKEY`+`CIRIS_ROOT_WA_ID`)
/// is DELETED. The behavior is now:
///   - if a ROOT WaCert already exists → no-op
///     ([`BootstrapOutcome::AlreadyBootstrapped`]), idempotent across reboots
///     (the agent's `has_root` short-circuit);
///   - otherwise → [`BootstrapOutcome::NoSeedAvailable`] (a clean no-op): the
///     node trusts `ciris-canonical` and the founder claims ROOT via the first-run
///     `POST /v1/setup/root` (NodeCode + one-time PIN) flow.
///
/// The serve-only-until-owned floor + the `require_owner_bound` gate are UNCHANGED
/// — this function only stopped pre-seeding a root from env.
///
/// `node_key_id` is THIS node's steward key — the anchor the owner-lockout
/// self-heal below reads the CEG owner-binding against.
pub async fn bootstrap_if_needed(
    engine: &Engine,
    node_key_id: &str,
) -> Result<BootstrapOutcome, BootstrapError> {
    // `list_by_role` returns only ACTIVE certs — mirrors the agent's `has_root`.
    let existing = store::list_by_role(engine, WaRole::Root, 1).await?;
    if !existing.is_empty() {
        tracing::debug!("root WA already present — bootstrap is a no-op (idempotent)");
        return Ok(BootstrapOutcome::AlreadyBootstrapped);
    }

    // ── Owner-lockout self-heal (CIRISServer#403) ────────────────────────────
    //
    // Zero ACTIVE roots with a LIVE owner-binding edge is a state no legitimate
    // flow produces: the claim activates the ROOT it mints, and the two
    // deliberate `set_active(false)` callers (api-key revoke, duplicate-pair
    // retirement) never touch an identity-derived ROOT. It IS what a pre-#403
    // logout left behind — logout deactivated the owner's cert — and without
    // this arm the node would fall through to NoSeedAvailable, mint a fresh
    // claim PIN, and reopen first-run on a node that HAS an owner.
    //
    // The CEG owner-binding is the source of truth for who owns this node, so
    // when it names an owner whose derived ROOT row exists but is inactive,
    // reactivate the row. This heals on the restart the operator performs
    // anyway — no PIN ceremony, no lossy re-claim, and a fresh node (no
    // binding, no row) still takes the NoSeedAvailable path untouched.
    if let Some(owner) = super::ownership::is_steward_bound(engine, node_key_id).await {
        let wa_id = root_wa_id_for_identity(&owner);
        if let Some(cert) = store::get(engine, &wa_id).await? {
            if cert.role == WaRole::Root && !cert.active {
                store::set_active(engine, &wa_id, true).await?;
                tracing::warn!(
                    wa_id = %wa_id,
                    owner = %owner,
                    "SELF-HEAL: this node's CEG owner-binding names an owner whose ROOT cert \
                     was INACTIVE with no other active root — the pre-history: #403 logout-deactivates-\
                     the-owner defect, or a hand-edit. Reactivated the owner's ROOT; first-run \
                     stays closed and no claim PIN is minted."
                );
                return Ok(BootstrapOutcome::AlreadyBootstrapped);
            }
        }
    }

    tracing::info!(
        "no ROOT owner — first-run root-claim available at POST /v1/setup/root \
         (NodeCode + one-time PIN); the node trusts ciris-canonical until claimed (Server 0.5)"
    );
    Ok(BootstrapOutcome::NoSeedAvailable)
}

/// **First-run signal** — `true` when this node has NO active ROOT owner yet.
///
/// The fabric analogue of the agent's `has_root`/`is_first_run`: an unclaimed node
/// (no ROOT WaCert) is still in first-run setup. The apex/setup routes
/// (`/v1/self/identity`, `/v1/setup/claim-remote`) are session-gated by
/// `require_owner` — but on a fresh node there is no owner to authenticate as yet
/// (and the ROOT minted by `/v1/setup/root` carries `password_hash: None`, so a
/// just-claimed owner has no session token at all). So those routes open during
/// first-run (localhost-only, see the loopback guard) and 409/401-close once a ROOT
/// exists. This mirrors the agent's `require_setup_mode` (setup routes available
/// ONLY during first-run). A store error fails CLOSED (`false` ⇒ keep the gate).
pub async fn is_first_run(engine: &Engine) -> bool {
    !is_owned(engine).await.unwrap_or(true)
}

/// Whether somebody owns this node (a ROOT is on it). `Err`: the store did not
/// answer, which each caller reads for its own side: [`is_first_run`] keeps the
/// setup routes shut, [`crate::proxy::UntilOwned`] keeps the agent's shut.
pub async fn is_owned(engine: &Engine) -> anyhow::Result<bool> {
    match store::list_by_role(engine, WaRole::Root, 1).await {
        Ok(roots) => Ok(!roots.is_empty()),
        Err(e) => {
            tracing::warn!(error = %e, "whether this node has an owner could not be read; setup and the agent's own routes stay shut");
            Err(anyhow::anyhow!("list_by_role(Root): {e}"))
        }
    }
}

/// True if `key_id` is admin-eligible: it appears in `admin_key_ids` (the
/// operator-declared allowlist). This is the fabric analogue of the agent's
/// `oauth_user.role == SYSTEM_ADMIN` eligibility check — on the federation side an
/// identity's eligibility is operator-declared, not OAuth-email-derived.
///
/// **Server 0.5 (zero env):** the allowlist is no longer read from
/// `CIRIS_ADMIN_KEY_IDS` / `CIRIS_ROOT_KEY_ID`. It is resolved at boot from the
/// `auth.admin_key_ids` config:* object and threaded into the self-login router as
/// state, then passed here.
pub fn is_admin_eligible(key_id: &str, admin_key_ids: &[String]) -> bool {
    admin_key_ids
        .iter()
        .map(|k| k.trim())
        .any(|k| !k.is_empty() && k == key_id)
}

/// **`auto_mint_root_if_needed`** — port of `routes/auth.py:_auto_mint_system_admin_if_needed`.
///
/// When `is_admin_eligible` and the identity holds NO active ROOT WaCert, mint
/// (upsert) a ROOT WaCert bound to `identity_key_id` so the founder's identity
/// resolves to `UserRole::SystemAdmin` (the agent's `mint_wise_authority(role=ROOT)`).
/// Idempotent: an existing ROOT bound to this identity is a no-op. Returns `true`
/// iff a fresh ROOT WaCert was minted. Never panics — a store failure is surfaced
/// as `Err` and the caller (a login path) logs + continues (the agent's
/// `except: warn(...); user can mint manually`).
pub async fn auto_mint_root_if_needed(
    engine: &Engine,
    identity_key_id: &str,
    is_admin: bool,
) -> Result<bool, store::StoreError> {
    if !is_admin {
        return Ok(false);
    }
    // THE IDENTITY MAY ALREADY BE ROOT ITSELF — check that FIRST.
    //
    // The OAuth path hands us a cert whose role was determined SystemAdmin, and
    // `resolve_oauth_user` writes it with `WaRole::Root` BEFORE this runs. The
    // guard below asks only whether the DERIVED `wa-root-…` id exists, which is
    // a different question, so it minted a SECOND ROOT on the same node —
    // carrying `oauth_provider: None`, the exact shape CIRISServer#384 was
    // about, and tripping `setup/root`'s "root already claimed; first-run setup
    // is closed" so the node could never be owner-bound afterwards.
    //
    // One name, two axes: "is there a root FOR this identity" is not "does this
    // derived id exist". Found by a live first OAuth sign-in leaving two ROOT
    // rows behind.
    if let Some(self_cert) = store::get(engine, identity_key_id).await? {
        if self_cert.role == WaRole::Root && self_cert.active {
            tracing::debug!(
                identity = %identity_key_id,
                "auto-mint ROOT: identity is ALREADY an active ROOT — no-op"
            );
            return Ok(false);
        }
    }
    let wa_id = root_wa_id_for_identity(identity_key_id);
    // Already minted (active ROOT bound to this identity) ⇒ no-op.
    if let Some(existing) = store::get(engine, &wa_id).await? {
        if existing.role == WaRole::Root && existing.active {
            return Ok(false);
        }
    }
    let now = chrono::Utc::now();
    let cert = WaCert {
        wa_id: wa_id.clone(),
        name: format!("root:{identity_key_id}"),
        role: WaRole::Root,
        // The founder's federation key IS the pubkey/anchor for this ROOT cert.
        pubkey: identity_key_id.to_string(),
        jwt_kid: format!("{wa_id}-jwt"),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: None,
        oauth_external_id: None,
        oauth_links: None,
        veilid_id: None,
        auto_minted: true,
        parent_wa_id: None,
        parent_signature: None,
        scopes: serde_json::json!(["*"]),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Standard,
        created: now,
        last_login: Some(now),
        active: true,
    };
    store::upsert(engine, cert).await?;
    tracing::info!(
        identity = %identity_key_id,
        wa_id = %wa_id,
        "auto-minted admin-eligible identity as ROOT WaCert (founder → SYSTEM_ADMIN)"
    );
    Ok(true)
}

/// The deterministic ROOT `wa_id` an identity's auto-mint / first-run claim binds
/// to. Deterministic so the mint is idempotent across logins (re-deriving the same
/// id) — the agent keys its mint on `oauth_user.user_id` the same way.
/// Test seam for the derivation gate (`tests/owner_is_the_identity.rs`).
#[doc(hidden)]
pub fn test_support_root_wa_id(identity_key_id: &str) -> String {
    root_wa_id_for_identity(identity_key_id)
}

pub(crate) fn root_wa_id_for_identity(identity_key_id: &str) -> String {
    format!("wa-root-{identity_key_id}")
}

// ─── One-time CLAIM PIN — the operator-presence secret (console-only) ─────────

/// Crockford base32 alphabet (excludes I, L, O, U to stay operator-typable —
/// no visual confusion with 1/0 and no accidental words).
const CLAIM_PIN_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Number of PIN characters (rendered as two dash-separated groups of 4).
const CLAIM_PIN_LEN: usize = 8;

/// Generate a cryptographically-random, operator-typable one-time claim PIN —
/// [`CLAIM_PIN_LEN`] Crockford-base32 chars rendered `XXXX-XXXX`.
///
/// This is the **operator-presence secret** that gates the first-run ownership
/// claim. It closes the hole that the NodeCode alone is a PUBLIC, freely-shareable
/// handle (served by `GET /v1/federation/node-code`): knowing the NodeCode is not
/// enough — the claimant must ALSO present this PIN, which is printed ONLY to the
/// node's console/log on a fresh boot and NEVER exposed via any HTTP route.
///
/// Sourced from `getrandom` (the OS CSPRNG). Rejection-free: the alphabet is
/// exactly 32 chars, so each random byte maps to one symbol via a 5-bit mask with
/// zero modulo bias.
pub fn generate_claim_pin() -> String {
    let mut bytes = [0u8; CLAIM_PIN_LEN];
    ciris_crypto::random::fill(&mut bytes).expect("CSPRNG for the one-time claim PIN");
    let mut chars: Vec<char> = bytes
        .iter()
        .map(|b| CLAIM_PIN_ALPHABET[(b & 0x1F) as usize] as char)
        .collect();
    // Render as two dash-separated groups of 4 (XXXX-XXXX) for typability.
    chars.insert(4, '-');
    chars.into_iter().collect()
}

/// Print the unmissable "OWNERSHIP UNCLAIMED" banner at startup — the NodeCode (a
/// PUBLIC handle) PLUS the one-time claim PIN (the console-only operator-presence
/// secret). When `pin_file` is `Some`, ALSO writes the PIN to that path (`0600`)
/// for headless ops (Server 0.5: the conventional `home/claim_pin` path, NOT an
/// env). The PIN is NEVER served over HTTP.
/// In-process, single-slot holder for the first-run claim PIN (CIRISServer#277).
///
/// On the **agent-embedded (fold) topology** — Android/Chaquopy — the embedding
/// process IS the console: it launches the node in-process via
/// `serve_with_python_adapter`, owns its home and stdout, and is precisely the
/// party the operator-presence PIN is minted for. But the console-only banner may
/// never become observable *bytes* on that topology (the rust daily file sink can
/// be 0-byte at compose time, and the banner reaches neither logcat nor
/// `<home>/logs/*`), so a log-scrape capture is unreliable. We therefore ALSO
/// stash the freshly-minted PIN here, in memory, the instant it is announced.
///
/// This holder is **IN-PROCESS ONLY** — never serialized, never returned over any
/// HTTP route, and gone when the process exits. It preserves the "PIN is never on
/// the wire" security model: the only reader is the embedding host in the same
/// address space, reached via the `first_run_claim_pin()` PyO3 accessor. The
/// getter is a non-consuming peek (not one-shot) so the host can poll for it and
/// retry the claim idempotently; the value simply dies with the process.
static FIRST_RUN_CLAIM_PIN: Mutex<Option<String>> = Mutex::new(None);

/// Stash the just-minted first-run claim PIN for in-process retrieval by the
/// embedding host (CIRISServer#277). Called from `announce_ownership_unclaimed`
/// so the PIN is captured on the SAME path that prints the banner.
fn stash_first_run_claim_pin(pin: &str) {
    if let Ok(mut slot) = FIRST_RUN_CLAIM_PIN.lock() {
        *slot = Some(pin.to_string());
    }
}

/// Retrieve (without consuming) the first-run claim PIN minted this boot, or
/// `None` when the node already has a ROOT owner (no PIN minted) or the value has
/// not been announced yet. IN-PROCESS ONLY — the accessor for the embedding host
/// on the agent-fold topology, where the app is the console. Never expose this
/// over HTTP.
pub fn first_run_claim_pin() -> Option<String> {
    FIRST_RUN_CLAIM_PIN
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

pub fn announce_ownership_unclaimed(node_code: &str, claim_pin: &str, pin_file: Option<PathBuf>) {
    // Capture into the in-process holder FIRST (CIRISServer#277) — before the
    // banner and the optional file write, both of which can fail to become
    // readable bytes on the embedded (Chaquopy) topology. The embedding host is
    // the intended recipient and reads it via `first_run_claim_pin()`.
    stash_first_run_claim_pin(claim_pin);

    // The PIN is a FILE on disk, never a log line (Eric, 2026-10-15, via
    // CIRISAgent#1277): the tracing sink is a persisted `ciris-server.log`, and
    // a one-time secret that sits in a log file outlives its one use. The file
    // is written FIRST so the banner can name it; the banner carries the PATH
    // (as `GET /v1/setup/status` already does — `claim_pin_file`), and the value
    // reaches an operator only through that 0600 file or, on the embedded
    // topology, the in-process accessor.
    let where_to_find_it: String = match pin_file {
        Some(path) => match write_pin_file(&path, claim_pin) {
            Ok(()) => {
                tracing::info!(pin_file = %path.display(), "one-time claim PIN written to file (0600; consumed on the first successful claim)");
                format!("read it from {} (0600 file)", path.display())
            }
            Err(e) => {
                tracing::warn!(pin_file = %path.display(), error = %e, "could not write the claim PIN file — the PIN is reachable only in-process (first_run_claim_pin())");
                "the PIN file could not be written; the embedding host reads first_run_claim_pin()"
                    .to_string()
            }
        },
        None => "in-process only: the embedding host reads first_run_claim_pin()".to_string(),
    };

    tracing::warn!(
        "\n\
         ╔══════════════════════════════════════════════════════════════════════╗\n\
         ║  OWNERSHIP UNCLAIMED — this node has no ROOT owner yet.               ║\n\
         ║                                                                      ║\n\
         ║  To claim ownership (POST /v1/setup/root), present BOTH:             ║\n\
         ║                                                                      ║\n\
         ║    NodeCode : {node_code}\n\
         ║    CLAIM PIN: {where_to_find_it}\n\
         ║                                                                      ║\n\
         ║  The NodeCode is a PUBLIC handle (GET /v1/federation/node-code).     ║\n\
         ║  The PIN is the operator-presence secret: a one-time FILE, never a   ║\n\
         ║  log line and never over HTTP; it is consumed on the first claim.    ║\n\
         ╚══════════════════════════════════════════════════════════════════════╝"
    );
}

// ─── POST /v1/setup/root — the first-run root-claim route ────────────────────

#[derive(Clone)]
struct SetupState {
    engine: Arc<Engine>,
    policy: HybridPolicy,
    /// THIS node's federation `key_id` — the identity the supplied NodeCode must
    /// pin (the out-of-band bootstrap handle, CEG §0.10).
    node_key_id: String,
    /// THIS node's raw Ed25519 pubkey (base64) — the second half of the NodeCode
    /// identity pin.
    node_pubkey_ed25519_base64: String,
    /// The one-time claim PIN minted on a fresh (unclaimed) boot — the
    /// operator-presence secret. `Some(pin)` while unclaimed-and-armed; set to
    /// `None` once a ROOT exists at boot (already claimed → no PIN), or CLEARED on
    /// the first successful claim (consume-once; no replay). Held behind a `Mutex`
    /// so the claim handler can take it. NEVER reachable via any HTTP route.
    claim_pin: Arc<Mutex<Option<String>>>,
    /// The durable claim-PIN file (`<home>/claim_pin`), if one was written. Deleted
    /// on the first successful claim so the one-time secret does not linger on disk.
    claim_pin_file: Option<std::path::PathBuf>,
    /// 0.7.7: the owned nodes, worked out once for all who ask at the same time
    /// (`crate::shared_read`).
    answers: Arc<crate::shared_read::SharedAnswers>,
}

/// The 1-phase first-run ROOT-claim request body — the NodeCode identity-pin
/// (CEG §0.10) PLUS a COMPLETE, already-user-signed owner-binding.
///
/// The claim is SUBSTRATE-NATIVE and 1-phase: the claiming party is itself a node
/// running the full substrate, so it has already built + JCS-canonicalized +
/// hybrid-SIGNED the `delegates_to(user → THIS node, infra:*)` owner-binding with
/// the responsible USER's key ([`ownership::build_signed_owner_binding`]). This
/// body carries that complete [`SignedOwnerBinding`](ownership::SignedOwnerBinding);
/// the handler verifies + persists it ([`ownership::apply_signed_owner_binding`])
/// and binds ROOT — no second round-trip, no server-returned bytes-to-sign.
///
/// The claimant MUST prove they reached the INTENDED node (the one whose NodeCode
/// they hold out-of-band) by supplying that node's identity. Either form is
/// accepted: the full `CIRIS-V1-...` `node_code` string (decoded server-side), OR
/// the decoded `key_id` + `pubkey_ed25519_base64` pair directly.
#[derive(Debug, Deserialize, Default)]
struct SetupRootRequest {
    /// The node's full `CIRIS-V1-...` NodeCode string (dashes/whitespace/case
    /// tolerated). When present it is decoded and takes precedence.
    #[serde(default)]
    node_code: Option<String>,
    /// The node's federation `key_id` (the decoded pin half), when not supplying
    /// the full `node_code`.
    #[serde(default)]
    key_id: Option<String>,
    /// The node's raw Ed25519 pubkey (base64) — the other decoded pin half.
    #[serde(default)]
    pubkey_ed25519_base64: Option<String>,
    /// The cohort scope the responsible party claims this node under — one of
    /// `self` / `family` / `community` (CC 4.4.3.4.1 cohort scopes). REQUIRED:
    /// it records the membership-standing tier the owner-binding covers.
    /// Validated against the closed set; anything else → `400`.
    #[serde(default)]
    cohort_scope: Option<String>,
    /// The COMPLETE, already-user-signed owner-binding — the
    /// `delegates_to(user → THIS node, infra:*)` envelope + the user's hybrid
    /// signatures + the user's `key_id` + pubkeys
    /// ([`ownership::SignedOwnerBinding`]). REQUIRED: the claim is verified +
    /// persisted directly from it (the receiver never canonicalizes/signs on the
    /// user's behalf — the claiming node already did, in its substrate).
    #[serde(default)]
    owner_binding: Option<super::ownership::SignedOwnerBinding>,
    /// The one-time CLAIM PIN printed to THIS node's console/log on a fresh boot —
    /// the operator-presence secret (CONSOLE-ONLY; never served over HTTP). It is
    /// verified (constant-time) against the boot PIN before ROOT is bound, and
    /// consumed on success. REQUIRED.
    #[serde(default)]
    claim_pin: Option<String>,
    /// OPTIONAL owner login password. When present, the bound ROOT cert is given a
    /// `password_hash` so the owner can obtain a SYSTEM_ADMIN **session** via
    /// `POST /v1/auth/login` (the claim-minted ROOT otherwise has no password and
    /// no session path — which is what the device-auth grant's `approve` needs).
    /// Set ONLY on a loopback self-claim (the wizard supplies the account
    /// password); never required, never echoed.
    #[serde(default)]
    owner_password: Option<String>,
    /// OPTIONAL friendly owner username (e.g. `eric`) — stamped as the ROOT cert's
    /// `name` so the owner can log in with it (resolved via [`super::store::resolve_login`])
    /// instead of the derived `wa_id`. Loopback self-claim only.
    #[serde(default)]
    owner_username: Option<String>,
    /// OPTIONAL OAuth identity of the claiming owner — the `(provider, subject)`
    /// pair from the Google/Apple sign-in the wizard already completed.
    ///
    /// **This is the OAuth owner's ONLY session path (CIRISServer#384).** The
    /// claim installs the ROOT cert and ROTATES the setup bearer, so every later
    /// `:4243` call 401s by design and the sole way back is `/v1/auth/login`.
    /// A password owner supplies [`Self::owner_password`]; an OAuth owner has no
    /// password, so before this the claim succeeded and the owner could then
    /// authenticate to nothing — age band and announce were silently skipped
    /// while `completeSetup` still reported success.
    ///
    /// Binding the pair HERE (rather than adding an OAuth login route) is what
    /// closes it: [`super::oauth`] already resolves a login through
    /// `store::get_by_oauth` BEFORE minting anything, so a ROOT cert carrying the
    /// pair is found and returned, and `WaRole::Root` maps to `SystemAdmin`. The
    /// owner signs in with Google and lands on the owner session — no new route,
    /// no new secret, no token echoed out of the claim.
    ///
    /// SAFETY: no more privileged than `owner_password`. Reaching here already
    /// required the console-only claim PIN plus a user-signed owner-binding, and
    /// an identifier is not a credential — binding a subject the claimant cannot
    /// authenticate as locks THEM out (they must still prove it to the provider),
    /// it does not grant them anything. Both fields must be present or neither is
    /// stored; a half-pair would write a row the partial unique index cannot key.
    #[serde(default)]
    owner_oauth_provider: Option<String>,
    /// The provider's stable subject id (`sub`) for the claiming owner. Paired
    /// with [`Self::owner_oauth_provider`] — see that field for why this exists.
    #[serde(default)]
    owner_oauth_external_id: Option<String>,
    /// OPTIONAL — the CLAIMING node's self-signed key record (CIRISServer#678).
    /// A second device claimed through `claim-remote` otherwise never learns the
    /// key of the device that approved it, so that device's first replication
    /// round arrives from a stranger and is dropped. Admitted after the claim
    /// through the peering route's fail-secure gate (`peer::register_peer_key`:
    /// hybrid proof-of-possession verified, accord holders refused); a record
    /// that fails is logged and the claim still stands. Admitting a key is a
    /// directory entry, not a grant: nothing replicates to it until an
    /// owner-binding or a consent names it.
    #[serde(default)]
    claimer_key_record: Option<crate::gone::persist::federation::types::SignedKeyRecord>,
    /// OPTIONAL — the fedID behind a roster-key signer (CIRISServer#806): its key
    /// record and the occurrence row(s) naming the binding's signer under it.
    /// Admitted only for THAT signer and only after the PIN, each through
    /// persist's own verifying gate, so `owner_of` resolves the binding to the
    /// fedID at claim time instead of to the roster key.
    #[serde(default)]
    owner_roster_proof: Option<crate::claim_remote::RosterProof>,
}

/// The 1-phase `POST /v1/setup/root` response — ROOT bound + the USER-SIGNED
/// owner-binding persisted.
#[derive(Debug, Serialize)]
struct SetupRootResponse {
    /// The ROOT `wa_id` that was claimed.
    wa_id: String,
    /// The claiming federation identity (`key_id`) — the RESPONSIBLE PARTY.
    identity_key_id: String,
    /// The cohort scope the node was claimed under (`self` / `family` /
    /// `community`).
    cohort_scope: String,
    /// The bridged API role (`SYSTEM_ADMIN`), derived from the owner-binding.
    role: String,
    /// The USER-SIGNED owner-binding `delegates_to(user → node, infra:*)`
    /// attestation id (the CC 3.2 responsible-party binding that was persisted).
    owner_binding_attestation_id: String,
    /// **The owner's session, minted BY the claim** (CIRISServer#393).
    ///
    /// A claim proves ownership — with a one-time PIN and a hybrid signature over
    /// the owner-binding, which is strictly stronger evidence than any password.
    /// Making the caller then go and authenticate is asking them to prove again,
    /// more weakly, what they just proved.
    ///
    /// It also could not be done at all by an OAuth owner. The wizard's remaining
    /// steps — age band, federation announce, replication consent — need an owner
    /// session, and it only knew how to obtain one by POSTing a username and
    /// password. An OAuth owner HAS no password, so `owner_login` was SKIPPED, and
    /// with it every step that depended on it:
    ///
    /// ```text
    /// claim_accepted role=SYSTEM_ADMIN waId=wa-root-eric-moore-v2-…
    /// owner_login SKIPPED (waId_present=true password_present=false)
    /// set_age SKIPPED · announce SKIPPED · federation_consent SKIPPED
    /// claim_settled claimed=true login=false
    /// ```
    ///
    /// The node claimed successfully and the app fell back to the login screen —
    /// the same "succeeded into a dead end" shape CIRISServer#384 was about, one
    /// step later in the flow. Handing back the session closes it for EVERY owner,
    /// password or OAuth, because the claim is the authentication.
    /// Flattened so the wire shape is exactly what `/v1/auth/login` and the
    /// native token exchanges return — one shape, one issuance point
    /// ([`super::session::SessionGrant`]), no fifth copy of the token policy.
    ///
    /// `None` when ANOTHER device made the claim (CIRISServer#678): the session
    /// is this device's, so it stays here for the local wizard to collect
    /// (`POST /v1/setup/claimed-session`) instead of travelling back through the
    /// device that approved it.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    session: Option<super::session::SessionGrant>,
    /// `"local"` when the session was kept for this device's wizard rather than
    /// returned (see [`Self::session`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    session_pickup: Option<&'static str>,
    /// Whether the claiming node's key record (when it sent one) was admitted
    /// here — `None` when it sent none (CIRISServer#678).
    #[serde(skip_serializing_if = "Option::is_none")]
    claimer_key_admitted: Option<bool>,
    /// The trust roots in force here whose acceptance was withdrawn
    /// (CIRISServer#1079). The claim does not write them back: the node does
    /// not count them until the owner accepts one again, an explicit act.
    /// Omitted when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    trust_roots_withdrawn: Vec<String>,
}

// The cohort scopes an owner-binding may carry (all seven, CC 3.2) —
// single-sourced with the initiator side at `crate::claim_remote::COHORT_SCOPES`
// so the receiver and initiator can never drift.
use crate::claim_remote::{cohort_scopes_listed, COHORT_SCOPES};

/// Validate the claimed cohort scope against [`COHORT_SCOPES`]. Returns the
/// normalized (trimmed) value, or `Err(response)` (a `400`) when absent/invalid.
/// The error is boxed (`result_large_err`) — an axum `Response` is large and
/// this is the cold/reject path.
fn validate_cohort_scope(req: &SetupRootRequest) -> Result<String, Box<Response>> {
    let Some(raw) = req.cohort_scope.as_deref() else {
        return Err(Box::new(super::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "auth.claim.cohort_missing",
            format!(
                "first-run ROOT claim must carry `cohort_scope` (one of {})",
                cohort_scopes_listed()
            ),
        )));
    };
    let v = raw.trim();
    if COHORT_SCOPES.contains(&v) {
        Ok(v.to_string())
    } else {
        Err(Box::new(super::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "auth.claim.cohort_invalid",
            format!(
                "invalid cohort_scope {v:?} — must be one of {}",
                cohort_scopes_listed()
            ),
        )))
    }
}

/// Verify the NodeCode identity-pin in the signed claim body matches THIS node's
/// steward identity (CEG §0.10). Accepts either the full `node_code` string or the
/// decoded `key_id` + `pubkey_ed25519_base64` pair. Returns `None` on a match;
/// `Some(response)` (a `400` to short-circuit) when the pin is absent,
/// undecodable, or names a different node.
fn verify_node_code_pin(st: &SetupState, req: &SetupRootRequest) -> Option<Response> {
    // Resolve the (key_id, pubkey) pin from the request: prefer the full NodeCode.
    let (claim_key_id, claim_pubkey) = if let Some(code) = req.node_code.as_deref() {
        // Route through verify's `fedcode` — the REFERENCE codec (CIRISServer#29) —
        // so the auth-bootstrap NodeCode pin can never silently diverge from the
        // wire spec. `fedcode::decode` round-trips legacy `CIRIS-V1-` codes; the
        // nodecode↔fedcode cross-fidelity test pins them byte-for-byte.
        match ciris_verify_core::fedcode::decode(code) {
            Ok(fc) => (fc.key_id, fc.pubkey_ed25519_base64),
            Err(e) => {
                return Some(super::refusal::refuse(
                    StatusCode::BAD_REQUEST,
                    "auth.claim.node_code_invalid",
                    format!("supplied NodeCode is undecodable: {e}"),
                ))
            }
        }
    } else if let (Some(k), Some(p)) = (req.key_id.as_deref(), req.pubkey_ed25519_base64.as_deref())
    {
        (k.to_string(), p.to_string())
    } else {
        return Some(super::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "auth.claim.node_code_missing",
            "first-run ROOT claim must pin this node's identity: supply `node_code` \
             (CIRIS-V1-...) or `key_id` + `pubkey_ed25519_base64`",
        ));
    };

    if claim_key_id != st.node_key_id || claim_pubkey != st.node_pubkey_ed25519_base64 {
        return Some(super::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "auth.claim.wrong_node",
            "The claim reached a different device than the one your code is for, so nothing was claimed. Check the code, then try again.",
        ));
    }
    None
}

/// Verify the one-time CLAIM PIN in the signed claim body against the boot PIN
/// held in [`SetupState`], using a CONSTANT-TIME comparison (no early-return on
/// first-byte mismatch, no length-leaking shortcut beyond the unavoidable
/// length-equality flag). Returns `None` on a match; `Some(401)` when the PIN is
/// absent, when no boot PIN is armed (already-claimed / mis-bootstrapped node), or
/// when it does not match. The PIN is the operator-presence secret: it is printed
/// ONLY to the console and is NEVER served over any HTTP route.
fn verify_claim_pin(st: &SetupState, req: &SetupRootRequest) -> Option<Response> {
    // The armed boot PIN. A missing/cleared PIN means the route must not admit a
    // claim (node already claimed at boot, or PIN already consumed) → reject.
    let armed = match st.claim_pin.lock() {
        Ok(g) => g.clone(),
        Err(_) => None,
    };
    let Some(expected) = armed else {
        return Some(super::refusal::refuse(
            StatusCode::UNAUTHORIZED,
            "auth.claim.not_armed",
            "this node is not armed for a first-run claim (no one-time PIN) — \
             ownership may already be claimed",
        ));
    };

    let Some(supplied) = req.claim_pin.as_deref() else {
        return Some(super::refusal::refuse(
            StatusCode::UNAUTHORIZED,
            "auth.claim.pin_missing",
            "first-run ROOT claim must carry `claim_pin` (the one-time PIN printed \
             on this node's console at boot)",
        ));
    };

    // Constant-time equality over the raw bytes. `subtle::ConstantTimeEq` requires
    // equal-length slices to compare byte-by-byte; a length difference is folded in
    // WITHOUT an early return so the path does not short-circuit on first mismatch.
    let a = supplied.as_bytes();
    let b = expected.as_bytes();
    let len_ok = a.len() == b.len();
    // Pad/truncate the supplied bytes to the expected length so `ct_eq` always runs
    // over `expected.len()` bytes (a mismatched length still does full work, then
    // the `len_ok` flag forces the result false).
    let mut padded = vec![0u8; b.len()];
    for (i, slot) in padded.iter_mut().enumerate() {
        *slot = if i < a.len() { a[i] } else { 0 };
    }
    let bytes_eq: bool = padded.ct_eq(b).into();
    if len_ok && bytes_eq {
        return None;
    }
    Some(super::refusal::refuse(
        StatusCode::UNAUTHORIZED,
        "auth.claim.pin_invalid",
        "invalid one-time claim PIN",
    ))
}

/// **Is the node's sole ROOT an OAuth placeholder this claim may ADOPT?**
/// (CIRISServer#391)
///
/// # The collision this resolves
///
/// Signing in with Google on an unclaimed node mints a ROOT keyed to the auth
/// pair (`oauth-<provider>-<external_id>`, `oauth.rs`). The wizard then completes
/// setup by CLAIMING the node with the owner's federation identity — and the
/// claim was refused, `409 root already claimed`, because a ROOT existed. Two
/// paths both claiming the node, and the refusal could not tell "claimed by
/// someone else" from "claimed by the very human standing here". The app fell
/// back to local login with the fed-ID already imported and nothing bound.
///
/// # Why the identity wins
///
/// OAuth is a DOOR: it proves the human controls an email, carries no key
/// material, and is revocable by a third party. The federation identity is WHO
/// THEY ARE: it signs CEG rows and is the `from` of the node's
/// `ownership:responsible_party:node:v1` edge. So the owner record must be named
/// after the person ([`root_wa_id_for_identity`]) and merely CARRY the pair as
/// one way in — which is exactly what this route already does, and what
/// canonical-server-1 has in production. A ROOT named after the door is the
/// placeholder, not the owner.
///
/// # The rule, deliberately narrow
///
/// Adoptable IFF the node's ROOT set is EXACTLY ONE cert that is not
/// identity-derived (its `wa_id` is not `wa-root-…`) and carries an OAuth pair.
/// Anything else — a real identity-derived owner, several ROOTs, a password
/// account — still refuses. This can only ever REPLACE a placeholder minted by a
/// door on THIS node during first-run; it can never displace an owner.
///
/// First-run authorization is unchanged: the claim PIN still proves physical
/// possession, and the route is still loopback-gated. This decides what a
/// SUCCESSFUL claim does about a placeholder, never who may claim.
async fn adoptable_oauth_placeholder(engine: &Engine) -> Option<crate::gone::persist::wa_cert::WaCert> {
    let roots = store::list_by_role(engine, WaRole::Root, 8).await.ok()?;
    let [only] = roots.as_slice() else {
        return None;
    };
    let identity_derived = only.wa_id.starts_with("wa-root-");
    let has_pair = only.oauth_provider.is_some() && only.oauth_external_id.is_some();
    (!identity_derived && has_pair).then(|| only.clone())
}

/// `POST /v1/setup/root` — first-time-setup ROOT claim for a FRESH node with no
/// baked seed. **1-phase + SUBSTRATE-NATIVE.**
///
/// # The responsible-party model (CC 4.4.3.5 + CC 3.2 + CC 1.13.5)
///
/// A fabric node is `node`-role and MUST NOT have agency ("infrastructure must
/// not have agency", CC 1.13.5). This claim establishes a RESPONSIBLE PARTY (a
/// `user`-role identity), not an agency partnership.
///
/// # 1-phase claim — the client is itself a node (it HAS JCS)
///
/// The claiming party runs the full substrate, so it has ALREADY built +
/// JCS-canonicalized + hybrid-SIGNED the `delegates_to(user → THIS node, infra:*)`
/// owner-binding with the responsible USER's key
/// ([`ownership::build_signed_owner_binding`]). The body carries that COMPLETE
/// [`SignedOwnerBinding`](super::ownership::SignedOwnerBinding) — the envelope +
/// the user's hybrid signatures + the user's `key_id` + pubkeys. This handler
/// verifies + persists it ([`ownership::apply_signed_owner_binding`]) and binds
/// ROOT in ONE round-trip. There is NO server-returned bytes-to-sign and NO
/// `/finalize` — the canonicalization + signing happened in the substrate on the
/// CLAIMING side, never in any app.
///
/// Any `agency:*` (or legacy agency) scope in the owner-binding is REJECTED
/// (`400`) — a node delegation literally cannot carry agency (the CC 1.13.5
/// wire-checkable invariant). The AGENT's joint-agency partnership stays in the
/// agent, NOT here.
///
/// # Security model — independent gates
///
/// 1. **First-run only** — allowed ONLY when no ROOT WaCert exists; after a ROOT
///    exists the route returns `409 Conflict` (no silent re-claim).
/// 2. **NodeCode identity-pin (CEG §0.10)** — the claim MUST carry THIS node's
///    own NodeCode (or its decoded `key_id` + `pubkey_ed25519_base64`), verified
///    against the node's actual steward identity — proving the claimant reached
///    the INTENDED node, not a spoof.
/// 3. **One-time CLAIM PIN (operator-presence)** — the claim MUST carry the
///    `claim_pin` printed to THIS node's console on a fresh boot, verified
///    CONSTANT-TIME against the boot PIN. The PIN is NEVER served over HTTP, so it
///    proves operator-level console access. Consumed on a fully-successful claim.
/// 4. **User-signed owner-binding (the claim authority)** — the
///    [`SignedOwnerBinding`](super::ownership::SignedOwnerBinding) is validated +
///    its USER hybrid signature verified over the JCS-canonical bytes of its
///    envelope against the user's SUPPLIED pubkeys (Strict). The user's key is
///    then registered (`identity_type "user"`) and the GENUINELY USER-SIGNED
///    `delegates_to` is persisted ([`ownership::apply_signed_owner_binding`]).
///    Then ROOT is bound to the responsible user → `SYSTEM_ADMIN`.
///
/// # Wire contract
///
/// `POST /v1/setup/root`, body (JSON):
/// ```json
/// {
///   "node_code": "CIRIS-V1-...",
///   "cohort_scope": "self|family|community|affiliations|species|biosphere|federation",
///   "claim_pin": "XXXX-XXXX",
///   "owner_binding": {
///     "envelope": { ...the delegates_to(user -> node, infra:*) envelope... },
///     "attesting_key_id": "<the responsible user key_id>",
///     "ed25519_pubkey_b64": "...",
///     "ml_dsa_65_pubkey_b64": "...",
///     "ed25519_sig_b64": "<user sig over JCS(envelope)>",
///     "ml_dsa_65_sig_b64": "<user sig over JCS(envelope)>"
///   }
/// }
/// ```
/// No `x-ciris-*` headers: the proof is the user's hybrid signature INSIDE the
/// owner-binding (over the envelope's canonical bytes), verified against the
/// user's supplied pubkeys. (`node_code` may instead be supplied as the decoded
/// `key_id` + `pubkey_ed25519_base64` pair at the top level.)
///
/// Response (`201 Created`): `{ wa_id, identity_key_id, cohort_scope, role,
/// owner_binding_attestation_id }`.
async fn setup_root(State(st): State<SetupState>, body: axum::body::Bytes) -> Response {
    // (1) Closed once a ROOT exists — checked FIRST so an unsigned probe against an
    //     already-claimed node still gets the clear 409 (no re-claim).
    let placeholder = adoptable_oauth_placeholder(&st.engine).await;
    match store::list_by_role(&st.engine, WaRole::Root, 1).await {
        // A ROOT exists AND it is not an adoptable door-minted placeholder ⇒ the
        // node has a real owner. Refuse exactly as before.
        Ok(v) if !v.is_empty() && placeholder.is_none() => {
            return super::refusal::refuse(
                StatusCode::CONFLICT,
                "auth.claim.already_claimed",
                "root already claimed; first-run setup is closed",
            )
        }
        Ok(_) => {}
        Err(e) => {
            return super::refusal::refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth.claim.store_unavailable",
                format!("store: {e}"),
            )
        }
    }
    if let Some(p) = &placeholder {
        tracing::info!(
            placeholder_wa_id = %p.wa_id,
            provider = ?p.oauth_provider,
            "adopting the OAuth placeholder ROOT: the claim names the owner after their \
             FEDERATION IDENTITY and carries the sign-in pair onto it (CIRISServer#391)"
        );
    }

    let req: SetupRootRequest = if body.is_empty() {
        SetupRootRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                return super::refusal::refuse(
                    StatusCode::BAD_REQUEST,
                    "auth.claim.body_invalid",
                    format!("setup/root body is not valid JSON: {e}"),
                )
            }
        }
    };

    // (2) NodeCode identity-pin (CEG §0.10): the claim must carry THIS node's own
    //     identity, proving the claimant reached the intended node.
    if let Some(resp) = verify_node_code_pin(&st, &req) {
        return resp;
    }

    // (3) One-time CLAIM PIN (operator-presence). Constant-time vs the boot PIN.
    //     NOT consumed here — only on a fully-successful claim below.
    if let Some(resp) = verify_claim_pin(&st, &req) {
        return resp;
    }

    // The cohort scope the owner-binding is stamped with (any of the seven;
    // normally `self`, with announce re-signing at `federation`).
    let cohort_scope = match validate_cohort_scope(&req) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    // (4) The COMPLETE, already-user-signed owner-binding. The claiming node built
    //     + canonicalized + hybrid-signed it in ITS substrate; we only verify +
    //     persist it here (no canonicalize/sign on the user's behalf).
    let Some(owner_binding) = req.owner_binding.as_ref() else {
        return super::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "auth.claim.owner_binding_missing",
            "first-run ROOT claim must carry a complete `owner_binding` \
             (the user-signed delegates_to: envelope + signatures + key_id + pubkeys)",
        );
    };

    // (4a) 0.6: the v39 roster proof (`owner_roster_proof`) is not day one:
    //      the binding carries the person's own key record. A proof sent is
    //      ignored.
    if req.owner_roster_proof.is_some() {
        tracing::info!("setup/root: 0.6 ignores owner_roster_proof (not ported)");
    }

    // 0.6 (persist v62): admit the person's key record, then the owner's
    // statement of the binding; persist adds this node's statement
    // (`Engine::submit_owner_binding`). All crypto in the substrate.
    //
    // CIRISServer#1043: a node that already reads the claimant as its owner
    // (a claim that seated the binding and stopped before ROOT) is finished
    // by the owner's claim again WITHOUT a second binding: the claim's
    // statement is checked against the owner's held key record and nothing
    // is written; the first run's binding stands and ROOT is made below.
    let outcome = match super::ownership::owners_repeat_claim(
        &st.engine,
        &st.node_key_id,
        st.policy,
        owner_binding,
    )
    .await
    {
        Ok(Some(held)) => Ok(held),
        Ok(None) => {
            super::ownership::apply_signed_owner_binding(
                &st.engine,
                &st.node_key_id,
                // CIRISServer#125: stamp the owner-binding with the cohort the node is
                // claimed under (self by default), not a hardcoded FEDERATION.
                &cohort_scope,
                st.policy,
                owner_binding,
            )
            .await
        }
        Err(e) => Err(e),
    };
    let applied = match outcome {
        Ok(a) => a,
        Err(e) => {
            // Map the substrate error to the right HTTP status.
            if let super::ownership::OwnershipError::Held { token, detail } = &e {
                // A wait (persist holds the binding), by its flat token.
                return super::refusal::refuse(StatusCode::CONFLICT, *token, detail.clone());
            }
            // A node that reads an owner takes a claim from that owner only
            // (`apply_signed_owner_binding` refuses before anything is written).
            if let super::ownership::OwnershipError::OwnedByAnother { .. } = &e {
                return super::refusal::refuse(StatusCode::CONFLICT, "auth.claim.owned_by_another", e.to_string());
            }
            let code = match e {
                super::ownership::OwnershipError::Held { .. }
                | super::ownership::OwnershipError::OwnedByAnother { .. }
                | super::ownership::OwnershipError::NoKeyRecord(_) => StatusCode::CONFLICT,
                super::ownership::OwnershipError::AgencyScopeRefused
                | super::ownership::OwnershipError::Validation(_)
                | super::ownership::OwnershipError::Canonicalize(_) => StatusCode::BAD_REQUEST,
                super::ownership::OwnershipError::Verify(_) => StatusCode::UNAUTHORIZED,
                super::ownership::OwnershipError::Sign(_)
                | super::ownership::OwnershipError::Persist(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            return super::refusal::refuse(
                code,
                "auth.claim.owner_binding_rejected",
                format!("owner-binding rejected: {e}"),
            );
        }
    };

    // (5) Bind this responsible user as ROOT (race-narrowed: re-check + claim).
    match store::list_by_role(&st.engine, WaRole::Root, 1).await {
        Ok(v) if !v.is_empty() && placeholder.is_none() => {
            return super::refusal::refuse(
                StatusCode::CONFLICT,
                "auth.claim.already_claimed",
                "root already claimed; first-run setup is closed",
            );
        }
        Ok(_) => {}
        // An owner that cannot be read is no free node.
        Err(e) => {
            return super::refusal::refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth.claim.store_unavailable",
                format!("store: {e}"),
            )
        }
    }
    let identity_key_id = applied.responsible_user_key_id;
    let wa_id = root_wa_id_for_identity(&identity_key_id);
    let now = chrono::Utc::now();
    // Both halves or neither (see `SetupRootRequest::owner_oauth_provider`). A
    // trimmed-empty half is treated as absent so a client sending "" does not
    // write an unfindable row.
    let oauth_identity: Option<(String, String)> = match (
        req.owner_oauth_provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        req.owner_oauth_external_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(p), Some(e)) => Some((p.to_ascii_lowercase(), e.to_owned())),
        (Some(_), None) | (None, Some(_)) => {
            // Name it. A silent drop here reads downstream as "the owner has no
            // OAuth identity", which is exactly #384's failure mode again.
            tracing::warn!(
                "setup/root: owner OAuth identity ignored — only one half supplied \
                 (provider and external_id must BOTH be present); the owner will \
                 have no OAuth session path"
            );
            None
        }
        // CIRISServer#992: the claim names no provider sign-in, but one was
        // made on this machine before the claim: it is the owner's.
        (None, None) => super::pending_owner::peek().await,
    };
    let cert = WaCert {
        wa_id: wa_id.clone(),
        // Friendly owner username (the wizard's account name) when supplied — so
        // login resolves it via store::resolve_login; else the canonical root tag.
        name: req
            .owner_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("root:{identity_key_id}")),
        role: WaRole::Root,
        pubkey: identity_key_id.clone(),
        jwt_kid: format!("{wa_id}-jwt"),
        // Owner login password (optional): lets the owner obtain a SYSTEM_ADMIN
        // session via /v1/auth/login (username = this wa_id) — the consent gate the
        // device-auth grant's `approve` requires. PBKDF2, agent-compatible.
        password_hash: req
            .owner_password
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(super::session::hash_password),
        api_key_hash: None,
        // The claiming owner's OAuth identity (CIRISServer#384). `auth::oauth`
        // resolves a login via `store::get_by_oauth` BEFORE minting a fresh cert,
        // so stamping the pair here is what lets a Google/Apple owner reach THIS
        // SYSTEM_ADMIN cert instead of a new unprivileged one. BOTH halves or
        // neither — the lookup is keyed on the pair, so a half-pair is a row that
        // can never be found and silently reproduces the bug it fixes.
        oauth_provider: oauth_identity.as_ref().map(|(p, _)| p.clone()),
        oauth_external_id: oauth_identity.as_ref().map(|(_, e)| e.clone()),
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        parent_wa_id: None,
        parent_signature: None,
        scopes: serde_json::json!(["*"]),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Standard,
        created: now,
        last_login: Some(now),
        active: true,
    };
    match store::upsert(&st.engine, cert).await {
        Ok(()) => {
            super::pending_owner::clear().await;
            // The owner's acceptance of the roots in force, where the owner's
            // pen opens on this node. Off the claim's own path: never fatal.
            {
                let engine = st.engine.clone();
                tokio::spawn(async move {
                    crate::mesh_genesis::accept_roots_as_owner_here(&engine).await;
                });
            }
            // Consume the one-time PIN (no replay; route is also 409-closed now):
            // clear it from memory AND delete its durable file so the secret does not
            // linger on disk after the node is claimed.
            if let Ok(mut guard) = st.claim_pin.lock() {
                *guard = None;
            }
            if let Some(pin_file) = &st.claim_pin_file {
                match std::fs::remove_file(pin_file) {
                    Ok(()) => {
                        tracing::info!(pin_file = %pin_file.display(), "claim PIN file deleted on successful claim (one-time secret consumed)")
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        tracing::warn!(pin_file = %pin_file.display(), error = %e, "could not delete claim PIN file after claim — remove it manually")
                    }
                }
            }
            // ONE PROVIDER IDENTITY RESOLVES TO ONE CERT (CIRISServer#395).
            //
            // The claim just stamped the sign-in pair onto the OWNER. Any OTHER
            // cert carrying that same pair now makes `get_by_oauth` ambiguous —
            // two answers to one question — and the next sign-in resolves to
            // whichever the store returns first.
            //
            // That is not hypothetical. It shipped: the OAuth sign-in creates an
            // OBSERVER account (correct — a door does not own the house), the
            // claim then bound the owner and carried the pair across, and the
            // next Google sign-in resolved to the OBSERVER. The user was signed
            // in, saw no error, and silently held observer rights on their own
            // node — which fails at the first owner-gated act, far from the cause.
            //
            // Keyed on the PAIR, not on the adopt path. An earlier version of
            // this retired only an adopted ROOT placeholder, which never fired
            // once OAuth stopped minting ROOTs — the cleanup was coupled to a
            // condition that had been fixed away, while the ambiguity it existed
            // to prevent remained. Deactivate, never delete: the row is audit
            // history of a real sign-in.
            if let Some((prov, ext)) = &oauth_identity {
                // THE SCAN, not the fail-closed resolver (Codex review, #397).
                //
                // At this exact moment BOTH the owner (just stamped with the
                // pair) and the pre-claim OAuth cert hold it, which is the state
                // `get_by_oauth` now REFUSES. Routing the cleanup through it made
                // this take the Err arm and retire nothing — leaving sign-in
                // permanently ambiguous, i.e. worse than the duplicate it exists
                // to remove. A repair path cannot use a reader that refuses the
                // state the repair is for.
                match store::live_oauth_holders(&st.engine, prov, ext).await {
                    Ok(holders) => {
                        for other in holders.iter().filter(|c| c.wa_id != wa_id) {
                            match store::set_active(&st.engine, &other.wa_id, false).await {
                                Ok(_) => tracing::info!(
                                    retired_wa_id = %other.wa_id, owner_wa_id = %wa_id,
                                    provider = %prov,
                                    "retired a duplicate cert holding the owner's sign-in pair — \
                                     the provider identity now resolves to the owner alone"
                                ),
                                Err(e) => tracing::warn!(
                                    error = %e, duplicate_wa_id = %other.wa_id,
                                    "could not retire a duplicate provider cert — sign-in will \
                                     refuse this identity as AMBIGUOUS until it is resolved"
                                ),
                            }
                        }
                    }
                    Err(e) => tracing::warn!(
                        error = %e,
                        "could not scan for duplicate provider certs after the claim"
                    ),
                }
            }
            // The node has an owner now: the mail loop opens their pen and
            // tells edge the node is owned (it holds mail from here on).
            crate::room_mail::poke();
            tracing::info!(
                identity = %identity_key_id,
                wa_id = %wa_id,
                node_key_id = %st.node_key_id,
                cohort_scope = %cohort_scope,
                owner_binding = %applied.attestation_id,
                "first-run ROOT claim (1-phase, substrate-native): USER-SIGNED \
                 owner-binding persisted; ROOT/SYSTEM_ADMIN bound to the responsible \
                 user; one-time claim PIN consumed (CC 3.2 / CC 1.13.5)"
            );
            // RECEIVE AXIS (CIRISEdge#462) — the owner is bound as of THIS moment,
            // so pull their own testimony now rather than at the next boot. The
            // wizard's very next screen is the node list; making the operator
            // restart to see the nodes they already steward is the difference
            // between "it works" and "it works when you come back".
            //
            // Spawned and never awaited: fire-and-forget per edge's contract, and
            // the claim response must not wait on a peer being reachable.
            // 0.6 rev 16: the 0.5 claim-time `accept_roots_as_owner` is not run: it
            // starts at `admission::owner_of` (Unsupported on persist 62) and is a
            // 0.5 plane (`delegates_to(owner → root)`). See compose.rs. That the
            // owner owns the agent of a split home is stated by its loop, which
            // the poke above woke (`agent_state`).
            // SETUP COMPLETE (0.6): a home that held a 0.5 mesh keeps its
            // archive 30 days from now, then the sweep deletes it.
            if let Some(home) = st.claim_pin_file.as_ref().and_then(|p| p.parent()) {
                if let Err(e) = crate::prior_mesh::mark_setup_complete(home, chrono::Utc::now()) {
                    tracing::warn!(error = %format!("{e:#}"), "prior mesh: could not record setup complete");
                }
            }
            let claimed_by_other_device = match req.claimer_key_record.as_ref() {
                Some(r) => !names_this_node(&st.engine, &st.node_key_id, &r.record.key_id).await,
                None => false,
            };
            let claimer_key_admitted = if claimed_by_other_device {
                admit_claimer_key(&st.engine, &st.node_key_id, req.claimer_key_record.clone()).await
            } else {
                None
            };
            let (session, session_pickup) = if claimed_by_other_device {
                // The PIN was verified above; it is what this device's own wizard
                // holds, so it is what collects the session.
                hold_claimed_session(
                    req.claim_pin.as_deref().unwrap_or_default(),
                    &wa_id,
                    st.claim_pin_file.as_deref(),
                );
                (None, Some("local"))
            } else {
                (
                    Some(super::session::SessionGrant::issue(
                        &wa_id,
                        &super::roles::UserRole::SystemAdmin,
                    )),
                    None,
                )
            };
            // CIRISServer#1079: a root whose acceptance was withdrawn is not
            // written back by the owner's acceptance pass above; say so here.
            // A read that fails leaves the list empty (logged): the claim
            // succeeded either way.
            let trust_roots_withdrawn =
                match crate::mesh_genesis::roots_the_owner_withdrew(&st.engine, &identity_key_id).await {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!(error = %e, "claim: could not read which trust roots were withdrawn");
                        Vec::new()
                    }
                };
            (
                StatusCode::CREATED,
                Json(SetupRootResponse {
                    session,
                    session_pickup,
                    wa_id,
                    identity_key_id,
                    cohort_scope,
                    role: super::roles::UserRole::SystemAdmin.as_str().to_string(),
                    owner_binding_attestation_id: applied.attestation_id,
                    claimer_key_admitted,
                    trust_roots_withdrawn,
                }),
            )
                .into_response()
        }
        Err(e) => super::refusal::refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth.claim.store_unavailable",
            format!("store: {e}"),
        ),
    }
}

/// Is `key_id` one of THIS node's keys? A split install holds a node key and an
/// actor key, and either can sign a self-claim's key record.
async fn names_this_node(engine: &Engine, node_key_id: &str, key_id: &str) -> bool {
    if key_id == node_key_id {
        return true;
    }
    match engine.local_derived_key_id().await {
        Ok(engine_key) => crate::peer::own_keys_of_this_node(&engine_key)
            .iter()
            .any(|k| k == key_id),
        Err(_) => false,
    }
}

/// How long a session kept for this device's wizard waits to be collected.
const CLAIMED_SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The owner session of a claim ANOTHER device made (CIRISServer#678): the
/// claim PIN that proved it and the owner it names. IN-PROCESS ONLY, one at a
/// time, collected once. The session itself is minted at collection, so its
/// lifetime starts when the wizard has it.
struct HeldSession {
    pin: String,
    wa_id: String,
    held_at: std::time::Instant,
    /// Where the PIN file stays until this session is collected.
    pin_file: Option<std::path::PathBuf>,
}

static CLAIMED_SESSION: Mutex<Option<HeldSession>> = Mutex::new(None);

/// Holds the session, and puts the PIN file back. The claim consumed it, but this
/// wizard reads the file only after the claim lands (the add-device path), so
/// without this it finds nothing and the person is left with no way in. The PIN
/// opens nothing else now: the claim route has closed. It goes when the session is
/// collected or its window ends, whichever comes first.
fn hold_claimed_session(pin: &str, wa_id: &str, pin_file: Option<&std::path::Path>) {
    let pin_file = pin_file.map(std::path::Path::to_path_buf);
    if let Some(path) = &pin_file {
        if let Err(e) = write_pin_file(path, pin) {
            tracing::warn!(pin_file = %path.display(), error = %e, "the claim PIN file could not be restored for session pickup");
        }
        let path = path.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                tokio::time::sleep(CLAIMED_SESSION_TTL).await;
                let _ = std::fs::remove_file(path);
            });
        }
    }
    if let Ok(mut slot) = CLAIMED_SESSION.lock() {
        *slot = Some(HeldSession {
            pin: pin.to_owned(),
            wa_id: wa_id.to_owned(),
            held_at: std::time::Instant::now(),
            pin_file,
        });
    }
}

/// The PIN file: owner-only where the platform has modes.
fn write_pin_file(path: &std::path::Path, pin: &str) -> std::io::Result<()> {
    std::fs::write(path, format!("{pin}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Constant-time PIN equality (the same discipline as [`verify_claim_pin`]).
fn pin_matches(supplied: &str, expected: &str) -> bool {
    let a = supplied.as_bytes();
    let b = expected.as_bytes();
    let mut padded = vec![0u8; b.len()];
    for (i, slot) in padded.iter_mut().enumerate() {
        *slot = if i < a.len() { a[i] } else { 0 };
    }
    let eq: bool = padded.ct_eq(b).into();
    a.len() == b.len() && eq
}

#[derive(Debug, Deserialize)]
struct ClaimedSessionRequest {
    claim_pin: String,
}

/// `POST /v1/setup/claimed-session` — the wizard on a device that ANOTHER
/// device just claimed collects its owner session (CIRISServer#678).
///
/// The approving device delivers the claim; the session it would have carried
/// back belongs here. The wizard that showed the approval code already holds
/// the claim PIN (it read the 0600 PIN file or the in-process accessor to show
/// it), so the PIN is what collects it, over loopback only, once. No password
/// crosses the network and no token leaves the device.
async fn claimed_session(Json(req): Json<ClaimedSessionRequest>) -> Response {
    let held = {
        let mut slot = match CLAIMED_SESSION.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let fresh = slot
            .as_ref()
            .is_some_and(|h| h.held_at.elapsed() <= CLAIMED_SESSION_TTL);
        if !fresh {
            *slot = None;
            None
        } else if slot
            .as_ref()
            .is_some_and(|h| pin_matches(&req.claim_pin, &h.pin))
        {
            slot.take()
        } else {
            return super::refusal::refuse(
                StatusCode::UNAUTHORIZED,
                "auth.claim.pin_invalid",
                "invalid one-time claim PIN",
            );
        }
    };
    let Some(held) = held else {
        return super::refusal::refuse(
            StatusCode::NOT_FOUND,
            "auth.claim.no_pending_session",
            "no session is waiting: this device was not claimed by another device in \
             the last 15 minutes, or its session was already collected",
        );
    };
    if let Some(path) = &held.pin_file {
        let _ = std::fs::remove_file(path);
    }
    let grant =
        super::session::SessionGrant::issue(&held.wa_id, &super::roles::UserRole::SystemAdmin);
    (StatusCode::OK, Json(grant)).into_response()
}

/// Admit the key of the node that claimed this one (CIRISServer#678). Returns
/// `None` when no record was sent (or it names this node itself — a loopback
/// self-claim), else whether the fail-secure gate admitted it. Never fails the
/// claim. On admission the replication reconciler is nudged: the claimer is
/// this node's owner's other device, and `own_device_peers` links it as soon
/// as its owner-binding arrives over the round the claimer opens.
async fn admit_claimer_key(
    engine: &Arc<Engine>,
    node_key_id: &str,
    record: Option<crate::gone::persist::federation::types::SignedKeyRecord>,
) -> Option<bool> {
    let record = record?;
    let key_id = record.record.key_id.clone();
    if key_id == node_key_id {
        return None;
    }
    let peer = crate::PeerB {
        key_id: key_id.clone(),
        key_record: record,
    };
    match crate::peer::register_peer_key(engine, &peer).await {
        Ok(()) => {
            tracing::info!(
                claimer = %key_id,
                "setup/root: admitted the key of the device that claimed this node — its first \
                 replication round is answered, not dropped (CIRISServer#678)"
            );
            Some(true)
        }
        Err(e) => {
            tracing::warn!(
                claimer = %key_id,
                error = %format!("{e:#}"),
                "setup/root: the claiming device's key record was REFUSED (the claim stands) — \
                 this node will not answer that device's rounds until it is peered"
            );
            Some(false)
        }
    }
}

/// `GET /v1/setup/status` response — the unauthenticated first-run signpost the
/// client polls to decide whether to show the setup wizard. Mirrors the agent's
/// `SetupStatusResponse` (the fields the client reads). `setup_required` ==
/// `is_first_run` here: ciris-server's only setup-needed state is "no ROOT yet"
/// (the agent's extra `config_exists && !has_admin` recovery case maps onto the
/// same ROOT-absence signal on the fabric).
/// The `{data:{…}}`-enveloped setup status the shared client reads (it is generated
/// from the agent OpenAPI, which wraps every payload in `data`). `config_exists`
/// mirrors the agent field; on the fabric it means "already claimed" (`!is_first_run`).
#[derive(Debug, Serialize)]
struct SetupStatusData {
    is_first_run: bool,
    setup_required: bool,
    config_exists: bool,
    /// **Where this node wrote its one-time claim PIN** (`<home>/claim_pin`,
    /// `0600`) — the PATH only, never the PIN (CIRISServer#395).
    ///
    /// The co-located wizard proves operator presence by READING that file: a
    /// same-uid read of a 0600 file in the node's own home is a real check, and a
    /// stronger one than loopback (which any local process of any user passes).
    /// The client had to GUESS the location — `CIRIS_HOME`, else `$HOME/ciris`,
    /// else `user.home/ciris` — and every one of those is the APP's environment,
    /// not the node's. Whenever the two disagreed (a launcher that sets `--home`,
    /// a container, systemd, sudo, a sandboxed run) the app read a path the node
    /// never wrote, and first-run claim failed with `401 invalid one-time claim
    /// PIN` while the PIN sat readable a directory away.
    ///
    /// The node is the only party that KNOWS its home — it was told at startup.
    /// So it states the path and the guessing stops. The path is not the secret;
    /// the file's mode is. Loopback-gated with the rest of the setup reads.
    ///
    /// `None` once claimed (the PIN is consumed on the first successful claim) or
    /// when no PIN file was configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_pin_file: Option<String>,
    /// **The cohort scopes an owner-binding may carry**, in persist's
    /// widening order (CIRISServer#666). The claim doors accept exactly these.
    /// `self` is the ordinary claim, `federation` is what announce re-signs
    /// at, and the tiers between are a group's scope when an unannounced node
    /// joins it (CC 3.2). The client renders its picker from this list, so it
    /// no longer keeps a third copy of the set in another language.
    cohort_scopes: &'static [&'static str],
    /// **When this device was released by its former owner's roster and
    /// erased** (`crate::device_release`), while it is still unclaimed. Only
    /// the instant: nothing of the former owner survives the wipe. The
    /// first-run screen reads it to say "this device was released and erased"
    /// instead of showing a node that went away.
    #[serde(skip_serializing_if = "Option::is_none")]
    wiped_after_release_at: Option<String>,
    /// **This home held a 0.5.x mesh** (`crate::prior_mesh`): `{edition,
    /// reset_at, archive_until}` from the archive move until setup completes,
    /// then absent. Absent on a fresh install.
    #[serde(skip_serializing_if = "Option::is_none")]
    prior_mesh: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct SetupStatusResponse {
    data: SetupStatusData,
}

/// `GET /v1/setup/owned-nodes` — the CEG-native node list: the nodes owned by
/// THIS node's bound owner (its fed ID). Projected from the `delegates_to(user →
/// node)` owner-binding objects in the graph (NOT a client-side store), so the
/// local node appears by construction once self-claimed. Loopback-gated.
#[derive(Debug, Serialize)]
struct OwnedNode {
    key_id: String,
    /// True for THIS node (the device the wizard is running on).
    is_self: bool,
    /// Whether the owner announced it: its owner-binding stands at
    /// `federation` (CC 5.4.6). `None` when the read failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    announced: Option<bool>,
    /// The owner's own name for it (`device:label:v1`), when they gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    /// Whether it is one of the owner's own devices (a key on their list lives
    /// on it, `crate::own_devices`) rather than a node they merely own (a server,
    /// a managed agent). No row says which key lives on which node, so `false`
    /// can mean "not known to be".
    roster_member: bool,
    /// The agents that act on it, as the owner's standing capture grant about
    /// it names them (CC 3.3.1: node, owner, agent). ABSENT means unknown —
    /// never "no agent": nothing else durable links an agent to its node.
    #[serde(skip_serializing_if = "Option::is_none")]
    agents: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct OwnedNodesResponse {
    /// The bound owner's fed-ID key_id (`null` when the node is unclaimed).
    owner: Option<String>,
    nodes: Vec<OwnedNode>,
}

/// The owner of `this_node` and the rows of every node they own, as
/// `GET /v1/setup/owned-nodes` serves them (the client's "what I own", CSD-132).
async fn owned_nodes_of(engine: &Engine, this_node: &str) -> (Option<String>, Vec<OwnedNode>) {
    let owner = super::ownership::is_steward_bound(engine, this_node).await;
    let nodes: Vec<OwnedNode> = match &owner {
        Some(user) => {
            let keys = super::ownership::nodes_stewarded_by(engine, user).await;
            let labels = crate::self_devices::labels_for(engine, user).await;
            let dir = engine.federation_directory();
            // Which of them holds a key of the person's. Unread is "not known to".
            let devices = crate::own_devices::read(engine, user, &keys, None)
                .await
                .unwrap_or_else(|e| {
                    tracing::info!(error = %e, "which of the owner's nodes are their devices could not be read; none is called one");
                    crate::own_devices::OwnDevices::default()
                });
            let mut out = Vec::with_capacity(keys.len());
            for key_id in keys {
                let announced = super::ownership::owner_binding_is_announced(engine, &key_id, user)
                    .await
                    .ok();
                let agents = crate::gone::persist::federation::community_trust_consent::community_trust_consent_for(
                    dir.as_ref(),
                    &key_id,
                )
                .await
                .ok()
                .flatten()
                .map(|grant| {
                    grant
                        .subject_key_ids
                        .into_iter()
                        .filter(|k| k != &key_id && k != user)
                        .collect::<Vec<_>>()
                })
                .filter(|a| !a.is_empty());
                out.push(OwnedNode {
                    is_self: key_id == this_node,
                    announced,
                    label: labels.get(&key_id).cloned(),
                    roster_member: devices.is(user, &key_id) == crate::own_devices::Is::Device,
                    agents,
                    key_id,
                });
            }
            out
        }
        None => Vec::new(),
    };
    (owner, nodes)
}

/// [`owned_nodes_of`] as the JSON `GET /v1/setup/owned-nodes` answers with.
pub async fn owned_nodes_view(engine: &Engine, this_node: &str) -> serde_json::Value {
    let (owner, nodes) = owned_nodes_of(engine, this_node).await;
    serde_json::to_value(OwnedNodesResponse { owner, nodes }).unwrap_or_default()
}

async fn owned_nodes(State(st): State<SetupState>) -> Response {
    // Every caller this route takes is answered the same (loopback, no
    // session), so all who ask now share one reading.
    let question = crate::shared_read::Question::of_the_node("setup/owned-nodes", &st.node_key_id);
    let asked = st.clone();
    st.answers.answer(&st.engine, question, move || async move { owned_nodes_now(&asked).await }).await
}

async fn owned_nodes_now(st: &SetupState) -> Response {
    let (owner, nodes) = owned_nodes_of(&st.engine, &st.node_key_id).await;
    // "Stupid-clear" diagnostic: the owned-nodes projection is the source of truth
    // for the client's node switcher. Log WHO owns this node + EXACTLY which nodes
    // it returns, so an empty list (e.g. queried before the self-claim) is obvious
    // in the node log instead of a guess.
    tracing::info!(
        node_key_id = %st.node_key_id,
        owner = owner.as_deref().unwrap_or("<UNCLAIMED>"),
        owned_count = nodes.len(),
        owned = %nodes
            .iter()
            .map(|n| format!("{}(self={})", n.key_id, n.is_self))
            .collect::<Vec<_>>()
            .join(", "),
        "GET /v1/setup/owned-nodes — CEG owned-nodes projection (drives the node switcher)"
    );
    (StatusCode::OK, Json(OwnedNodesResponse { owner, nodes })).into_response()
}

/// `GET /v1/setup/status` — report whether this node still needs first-run setup.
/// Loopback-gated with the rest of the setup routes; the co-located client polls
/// it instead of inferring first-run from a 404 (the prior fast-degrade path).
async fn setup_status(State(st): State<SetupState>) -> Response {
    let first_run = is_first_run(&st.engine).await;
    // Publish the PIN FILE PATH (never the PIN) only while a PIN is actually
    // armed, so a claimed node reports `None` rather than a path to a file it has
    // already consumed — "look here and find nothing" is the confusing shape this
    // field exists to remove.
    let claim_pin_file = if st.claim_pin.lock().map(|p| p.is_some()).unwrap_or(false) {
        st.claim_pin_file.as_ref().map(|p| p.display().to_string())
    } else {
        None
    };
    tracing::debug!(
        first_run,
        claim_pin_file = claim_pin_file.as_deref().unwrap_or("<none — no PIN armed>"),
        "GET /v1/setup/status — the wizard reads claim_pin_file to locate the 0600 PIN file \
         instead of guessing the node's home from its OWN environment (#395)"
    );
    (
        StatusCode::OK,
        Json(SetupStatusResponse {
            data: SetupStatusData {
                is_first_run: first_run,
                setup_required: first_run,
                config_exists: !first_run,
                claim_pin_file,
                cohort_scopes: COHORT_SCOPES,
                wiped_after_release_at: if first_run {
                    st.claim_pin_file
                        .as_ref()
                        .and_then(|p| p.parent())
                        .and_then(crate::device_release::wiped_at)
                } else {
                    None
                },
                prior_mesh: st
                    .claim_pin_file
                    .as_ref()
                    .and_then(|p| p.parent())
                    .and_then(crate::prior_mesh::status_view),
            },
        }),
    )
        .into_response()
}

/// The first-run setup router — merge onto the read-API listener beside the other
/// auth routers. Federation-signed; default [`HybridPolicy::Strict`].
///
/// `node_key_id` + `node_pubkey_ed25519_base64` are THIS node's steward identity
/// (the same `key_id` + raw Ed25519 pubkey carried on its NodeCode, CEG §0.10);
/// the first-run claim is identity-pinned to them (see [`setup_root`]).
///
/// `claim_pin` is the one-time operator-presence secret: `Some(pin)` arms the
/// route for a fresh (unclaimed) node — the boot path mints it via
/// [`generate_claim_pin`], prints it via [`announce_ownership_unclaimed`], and the
/// claim is gated on it (constant-time, consumed on success). `None` (an
/// already-claimed node) leaves the route un-armed — every claim attempt is `401`
/// (and `409` once the first-run check sees the existing ROOT). The PIN is held in
/// state ONLY; it is NEVER served over any HTTP route.
///
/// 1-phase: there is a single `POST /v1/setup/root` route — no `/finalize` (the
/// client is itself a node and signs the owner-binding in its own substrate).
pub fn router(
    engine: Arc<Engine>,
    policy: HybridPolicy,
    node_key_id: String,
    node_pubkey_ed25519_base64: String,
    claim_pin: Option<String>,
    claim_pin_file: Option<std::path::PathBuf>,
) -> Router {
    let state = SetupState {
        engine,
        policy,
        node_key_id,
        node_pubkey_ed25519_base64,
        claim_pin: Arc::new(Mutex::new(claim_pin)),
        claim_pin_file,
        answers: Arc::default(),
    };
    // The first-run ROOT claim is NOT loopback-bound (v0.5.37). It is gated by the
    // one-time claim PIN — itself a host-access secret (a 0600 file on the node) —
    // PLUS the hybrid-signed owner-binding the claim carries (the owner is
    // cryptographically fixed to the claimer's fed-ID). PIN + signed binding is the
    // gate; the operator's firewall is the network-exposure control. This lets a
    // remote / delegated claim succeed without an SSH tunnel (the "node code + PIN"
    // model). The no-PIN setup READS below stay loopback-only — they would leak
    // first-run / ownership state to the network.
    let claim = Router::new()
        .route("/v1/setup/root", axum::routing::post(setup_root))
        .with_state(state.clone());
    let loopback_reads = Router::new()
        .route("/v1/setup/status", axum::routing::get(setup_status))
        .route("/v1/setup/owned-nodes", axum::routing::get(owned_nodes))
        // A device another device claimed collects its owner session here
        // (CIRISServer#678). Loopback-only with the reads: the PIN is the gate,
        // the loopback bind keeps the attempt off the network.
        .route(
            "/v1/setup/claimed-session",
            axum::routing::post(claimed_session),
        )
        // The wizard's consent step renders the SUBSTRATE's own words rather
        // than a paragraph the client wrote — that is the whole point of the
        // export. The route was missing here, so a live desktop first-run got
        // `404 Not Found` on `/v1/setup/consent-disclosure` and the step fell
        // back to whatever the client could say for itself, which is exactly
        // the drift the disclosure exists to prevent.
        .route(
            "/v1/setup/consent-disclosure",
            axum::routing::get(setup_consent_disclosure),
        )
        .with_state(state)
        .layer(axum::middleware::from_fn(
            crate::auth::loopback::require_loopback,
        ));
    claim.merge(loopback_reads)
}

/// `GET /v1/setup/consent-disclosure` — what joining actually grants, in the
/// substrate's own words.
///
/// Serves [`crate::peer::consent_disclosure_json`] verbatim: the ids are
/// wire-stable and every string is already translated against them, so the
/// wizard renders the operator's locale and falls back to this English only
/// when its catalogue lacks the id.
async fn setup_consent_disclosure() -> Response {
    // WRAPPED in `{"data": …}`, because that is the envelope the client speaks.
    //
    // The vendored KMP client is the agent's, and the agent's API returns
    // `SuccessResponse { data, metadata }` — `CIRISApiClient.getConsentDisclosure`
    // reads `root["data"]` and throws "response has no data" without it. Serving
    // the disclosure bare produced a 200 that the client could not read, which
    // is strictly worse than the 404 it replaced: a 404 says the route is
    // missing, while a 200 with the wrong shape says the node is fine and the
    // consent step is empty for no stated reason.
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )],
        format!(r#"{{"data":{}}}"#, crate::peer::consent_disclosure_json()),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sign_in_record_that_cannot_be_read_does_not_keep_the_node_from_starting() {
        use super::{at_start, store::StoreError, BootstrapError, BootstrapOutcome};
        let unread = crate::gone::persist::wa_cert::Error::InvalidArgument("a record".into());
        // No claim PIN is made: that is for `NoSeedAvailable` alone.
        assert_eq!(at_start(Err(BootstrapError::Store(StoreError::WaCert(unread)))).unwrap(), BootstrapOutcome::NotRead);
        assert!(at_start(Err(BootstrapError::NotRoot("observer".into()))).is_err(), "a bad seed still ends the start");
        assert_eq!(at_start(Ok(BootstrapOutcome::NoSeedAvailable)).unwrap(), BootstrapOutcome::NoSeedAvailable);
    }

    /// The consent disclosure is served in the envelope the CLIENT reads.
    ///
    /// The vendored KMP client is the agent's, and its API returns
    /// `SuccessResponse { data, metadata }`; `getConsentDisclosure` reads
    /// `root["data"]`. Serving the payload bare gave a 200 the client could not
    /// read — worse than the 404 it replaced, because a 404 names a missing
    /// route while a wrong-shaped 200 says the node is healthy and leaves the
    /// consent step silently empty.
    #[tokio::test]
    async fn the_consent_disclosure_is_wrapped_for_the_client() {
        let resp = super::setup_consent_disclosure().await;
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        let data = v.get("data").expect("the client reads root[\"data\"]");
        // And the payload underneath is the substrate's own disclosure, not a
        // paraphrase: spot-check the keys the wizard binds.
        for k in [
            "primary_action",
            "announce_requirement",
            "independent",
            "grants",
            "location",
        ] {
            assert!(data.get(k).is_some(), "disclosure is missing {k}");
        }
    }

    use super::*;

    #[test]
    fn agent_seed_shape_deserializes() {
        // The agent's seed/root_pub.json verbatim.
        let json = r#"{
            "wa_id": "wa-2025-06-14-ROOT00",
            "name": "ciris_root",
            "role": "root",
            "pubkey": "QK0ZQ9FhWKMtP8YL3wXU_n0cmqYyV3HoDi-AIJgSHi0",
            "jwt_kid": "wa-jwt-root00",
            "scopes_json": "[\"*\"]",
            "created": "2025-06-16T20:55:42.680865Z",
            "active": 1,
            "token_type": "standard"
        }"#;
        let seed: RootSeed = serde_json::from_str(json).unwrap();
        assert_eq!(seed.wa_id, "wa-2025-06-14-ROOT00");
        assert_eq!(seed.role, "root");
        assert_eq!(seed.active, 1);
        let cert = root_cert_from_seed(&seed).unwrap();
        assert_eq!(cert.role, WaRole::Root);
        assert_eq!(cert.token_type, TokenType::Standard);
        assert!(cert.active);
        assert_eq!(cert.scopes, serde_json::json!(["*"]));
        // Trailing-Z timestamp parses (the agent rewrites Z → +00:00).
        assert_eq!(cert.created.format("%Y-%m-%d").to_string(), "2025-06-16");
    }

    #[test]
    fn non_root_seed_is_rejected() {
        let seed = RootSeed {
            wa_id: "wa-x".into(),
            name: "x".into(),
            role: "authority".into(),
            pubkey: "pk".into(),
            jwt_kid: None,
            scopes_json: None,
            created: None,
            active: 1,
            token_type: None,
        };
        assert!(matches!(
            root_cert_from_seed(&seed),
            Err(BootstrapError::NotRoot(_))
        ));
    }

    #[test]
    fn scopes_default_to_star() {
        assert_eq!(scopes_value(None), serde_json::json!(["*"]));
        assert_eq!(scopes_value(Some("[\"a\"]")), serde_json::json!(["a"]));
        // Malformed string falls back to ["*"] rather than failing the load.
        assert_eq!(scopes_value(Some("not json")), serde_json::json!(["*"]));
    }

    #[test]
    fn root_wa_id_is_deterministic_per_identity() {
        assert_eq!(
            root_wa_id_for_identity("ciris-founder"),
            root_wa_id_for_identity("ciris-founder")
        );
        assert_ne!(root_wa_id_for_identity("a"), root_wa_id_for_identity("b"));
    }

    #[test]
    fn in_process_claim_pin_round_trips_and_is_non_consuming() {
        // CIRISServer#277: announcing the unclaimed banner also stashes the PIN
        // in the in-process holder so the embedding host (the console on the
        // agent-fold topology) can read it without scraping logs.
        let pin = generate_claim_pin();
        // No file sink, no NodeCode side effects needed for the in-memory path.
        announce_ownership_unclaimed("node-code-under-test", &pin, None);
        // Retrievable — this is the deterministic capture the Android app relies on.
        assert_eq!(first_run_claim_pin().as_deref(), Some(pin.as_str()));
        // Non-consuming: a poll/retry sees the same value (the host may re-read
        // it if a first claim attempt fails). It lives until the process exits.
        assert_eq!(first_run_claim_pin().as_deref(), Some(pin.as_str()));
    }
}
