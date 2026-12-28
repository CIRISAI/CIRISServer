//! The login session — the one token issuer (CIRISServer#9), replacing the
//! agent's OAuth → WA → HS256-JWT chain. The fabric is the **single token
//! issuer**; the agent becomes a consumer.
//!
//! Sessions are NOT a persist primitive (confirmed: persist has `TokenType::
//! Session` rows + `set_active`/`last_login` but no per-session revocation API).
//! So the session issuer is fabric-owned logic over `wa_cert` rows — a session
//! is a short-lived bearer keyed to an authenticated `wa_id`. Logout revokes
//! THE SESSION (an in-process nonce revocation set — see
//! [`revoke_session_token`]), never the cert: `set_active(false)` deactivates
//! the IDENTITY, which is a different act with a different gate
//! (CIRISServer#403 — logout used to do exactly that, locking the owner out of
//! their own node irreversibly and reopening first-run).
//!
//! Routes (port of `routes/auth.py`):
//! - `POST /v1/auth/login`     — username+password → session token.
//! - `POST /v1/auth/logout`    — revoke the calling session.
//! - `GET  /v1/auth/me`        — the caller's user info + permissions.
//! - `POST /v1/auth/refresh`   — re-issue a session token.
//! - `GET  /v1/auth/owner-hint`— unauth'd founding-owner hint (masked).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::Engine;
use crate::gone::persist::wa_cert::WaRole;
use serde::{Deserialize, Serialize};

use super::refusal::{refuse, refuse_detail};
use super::roles::{permissions_for, Permission, Role, UserRole};
use super::store;

/// A bound login session — issued on a successful login. The fabric token is an
/// opaque bearer (`sess_<random>`) bound to the `wa_id`; the binding is checked
/// against the `wa_cert` row's `active` flag on every request.
#[derive(Debug, Clone)]
pub struct Session {
    /// The signed-in occurrence key (`device_class: phone | laptop`).
    pub occurrence_key_id: String,
    /// The identity this occurrence belongs to.
    pub identity_key_id: String,
    /// The roles the identity holds (the CEG role-set).
    pub roles: Vec<Role>,
}

#[derive(Clone)]
struct SessionState {
    engine: Arc<Engine>,
}


// ─── Password verification (caller-side; persist stores the hash opaque) ────

/// PBKDF2 parameters — pinned BYTE-FOR-BYTE to the agent's `_hash_password` /
/// `_verify_password` (`services/auth_service.py`):
/// `PBKDF2HMAC(algorithm=SHA256, length=32, salt=secrets.token_bytes(32),
///  iterations=100000)`; stored as `base64(salt(32) || key(32))` (standard
/// base64, NOT url-safe). These MUST NOT change or existing `wa_cert`
/// `password_hash` rows stop authenticating.
const PBKDF2_SALT_LEN: usize = 32;
const PBKDF2_KEY_LEN: usize = 32;
const PBKDF2_ITERATIONS: u32 = 100_000;

/// Hash a password the agent's way: `base64(salt(32) || PBKDF2-HMAC-SHA256(
/// password, salt, 100_000, dklen=32))`. The salt is freshly random per call
/// (so re-hashing the same password yields a different string — exactly the
/// agent's `secrets.token_bytes(32)` behaviour). Used by the user-create helper.
pub fn hash_password(password: &str) -> String {
    use base64::Engine as _;
    let mut salt = [0u8; PBKDF2_SALT_LEN];
    // Fail-secure CSPRNG (CIRISServer#283 finding 2): never a zero salt.
    ciris_crypto::random::fill(&mut salt).expect("CSPRNG for PBKDF2 salt");
    let mut key = [0u8; PBKDF2_KEY_LEN];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
    let mut blob = Vec::with_capacity(PBKDF2_SALT_LEN + PBKDF2_KEY_LEN);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&key);
    base64::engine::general_purpose::STANDARD.encode(blob)
}

/// Verify a presented password against a stored hash.
///
/// Byte-compatible port of the agent's `_verify_password`: standard-base64
/// decode the stored hash, split `salt(32) || stored_key(32)`, re-derive
/// PBKDF2-HMAC-SHA256(password, salt, 100_000, dklen=32) and constant-time
/// compare. Any malformed hash (wrong length, bad base64) → `false`, matching
/// the agent's `except: return False`. Empty hash → `false` (no password set ⇒
/// no password login).
pub fn verify_password(presented: &str, stored_hash: &str) -> bool {
    use base64::Engine as _;
    use subtle::ConstantTimeEq as _;
    if stored_hash.is_empty() {
        return false;
    }
    let decoded = match base64::engine::general_purpose::STANDARD.decode(stored_hash) {
        Ok(d) => d,
        Err(_) => return false,
    };
    // The agent slices [:32] / [32:]; a short blob yields a too-short stored_key
    // that can never equal a 32-byte derived key, so reject anything that isn't
    // exactly salt+key length (this is stricter only against corrupt rows).
    if decoded.len() != PBKDF2_SALT_LEN + PBKDF2_KEY_LEN {
        return false;
    }
    let (salt, stored_key) = decoded.split_at(PBKDF2_SALT_LEN);
    let mut key = [0u8; PBKDF2_KEY_LEN];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(presented.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key);
    key.ct_eq(stored_key).into()
}

// ─── POST /v1/auth/login ────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

/// **The ONE shape every authenticated session is handed back in** — and the one
/// place a session is minted (CIRISServer#393).
///
/// The agent's `LoginResponse` / `NativeTokenResponse` are this shape, and we had
/// grown four copies of it: password login, the two native token exchanges, and
/// the OAuth hand-off. A fifth was about to appear on the first-run claim, which
/// is what made the duplication worth naming rather than tolerating.
///
/// Four structs is not merely repetitive — it is four places a session can be
/// minted with a different lifetime, a different token shape, or without the
/// bookkeeping the others do. The token type and the TTL are policy; policy in
/// four places is policy that will disagree. [`SessionGrant::issue`] is now the
/// only thing that calls [`issue_session_token`] outside this module's own tests.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SessionGrant {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub role: String,
    pub user_id: String,
}

/// How long a fabric session lives. One constant, because a TTL that differs by
/// door is a door with a different security posture nobody chose.
pub(crate) const SESSION_TTL_SECS: u64 = 86_400;

/// The lifetime [`SessionGrant::issue`] uses. HARNESS ONLY: a test-anchor
/// build reads `CIRIS_TEST_SESSION_TTL_SECS` so a scenario can watch an owner
/// session end in seconds, not a day (CIRISServer#992). A production build
/// has no such knob.
fn session_ttl_secs() -> u64 {
    #[cfg(feature = "test-anchor")]
    if let Some(t) = std::env::var("CIRIS_TEST_SESSION_TTL_SECS").ok().and_then(|v| v.parse::<u64>().ok()) {
        return t.max(1);
    }
    SESSION_TTL_SECS
}

impl SessionGrant {
    /// Mint a session for `wa_id`. THE issuance point.
    pub(crate) fn issue(wa_id: &str, role: &UserRole) -> Self {
        Self::issue_with_ttl(wa_id, role, session_ttl_secs())
    }

    /// Mint with an explicit lifetime.
    ///
    /// Exists for ONE caller: `/v1/auth/refresh`, which ports the agent's refresh
    /// policy (SYSTEM_ADMIN gets a short window, everyone else a long one). That
    /// is a deliberate difference, so it stays a visible argument rather than
    /// being folded into [`issue`] where it would silently change what a plain
    /// login hands out.
    ///
    /// Worth recording rather than quietly unifying: login and refresh already
    /// DISAGREE about a non-admin's lifetime — login gives a day, refresh gives
    /// thirty. Both were correct in isolation, which is how four copies of one
    /// shape drift. Reconciling them is a policy call, not a refactor, so this
    /// keeps them explicit instead of picking a winner here.
    pub(crate) fn issue_with_ttl(wa_id: &str, role: &UserRole, expires_in: u64) -> Self {
        Self {
            access_token: issue_session_token_ttl(wa_id, expires_in),
            token_type: "Bearer",
            expires_in,
            role: role.as_str().to_string(),
            user_id: wa_id.to_string(),
        }
    }
}

/// Issue an opaque session token bound to `wa_id`.
///
/// `pub(crate)` so the OAuth front door mints the SAME kind of session the
/// password path does — before this, a completed OAuth sign-in returned an
/// identity and no bearer, so there was nothing for a client to hold.
/// The per-node secret that makes a session token's random half LOAD-BEARING.
///
/// Generated once at first use and held for the process. A restart mints a new
/// one, which invalidates outstanding sessions — the fail-SAFE direction, and
/// the same posture CIRISServer#125 chose for the client (memory-only,
/// re-login on a fresh launch).
///
/// `RwLock` rather than `OnceLock` because the secret can now ROTATE in-process:
/// when the logout revocation set reaches [`REVOKED_SESSION_CAP`] the cap is
/// enforced by rotating this secret and clearing the set (see
/// [`revoke_session_token`]), which kills every outstanding session — exactly
/// the documented restart semantics, applied without the restart. The cost is
/// one uncontended read-lock per MAC.
static SESSION_SECRET: LazyLock<RwLock<[u8; 32]>> = LazyLock::new(|| {
    let mut k = [0u8; 32];
    ciris_crypto::random::fill(&mut k).expect("CSPRNG for the session secret");
    RwLock::new(k)
});

/// What the sessions of an account are sealed with beside the secret, once its
/// sessions were ended ([`end_sessions_of`]). An account that never had that
/// has none, and its tokens are what they always were.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AccountSeal {
    salt: String,
    /// The one session that went on, and the salt it was made under.
    #[serde(default)]
    kept: Option<(String, String)>,
}

impl AccountSeal {
    fn salt_of(&self, nonce: &str) -> &str {
        match &self.kept {
            Some((n, salt)) if n == nonce => salt,
            _ => &self.salt,
        }
    }
}

static ACCOUNT_SEALS: LazyLock<RwLock<std::collections::HashMap<String, AccountSeal>>> = LazyLock::new(RwLock::default);

/// **Every session of one account ends**, wherever it is held and however it
/// was come by: its seal changes, so no token made before verifies, nor one
/// renewed from such a token. `keep`: the token of the one who asks, which goes
/// on. As in [`end_every_session`] the new seal is kept first.
///
/// # Errors
/// The new seal could not be kept. Then nothing has ended.
pub(crate) async fn end_sessions_of(wa_id: &str, keep: Option<&str>) -> Result<(), String> {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let mut raw = [0u8; 16];
    ciris_crypto::random::fill(&mut raw).map_err(|e| format!("random: {e}"))?;
    let seal = {
        let seals = ACCOUNT_SEALS.read().expect("account seals lock");
        let now = seals.get(wa_id).cloned().unwrap_or_default();
        let kept = keep
            .filter(|t| session_token_is_authentic(t) && t.strip_prefix("sess:").and_then(|t| t.rsplit_once(':')).is_some_and(|(w, _)| w == wa_id))
            .and_then(session_nonce)
            .map(|n| (n.to_owned(), now.salt_of(n).to_owned()));
        AccountSeal { salt: hex::encode(raw), kept }
    };
    if let Some(kv) = session_kv() {
        let v = serde_json::to_vec(&seal).map_err(|e| e.to_string())?;
        kv.put(SESSION_KV_NS, &[SESSION_KV_SEAL, wa_id.as_bytes()].concat(), &v).await.map_err(|e| e.to_string())?;
    }
    ACCOUNT_SEALS.write().expect("account seals lock").insert(wa_id.to_owned(), seal);
    Ok(())
}

/// `HMAC-SHA256(secret, wa_id || 0x1f || nonce)`, base64url; with an account's
/// seal, `|| 0x1f || salt` as well.
fn session_mac(wa_id: &str, nonce: &str) -> String {
    use base64::Engine as _;
    use hmac::Mac as _;
    let key = *SESSION_SECRET.read().expect("session secret lock");
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(&key)
        .expect("HMAC accepts a 32-byte key");
    mac.update(wa_id.as_bytes());
    mac.update(&[0x1f]);
    mac.update(nonce.as_bytes());
    let salt = ACCOUNT_SEALS.read().expect("account seals lock").get(wa_id).map(|s| s.salt_of(nonce).to_owned()).unwrap_or_default();
    if !salt.is_empty() {
        mac.update(&[0x1f]);
        mac.update(salt.as_bytes());
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// Issue an opaque session token bound to `wa_id`.
///
/// # The random half is now VERIFIED (CIRISServer#394)
///
/// This minted `sess:<wa_id>:<random>` and [`resolve_bearer`] parsed the
/// `wa_id` back out, loaded the cert, and authenticated — **without ever looking
/// at the random half**. Any string in that position worked, so the token was a
/// bearer credential whose secret was decorative:
///
/// ```text
/// Authorization: Bearer sess:wa-root-<owner>:FORGEDXXXXXX
///   GET  /v1/auth/me       200   role: SYSTEM_ADMIN
///   POST /v1/admin/preview 200
/// ```
///
/// And the `wa_id` is not a secret either: `GET /v1/auth/owner-hint` is
/// unauthenticated and returns the owner's name, which IS the `wa_id` minus its
/// `wa-` prefix. So an unauthenticated GET yielded a SYSTEM_ADMIN session on a
/// node that binds `0.0.0.0`.
///
/// The lesson is the agent's, which had it right: `_get_key_id` is an INDEX and
/// `bcrypt.checkpw` is the GATE. We had the index and no gate. Here the gate is
/// an HMAC over `(wa_id, nonce)` under a per-process secret, compared in
/// constant time — self-verifying, so it needs no store and cannot be replayed
/// against a different `wa_id`.
pub(crate) fn issue_session_token(wa_id: &str) -> String {
    issue_session_token_ttl(wa_id, SESSION_TTL_SECS)
}

/// [`issue_session_token`] with an explicit lifetime. 0.6 rev 16: the nonce
/// carries its expiry, `<unix_secs>~<rand>`, under the MAC, so a token's
/// lifetime survives a restart (the secret is kept in the node's sealed
/// store, [`load_persistent_sessions`]) and is enforced, not advisory.
pub(crate) fn issue_session_token_ttl(wa_id: &str, ttl_secs: u64) -> String {
    use base64::Engine as _;
    let mut raw = [0u8; 24];
    ciris_crypto::random::fill(&mut raw).expect("CSPRNG for session token");
    let exp = now_unix().saturating_add(ttl_secs);
    let nonce = format!(
        "{exp}~{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let mac = session_mac(wa_id, &nonce);
    format!("sess:{wa_id}:{nonce}.{mac}")
}

/// Test seam: mint a real token (`tests/session_token_is_verified.rs`).
#[doc(hidden)]
pub fn test_support_issue_session_token(wa_id: &str) -> String {
    issue_session_token(wa_id)
}

/// Test seam (0.6 rev 16): a token with an explicit lifetime, for the expiry
/// test (`tests/owner_login_v62.rs`).
#[doc(hidden)]
pub fn test_support_issue_session_token_ttl(wa_id: &str, ttl_secs: u64) -> String {
    issue_session_token_ttl(wa_id, ttl_secs)
}

/// Verify a session token's MAC. `false` for anything not minted by this process
/// (under the CURRENT secret — a rotation fails every earlier mint, by design).
///
/// This answers "did we mint it", and ONLY that. "Is it still live" is
/// [`session_is_revoked`]'s question; [`session_token_is_authentic`] composes
/// the two. Logout needs them apart: a revoked-but-genuine token logging out
/// again is a 204 (already done), while a forged one is a 401 — folding the
/// questions would make double-logout indistinguishable from an attack.
fn session_mac_verifies(token: &str) -> bool {
    use subtle::ConstantTimeEq as _;
    let Some(rest) = token.strip_prefix("sess:") else {
        return false;
    };
    // `wa_id` may itself contain ':' (it does not today, but the parse must not
    // depend on that), so split the SECRET off the right-hand end.
    let Some((wa_id, secret)) = rest.rsplit_once(':') else {
        return false;
    };
    let Some((nonce, mac)) = secret.split_once('.') else {
        // A pre-#394 token (no MAC). Rejected: accepting it would preserve the
        // forgery, and the whole point is that the secret is now checked.
        return false;
    };
    let expected = session_mac(wa_id, nonce);
    expected.as_bytes().ct_eq(mac.as_bytes()).into()
}

/// The token's nonce segment (`sess:<wa_id>:<NONCE>.<mac>`), unverified.
/// Used only as the revocation-set key — never for a decision on its own.
fn session_nonce(token: &str) -> Option<&str> {
    let (nonce, _mac) = token
        .strip_prefix("sess:")?
        .rsplit_once(':')?
        .1
        .split_once('.')?;
    Some(nonce)
}

/// **Why the revocation set is bounded, and why the bound ROTATES rather than
/// evicts** (CIRISServer#403).
///
/// Tokens are stateless and carry no expiry, so a logged-out token must stay
/// revoked for the life of the secret that MAC'd it — and an authenticated
/// caller can loop refresh→logout to mint unbounded distinct nonces, making an
/// unbounded set a real memory vector. But FIFO/LRU eviction is WRONG here:
/// evicting an entry silently UN-revokes a logged-out token (age is no proxy
/// for expiry when tokens never expire). So on hitting the cap the session
/// secret is rotated and the set cleared: every outstanding session dies, which
/// is the documented restart semantics — fail-safe, loud, and never quietly
/// resurrecting a credential the user ended.
#[doc(hidden)]
pub const REVOKED_SESSION_CAP: usize = 4096;

/// Nonces of sessions ended by logout. The NONCE, not the whole token: 192
/// random bits make it unique per mint, and the stored value is not a
/// credential (without the MAC half it authenticates nothing). Shape after
/// `mesh_relay`'s replay guard, minus the eviction — see [`REVOKED_SESSION_CAP`]
/// for why eviction is replaced by rotation.
static REVOKED_SESSION_NONCES: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Has this (authentic) token been ended by logout?
fn session_is_revoked(token: &str) -> bool {
    let Some(nonce) = session_nonce(token) else {
        return false; // unparseable ⇒ the MAC gate already refuses it
    };
    REVOKED_SESSION_NONCES
        .lock()
        .expect("session revocation lock")
        .contains(nonce)
}

/// The composite gate every session-consuming door checks: minted by this
/// process AND not ended by logout. This is the ONE choke point — `wa_id_from_
/// token` sits behind it, so no handler can act on a revoked session's identity.
fn session_token_is_authentic(token: &str) -> bool {
    session_mac_verifies(token) && !session_expired(token) && !session_is_revoked(token)
}

/// The expiry a token's nonce carries (`<unix_secs>~<rand>`), or `None` for a
/// nonce with none (minted before 0.6 rev 16: refused).
fn session_expiry(token: &str) -> Option<u64> {
    session_nonce(token)?.split_once('~')?.0.parse().ok()
}

/// Has this token's lifetime passed (or does it carry none)?
fn session_expired(token: &str) -> bool {
    session_expiry(token).is_none_or(|exp| exp <= now_unix())
}

// ─── 0.6 rev 16: sessions survive a restart ─────────────────────────────────
//
// The HMAC secret and the logout set were process memory, so every session
// died with the process and a claimed owner had no way back in without a
// password. Both are now kept in a sealed store the engine opens under its one
// key root (`Engine::open_mls_state`, the same sealing the rooms' state uses),
// at `<data_dir>/session_state.kv`. Tokens carry their expiry (see
// `issue_session_token_ttl`), so a kept token lives exactly as long as it was
// issued for, across restarts, and no longer.

pub(crate) const SESSION_KV_NS: &str = "server_sessions";
const SESSION_KV_SECRET: &[u8] = b"secret";
const SESSION_KV_REVOKED: &[u8] = b"revoked:";
const SESSION_KV_SEAL: &[u8] = b"seal:";

static SESSION_KV: std::sync::OnceLock<Arc<ciris_persist::encrypted_kv::XChaChaKvStore>> =
    std::sync::OnceLock::new();

/// The sealed session store, once boot opened it (remember tokens live here
/// too: `auth::remember`).
pub(crate) fn session_kv() -> Option<Arc<ciris_persist::encrypted_kv::XChaChaKvStore>> {
    SESSION_KV.get().cloned()
}

/// Open the sealed session store, adopt its secret (or keep this process's
/// fresh one there), and reload the live logout set. Called once at boot
/// before any route is served; a failure leaves sessions process-local, as
/// before, and says so.
pub async fn load_persistent_sessions(engine: &Engine, data_dir: &std::path::Path) {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    if SESSION_KV.get().is_some() {
        return;
    }
    let kv = match engine.open_mls_state(data_dir.join("session_state.kv")).await {
        Ok((kv, _custody)) => Arc::new(kv),
        Err(e) => {
            tracing::warn!(error = %e, "sessions: the sealed session store did not open — sessions end with this process");
            return;
        }
    };
    // Before the secret: without the seals the sessions that were ended would be
    // back with it. Then rather all end.
    match kv.scan(SESSION_KV_NS, SESSION_KV_SEAL).await {
        Ok(rows) => {
            let mut read = std::collections::HashMap::new();
            for (key, v) in rows {
                let wa_id = key.strip_prefix(SESSION_KV_SEAL).and_then(|w| std::str::from_utf8(w).ok());
                match (wa_id, serde_json::from_slice::<AccountSeal>(&v)) {
                    (Some(w), Ok(seal)) => {
                        read.insert(w.to_owned(), seal);
                    }
                    _ => {
                        tracing::warn!("sessions: an account's seal could not be read — sessions end with this process");
                        return;
                    }
                }
            }
            *ACCOUNT_SEALS.write().expect("account seals lock") = read;
        }
        Err(e) => {
            tracing::warn!(error = %e, "sessions: the accounts' seals could not be read — sessions end with this process");
            return;
        }
    }
    match kv.get(SESSION_KV_NS, SESSION_KV_SECRET).await {
        Ok(Some(v)) if v.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&v);
            *SESSION_SECRET.write().expect("session secret lock") = k;
        }
        Ok(_) => {
            let k = *SESSION_SECRET.read().expect("session secret lock");
            if let Err(e) = kv.put(SESSION_KV_NS, SESSION_KV_SECRET, &k).await {
                tracing::warn!(error = %e, "sessions: could not keep the session secret — sessions end with this process");
                return;
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "sessions: the session secret could not be read — sessions end with this process");
            return;
        }
    }
    let now = now_unix();
    let mut live = 0usize;
    if let Ok(rows) = kv.scan(SESSION_KV_NS, SESSION_KV_REVOKED).await {
        let mut set = REVOKED_SESSION_NONCES.lock().expect("session revocation lock");
        for (key, _) in rows {
            let Some(nonce) = key.strip_prefix(SESSION_KV_REVOKED).and_then(|n| std::str::from_utf8(n).ok()) else {
                continue;
            };
            let exp = nonce.split_once('~').and_then(|(e, _)| e.parse::<u64>().ok()).unwrap_or(0);
            if exp > now {
                set.insert(nonce.to_owned());
                live += 1;
            } else {
                let kv = Arc::clone(&kv);
                let key = key.clone();
                tokio::spawn(async move {
                    let _ = kv.delete(SESSION_KV_NS, &key).await;
                });
            }
        }
    }
    let _ = SESSION_KV.set(kv);
    tracing::info!(revoked_live = live, "sessions: kept across restarts (sealed session store)");
}

/// Write-through of the logout set / a rotated secret to the sealed store.
fn persist_session_change(revoked_nonce: Option<String>, rotated_secret: Option<[u8; 32]>) {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let (Some(kv), Ok(h)) = (SESSION_KV.get().cloned(), tokio::runtime::Handle::try_current()) else {
        return;
    };
    h.spawn(async move {
        if let Some(k) = rotated_secret {
            if let Err(e) = kv.put(SESSION_KV_NS, SESSION_KV_SECRET, &k).await {
                tracing::warn!(error = %e, "sessions: the rotated secret was not kept");
            }
            if let Ok(rows) = kv.scan(SESSION_KV_NS, SESSION_KV_REVOKED).await {
                for (key, _) in rows {
                    let _ = kv.delete(SESSION_KV_NS, &key).await;
                }
            }
        }
        if let Some(n) = revoked_nonce {
            let mut key = SESSION_KV_REVOKED.to_vec();
            key.extend_from_slice(n.as_bytes());
            if let Err(e) = kv.put(SESSION_KV_NS, &key, b"").await {
                tracing::warn!(error = %e, "sessions: a logout was not kept; the token stays ended until a restart only");
            }
        }
    });
}

/// **Every session of this device ends**, whoever holds it: the secret that
/// signs them is replaced, so no token issued before verifies.
///
/// The new secret is KEPT FIRST and put in force after. The other way round, a
/// store that can't be written would end the sessions only until the next
/// start, which would load the old secret and with it bring them all back.
///
/// Nothing is counted: a token is signed and not stored, so this node doesn't
/// know how many there are.
///
/// # Errors
/// The new secret could not be kept. Then nothing has ended.
pub(crate) async fn end_every_session() -> Result<(), String> {
    use ciris_persist::encrypted_kv::EncryptedKVStore as _;
    let mut k = [0u8; 32];
    ciris_crypto::random::fill(&mut k).map_err(|e| format!("random: {e}"))?;
    // Without a sealed store the secret lives in this process alone, and a
    // start makes a new one anyway.
    let kv = session_kv();
    if let Some(kv) = &kv {
        kv.put(SESSION_KV_NS, SESSION_KV_SECRET, &k).await.map_err(|e| e.to_string())?;
    }
    *SESSION_SECRET.write().expect("session secret lock") = k;
    REVOKED_SESSION_NONCES.lock().expect("session revocation lock").clear();
    // What was kept about single sign-outs protects nothing any more.
    if let Some(kv) = &kv {
        if let Ok(rows) = kv.scan(SESSION_KV_NS, SESSION_KV_REVOKED).await {
            for (key, _) in rows {
                let _ = kv.delete(SESSION_KV_NS, &key).await;
            }
        }
    }
    Ok(())
}

/// End the session `token` names (CIRISServer#403). Returns `true` iff the
/// token is one this process minted — including one ALREADY revoked, so a
/// double logout stays idempotent. `false` means forged/foreign: nothing was
/// revoked and the caller should refuse.
///
/// At [`REVOKED_SESSION_CAP`] the secret rotates and the set clears instead of
/// evicting — see the cap's doc for why eviction would silently un-revoke.
pub(crate) fn revoke_session_token(token: &str) -> bool {
    if !session_mac_verifies(token) {
        return false;
    }
    let Some(nonce) = session_nonce(token) else {
        return false; // unreachable once the MAC verified, but never panic here
    };
    let mut revoked = REVOKED_SESSION_NONCES
        .lock()
        .expect("session revocation lock");
    if revoked.len() >= REVOKED_SESSION_CAP {
        // An expired token is refused on its own expiry, so its revocation
        // entry protects nothing: drop those before falling back to a rotate.
        // (Refresh revokes the token it replaces, #431, so the set grows with
        // ordinary use.)
        let now = now_unix();
        revoked.retain(|n| n.split_once('~').and_then(|(e, _)| e.parse::<u64>().ok()).is_some_and(|e| e > now));
    }
    if revoked.len() >= REVOKED_SESSION_CAP {
        let mut k = [0u8; 32];
        ciris_crypto::random::fill(&mut k).expect("CSPRNG for the rotated session secret");
        *SESSION_SECRET.write().expect("session secret lock") = k;
        revoked.clear();
        persist_session_change(None, Some(k));
        tracing::warn!(
            cap = REVOKED_SESSION_CAP,
            "session revocation set reached its cap — ROTATED the session secret and cleared \
             the set. Every outstanding session is now invalid (the same semantics as a node \
             restart); every signed-in user must log in again. This is the fail-safe answer: \
             evicting old entries instead would silently resurrect logged-out tokens."
        );
        return true; // the rotation revoked this token along with everything else
    }
    revoked.insert(nonce.to_string());
    persist_session_change(Some(nonce.to_string()), None);
    true
}

/// The `wa_id` an **authentic** session token names (`sess:<wa_id>:<nonce>.<mac>`).
///
/// # The parse IS the verification (CIRISServer#398)
///
/// This used to be a pure string split, and #394 put the MAC check inside
/// [`resolve_bearer`] alone. That left the other two callers reading a `wa_id`
/// out of an unverified string and acting on it:
///
/// - `POST /v1/auth/refresh` — minted a REAL, MAC'd session for that `wa_id`.
///   Forge `sess:<owner>:junk`, call refresh, receive a genuine owner token. The
///   forgery was closed at one door and left open one hop away.
/// - `POST /v1/auth/logout` — DEACTIVATED that `wa_id`'s cert. Unauthenticated
///   account lockout: anyone who could read `owner-hint` could disable the
///   owner.
///
/// Fixing three call sites would invite a fourth, so the unsafe operation is
/// gone instead: there is no way to obtain a `wa_id` from a token without the
/// MAC having verified. A caller cannot forget a check it cannot skip.
///
/// Found in review by Codex on the 0.5.168 PR — the refresh half. The logout
/// half came from asking what ELSE shared the shape.
pub fn wa_id_from_token(token: &str) -> Option<&str> {
    if !session_token_is_authentic(token) {
        return None;
    }
    wa_id_from_token_unverified(token)
}

/// The `wa_id` a token CLAIMS, with no authenticity check.
///
/// For logging and diagnostics only — never for a decision. Deliberately
/// separate and deliberately named, so that using it where the verified form
/// belongs is a visible choice rather than an accident.
fn wa_id_from_token_unverified(token: &str) -> Option<&str> {
    token
        .strip_prefix("sess:")?
        .rsplit_once(':')
        .map(|(id, _)| id)
}

/// A bearer→session-resolved caller — the fabric analogue of the agent's
/// `AuthContext`. Returned by [`resolve_bearer`] when a presented bearer token is
/// a live fabric session.
#[derive(Debug, Clone)]
pub struct SessionCaller {
    /// The authenticated `wa_id` (the absorbed login identifier).
    pub wa_id: String,
    /// The caller's display name (`wa_cert.name`).
    pub name: String,
    /// The API role bridged from `wa_cert.role`.
    pub role: UserRole,
    /// The effective permission set for the role.
    pub permissions: Vec<Permission>,
    /// ATTRIBUTION (CIRISServer device-grant): the distinct ACTOR a delegated
    /// device-grant token acts AS. `None` for a normal owner/user session (the
    /// principal IS the actor); `Some(client_id)` for a delegated token issued by
    /// the RFC-8628-shaped device-authorization grant — the caller wields the
    /// owner's AUTHORITY (`wa_id`/`role`/`permissions` are the owner's) but every
    /// action is attributable to this actor, NOT to the owner directly.
    pub actor: Option<String>,
    /// The delegation's owner-set constraints (`Some` iff `actor.is_some()` — a
    /// delegated caller). The [`crate::auth::gate::authorize_delegated`] guard reads
    /// these to enforce the action allow/deny-list on every owner-gated op. `None`
    /// for a normal owner session (unconstrained beyond its role).
    pub constraints: Option<DelegationConstraints>,
}

/// Owner-set bounds on a delegation grant (the enforceable subset of the CC 2.4.1.2
/// `delegated_scope[]` + `delegation_purpose` axes; see `FSD/DELEGATION_CONSTRAINTS.md`).
/// Rides inside the signed `delegates_to` envelope AND is cached on the in-memory
/// grant. Default = unconstrained (back-compat with today's coarse full grant).
/// MVP axes: action allow/deny + goal (duration is carried by the edge `expires_at`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationConstraints {
    /// Allow-list of capability-verb strings (e.g. `"announce"`, `"peer"`). `None`
    /// = every verb permitted (subject to the server NEVER-list); `Some([])` =
    /// read-only. A verb absent from a `Some(_)` list is denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions_allow: Option<Vec<String>>,
    /// Deny-list of capability-verb strings — always wins over the allow-list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions_deny: Vec<String>,
    /// CC 2.4.1.2 `delegation_purpose` — the human-readable goal the delegation is
    /// scoped to. Surfaced to the consumer; not itself an enforcement gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
}

impl DelegationConstraints {
    /// `true` when no bound is set (the unconstrained legacy grant) — used to decide
    /// whether to write a `constraints` member into the `delegates_to` envelope.
    pub fn is_unconstrained(&self) -> bool {
        self.actions_allow.is_none() && self.actions_deny.is_empty() && self.goal.is_none()
    }

    /// TIGHTEN-ONLY composition: fold an approver's constraints onto `self` (the
    /// grant's existing bound) so the result is **never broader** than either input.
    /// - allow-list: set-intersection (absent = "all verbs", so `∩` narrows toward
    ///   whichever side restricts; two lists → their intersection).
    /// - deny-list: union (every denial from either side sticks).
    /// - goal: the approver's, falling back to the existing.
    ///
    /// An approver can only ever NARROW authority, never widen it.
    pub fn tightened_with(&self, approver: &DelegationConstraints) -> DelegationConstraints {
        let actions_allow = match (&self.actions_allow, &approver.actions_allow) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a.clone()),
            (Some(a), Some(b)) => Some(a.iter().filter(|x| b.contains(x)).cloned().collect()),
        };
        let mut actions_deny = self.actions_deny.clone();
        for d in &approver.actions_deny {
            if !actions_deny.contains(d) {
                actions_deny.push(d.clone());
            }
        }
        DelegationConstraints {
            actions_allow,
            actions_deny,
            goal: approver.goal.clone().or_else(|| self.goal.clone()),
        }
    }
}

// ─── Delegated device-grant token registry (CIRISServer device-grant) ─────────
//
// A delegated token is an opaque random bearer registered HERE when the owner
// approves a device-authorization grant. No 0.6 route issues one (the
// `/v1/auth/device/*` doors answer a named 501). It is NOT a
// `wa_cert` session row — it is an in-process grant of the owner's authority to a
// distinct actor (the `client_id`). Kept in-process (MVP, matching the manager's
// in-memory device-code store); a node restart drops outstanding delegations.

/// A live delegated grant: the owner's authority + the actor it is attributed to.
///
/// The bearer token + this registry entry are an **ephemeral session credential**
/// (like any login session — dropped on restart, TTL-bounded). The DURABLE,
/// revocable authority behind it is a signed `delegates_to(owner → actor)` CEG
/// attestation the approval signed; `owner_key_id` /
/// `client_id` / `scope` are the edge coordinates so [`resolve_bearer`] can
/// re-check the GRAPH (`reachable_under_scope`) on every use — an owner who
/// `withdraws` the edge kills the bearer immediately, not just at TTL.
#[derive(Debug, Clone)]
pub struct DelegatedGrant {
    /// The PRINCIPAL — the approving owner's `wa_id`. The delegated caller acts
    /// with this identity's authority.
    pub owner_wa_id: String,
    /// The owner's role at approval time — the authority the actor wields.
    pub owner_role: UserRole,
    /// The owner's federation key_id — the `attesting_key_id` of the durable
    /// `delegates_to` edge this bearer is backed by (the graph re-check issuer).
    pub owner_key_id: String,
    /// The ACTOR — the `client_id` the grant was issued to (attribution). This is
    /// the actor's federation key_id (the `attested_key_id` of the edge).
    pub client_id: String,
    /// The granted scope (the `delegates_to` edge scope, e.g.
    /// `owner:act-on-behalf`) — also the scope `reachable_under_scope` re-checks.
    pub scope: String,
    /// Unix-epoch seconds after which the delegated token is expired.
    pub expires_at: u64,
    /// Unix-epoch seconds the grant was issued (the bearer minted). Part of the
    /// characteristics surfaced to the consumer on every use.
    pub issued_at: u64,
    /// CC 2.4.1.2 `delegation_purpose` — the human-readable goal the delegation is
    /// scoped to (owner-supplied). `None` for a bare act-on-behalf grant.
    pub purpose: Option<String>,
    /// The `attestation_id` of the durable `delegates_to(owner → actor)` edge that
    /// backs this bearer (the revocation target / audit anchor), when known.
    pub attestation_id: Option<String>,
    /// The owner-set constraints on this delegation (default = unconstrained).
    pub constraints: DelegationConstraints,
}

/// The FULL, consumer-visible characteristics of a delegation grant. Serialized
/// into (a) the issuance response body (`/delegate`, `/claim`, `/token`) and (b)
/// the `X-CIRIS-Delegation` response header on EVERY authenticated use, so a
/// delegated caller can always see exactly what authority it is operating under
/// (transparency-by-default; no silent scope). Future axes (resources, actions,
/// tasks, deny-lists — see `FSD/DELEGATION_CONSTRAINTS.md`) extend this struct.
#[derive(Debug, Clone, Serialize)]
pub struct GrantCharacteristics {
    /// The ACTOR the grant is attributed to (the client's federation key_id).
    pub actor: String,
    /// The PRINCIPAL whose authority the actor wields (owner's `wa_id`).
    pub on_behalf_of: String,
    /// The owner's federation key_id (the backing edge's `attesting_key_id`).
    pub owner_key_id: String,
    /// The authority level the actor wields (the owner's role).
    pub role: String,
    /// The granted scope(s) — `reachable_under_scope` re-checks these on every use.
    pub scope: Vec<String>,
    /// CC 2.4.1.2 `delegation_purpose` — the goal the delegation is scoped to.
    pub purpose: Option<String>,
    /// Whether the actor may RE-delegate (sub-delegation). Always `false` today.
    pub sub_delegation: bool,
    /// Unix-epoch seconds the grant was issued.
    pub issued_at: u64,
    /// CC 2.4.1.2 `delegation_valid_until` — unix-epoch expiry.
    pub expires_at: u64,
    /// Seconds until expiry at the moment this response was produced (≥ 0).
    pub expires_in: u64,
    /// The durable backing `delegates_to` attestation id (revocation/audit anchor).
    pub attestation_id: Option<String>,
    /// The owner-set action allow-list the delegate is bound to (`None` = all verbs
    /// permitted, subject to the server never-list). Shown so the consumer knows
    /// exactly which owner-ops it may perform.
    pub actions_allow: Option<Vec<String>>,
    /// The owner-set action deny-list (always overrides the allow-list).
    pub actions_deny: Vec<String>,
}

impl DelegatedGrant {
    /// Project this grant into its consumer-visible [`GrantCharacteristics`].
    pub fn characteristics(&self) -> GrantCharacteristics {
        let now = now_unix();
        GrantCharacteristics {
            actor: self.client_id.clone(),
            on_behalf_of: self.owner_wa_id.clone(),
            owner_key_id: self.owner_key_id.clone(),
            role: self.owner_role.as_str().to_string(),
            // Scope is a single edge scope today; presented as a list so the future
            // multi-scope form (FSD delegated_scope[]) is wire-compatible.
            scope: vec![self.scope.clone()],
            // The goal is the constraint's `goal`, falling back to the grant purpose.
            purpose: self
                .constraints
                .goal
                .clone()
                .or_else(|| self.purpose.clone()),
            sub_delegation: false,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            expires_in: self.expires_at.saturating_sub(now),
            attestation_id: self.attestation_id.clone(),
            actions_allow: self.constraints.actions_allow.clone(),
            actions_deny: self.constraints.actions_deny.clone(),
        }
    }
}

/// Resolve a `dgrant:` bearer token to its live grant's [`GrantCharacteristics`]
/// (or `None` for a non-delegated / unknown / expired token). Backs the
/// `X-CIRIS-Delegation` transparency header that
/// [`crate::delegation_transparency::attach_delegation_header`] stamps on every
/// response served under a `dgrant:` bearer (compose layers it on the read API).
pub fn characteristics_for_token(token: &str) -> Option<GrantCharacteristics> {
    if !token.starts_with(DELEGATED_TOKEN_PREFIX) {
        return None;
    }
    lookup_delegated_grant(token).map(|g| g.characteristics())
}

/// The opaque-delegated-token prefix. A delegated token is `dgrant:<rand>` — a
/// random opaque handle into [`DELEGATED_GRANTS`] (the owner_wa_id / client_id
/// live in the registry, NOT in the token string, so the token leaks nothing).
pub const DELEGATED_TOKEN_PREFIX: &str = "dgrant:";

static DELEGATED_GRANTS: LazyLock<Mutex<HashMap<String, DelegatedGrant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Current unix-epoch seconds.
pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Register a delegated grant and return its opaque bearer token (`dgrant:<rand>`).
/// No 0.6 route calls it; the tests do, to prove such a bearer is refused.
pub fn register_delegated_grant(grant: DelegatedGrant) -> String {
    use base64::Engine as _;
    let mut raw = [0u8; 24];
    ciris_crypto::random::fill(&mut raw).expect("CSPRNG for delegated-grant token");
    let r = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let token = format!("{DELEGATED_TOKEN_PREFIX}{r}");
    DELEGATED_GRANTS
        .lock()
        .expect("delegated grants lock")
        .insert(token.clone(), grant);
    token
}

/// Resolve a delegated token to its live, unexpired grant (expired entries are
/// pruned on access). Returns `None` for an unknown or expired token.
fn lookup_delegated_grant(token: &str) -> Option<DelegatedGrant> {
    let mut map = DELEGATED_GRANTS.lock().expect("delegated grants lock");
    let grant = map.get(token)?.clone();
    if grant.expires_at <= now_unix() {
        map.remove(token);
        return None;
    }
    Some(grant)
}

/// List the LIVE, unexpired delegated grants (expired entries pruned on access).
/// Backs the owner's "Delegations" surface (`GET /v1/auth/device/grants`). Returns
/// the grants only — the opaque tokens never leave the registry.
pub fn list_delegated_grants() -> Vec<DelegatedGrant> {
    let now = now_unix();
    let mut map = DELEGATED_GRANTS.lock().expect("delegated grants lock");
    map.retain(|_, g| g.expires_at > now);
    map.values().cloned().collect()
}

/// Revoke every live delegated grant issued to `client_id` (the owner withdrawing
/// a delegation). Returns the number removed.
pub fn revoke_delegated_grants_for(client_id: &str) -> usize {
    let mut map = DELEGATED_GRANTS.lock().expect("delegated grants lock");
    let before = map.len();
    map.retain(|_, g| g.client_id != client_id);
    before - map.len()
}

/// The bearer→session bridge (CIRISServer#9, gap #6).
///
/// Where the agent's `dependencies/auth.py` accepted a bearer **JWT**, the fabric
/// is the single token issuer and accepts its own opaque **session** token. This
/// resolves a raw bearer token (the value AFTER `Bearer `) to a [`SessionCaller`]:
///
/// 1. it MUST be a fabric session token (`sess:<wa_id>:<rand>`) — anything else
///    (API key, `service:` token, `username:password`) is NOT a session and
///    returns `Ok(None)` so the caller can fall through to those other auth modes
///    exactly as the agent's dispatch chain did; a session ended by logout fails
///    the composite gate here too (CIRISServer#403);
/// 2. the bound `wa_cert` row must exist and be `active` — a deactivated
///    IDENTITY (`set_active(false)`) fails closed (`Ok(None)`).
pub async fn resolve_bearer(
    engine: &Engine,
    bearer_token: &str,
) -> Result<Option<SessionCaller>, store::StoreError> {
    // (0) A DELEGATED device-grant token (`dgrant:<rand>`) acts on the owner's
    // authority only while a signed `delegates_to(owner → actor)` row says so,
    // re-read on every use. Persist 63 reads no such row (`reachable_under_scope`
    // is gone with the 0.5 delegation plane), so there is no authority to find:
    // refused, and by name in the log (CIRISServer#389).
    if bearer_token.starts_with(DELEGATED_TOKEN_PREFIX) {
        tracing::info!(
            branch = "delegation_unsupported",
            known = lookup_delegated_grant(bearer_token).is_some(),
            "bearer refused: a delegated device grant, whose authority this node can't check"
        );
        return Ok(None);
    }

    let Some(wa_id) = wa_id_from_token(bearer_token) else {
        // Not necessarily an error — API keys and service tokens fall through
        // here by design — but it must be SAYABLE, because a revoked session
        // also lands here and used to vanish without a line (CIRISServer#389).
        tracing::info!(
            branch = "not_a_token",
            "bearer is not a live session token (not sess-shaped, MAC does not verify, or the \
             session was ended by logout) — falling through to the other auth modes"
        );
        return Ok(None); // not a session token — let other auth modes handle it.
    };
    // THE GATE (CIRISServer#394). Everything below this line trusts `wa_id`, and
    // `wa_id` comes out of the token the caller supplied — so the token must be
    // proven to be one we minted BEFORE it is used to look anything up.
    if !session_token_is_authentic(bearer_token) {
        tracing::info!(
            "rejected a session token whose MAC does not verify — forged, tampered, or minted \
             before this process started"
        );
        return Ok(None);
    }
    let Some(cert) = store::get(engine, wa_id).await? else {
        tracing::info!(
            branch = "cert_absent",
            wa_id,
            "bearer refused: the session's MAC verifies but no wa_cert row carries its wa_id — \
             the token outlived its account, or this node is reading a different database"
        );
        return Ok(None);
    };
    if !cert.active {
        tracing::info!(
            branch = "cert_inactive",
            wa_id,
            "bearer refused: the session's wa_cert row is INACTIVE — the identity was \
             deactivated (api-key revoke, duplicate-pair retirement, or an admin act)"
        );
        return Ok(None);
    }
    let role = UserRole::from_wa_role(cert.role);
    // THE PERSON IS ON THIS DEVICE (CC 3.1.3.1, `crate::session_claims`). This
    // is the one line every one of their authenticated requests passes, so it
    // is where attendance is observed — not at boot, which would make whichever
    // device came up first take the person's exchanges. Only the OWNER's own
    // session counts: the delegated branch above returned before here (a
    // helper acting for the person is not the person), and a lesser role on a
    // shared node is not the person whose self this node is.
    if role == UserRole::SystemAdmin {
        crate::session_claims::Attendance::global().note_presence();
    }
    Ok(Some(SessionCaller {
        wa_id: cert.wa_id,
        name: cert.name,
        role,
        permissions: permissions_for(role),
        constraints: None, // a normal owner session carries no delegation constraints.
        actor: None,       // a normal session: the principal IS the actor.
    }))
}

async fn login(State(st): State<SessionState>, ext: axum::http::Extensions, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let req: LoginRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        // CIRISServer#1063: a body the node cannot read is said by its own id;
        // the parser's words (which name fields) go in `detail`, not `error`.
        Err(e) => {
            return refuse_detail(
                StatusCode::BAD_REQUEST,
                "auth.login.body_invalid",
                "The sign-in couldn't be read, so you're not signed in. Try again.",
                e,
            )
        }
    };

    // CIRISServer#1150: after a few wrong tries the next one waits, asked and
    // counted before the name is looked up, so that a wait says nothing of who
    // exists, and tries sent at once are each counted.
    let peer = ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
    let attempt = match super::brake::Try::begin(
        crate::caller_address::caller_address(&headers, peer),
        crate::caller_address::is_own_device(&headers, peer),
        &req.username,
    ) {
        Ok(t) => t,
        Err(wait) => {
            // Rounded up: a try at the second named is let through.
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            // No `Retry-After`: app 0.8.2 takes every 429 for the assistant's
            // request limit and holds everything it asks of this node for as
            // long as that header says, the next sign-in among it.
            return super::refusal::refuse_with(
                StatusCode::TOO_MANY_REQUESTS,
                "auth.login.too_many_tries",
                "Too many wrong passwords in a row. Wait a moment, then try again.",
                serde_json::json!({ "retry_after_secs": secs }),
            );
        }
    };

    // Resolve the login identifier → WA cert the way the agent's `_users` cache
    // did (multi-key): `wa_id`, OAuth `"<provider>:<external_id>"`, OR the human
    // `name` (the friendly username the wizard stamps on the owner ROOT). The
    // session is still issued against the resolved `cert.wa_id`.
    // EVERY BRANCH IS LOGGED — CIRISServer#389.
    //
    // The wire responses below are deliberately unchanged: two branches share
    // "invalid credentials" so a caller cannot probe whether an account exists,
    // and that is correct. But nothing distinguished them ANYWHERE, so a failed
    // login was a guess between "the node has never heard of this user" and
    // "the stored hash did not match" — two causes with opposite fixes. That
    // cost CIRISAgent the adoption of #1028: they could not tell which.
    //
    // The log is node-side and never reaches the client, so it can be specific.
    // wa_id at INFO (an internal id, and the thing an operator greps); human
    // NAMES only at DEBUG, because a name is the user's, not the operator's.
    let (cert, matched) = match store::resolve_login_detailed(&st.engine, &req.username).await {
        Ok(Ok(hit)) => hit,
        Ok(Err(miss)) => {
            tracing::info!(
                identifier = %req.username,
                certs_scanned = miss.scanned,
                "login failed: no cert resolved for identifier — tried wa_id, \
                 \"<provider>:<external_id>\", then exact human name"
            );
            // The distinct zeroes, kept distinct: ZERO certs scanned means this
            // node's wa_cert store is EMPTY (it is reading a different database
            // than whatever created the account); a NON-zero count means the
            // certs are present and none is named that. Saying which turns a
            // guess into a lookup.
            if miss.scanned == 0 {
                tracing::info!(
                    "login failed: the wa_cert store holds NO certs at all — this node is not \
                     reading the database the account was created in"
                );
            } else {
                tracing::debug!(
                    names = ?miss.names,
                    "login failed: the names this node CAN match (login uses the WHOLE name, \
                     exactly; owner-hint shows only its first token, which is why a first name \
                     alone is refused)"
                );
            }
            attempt.was_wrong();
            return refuse(
                StatusCode::UNAUTHORIZED,
                "auth.login.invalid_credentials",
                "Invalid username or password. Please try again.",
            );
        }
        // An ambiguous NAME is not a store outage and must not read as one — the
        // store is fine, the graph is not. It is also not "invalid credentials":
        // the credential may be perfectly correct and simply belong to the other
        // cert, which is exactly how CIRISAgent#1029 presented — an eternal
        // `password mismatch` against a password that worked in Python.
        //
        // 409 CONFLICT, and the message names both wa_ids: this is the one login
        // failure an operator can actually FIX, and only if they are told what
        // collided. Leaking the wa_ids here is safe — resolution already failed,
        // so this says nothing about whether any credential is valid.
        Err(e @ store::StoreError::AmbiguousLoginName { .. }) => {
            tracing::error!(
                identifier = %req.username, error = %e,
                "login REFUSED: this name resolves to more than one active cert. Choosing one \
                 would authenticate the caller as whichever the node ordered first."
            );
            attempt.was_none();
            return refuse(
                StatusCode::CONFLICT,
                "auth.login.ambiguous_name",
                e.to_string(),
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "login failed: identity store unavailable");
            attempt.was_none();
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth.login.store_unavailable",
                format!("store: {e}"),
            );
        }
    };
    if !cert.active {
        tracing::info!(wa_id = %cert.wa_id, "login failed: account is inactive");
        return refuse(
            StatusCode::FORBIDDEN,
            "auth.login.account_inactive",
            "That account is turned off on this device. Sign in with a different account.",
        );
    }
    let Some(hash) = cert.password_hash.as_deref() else {
        tracing::info!(
            wa_id = %cert.wa_id, matched_on = matched.as_str(),
            "login failed: cert resolved but has NO password_hash (an OAuth-only or \
             not-yet-provisioned identity)"
        );
        return refuse(
            StatusCode::UNAUTHORIZED,
            "auth.login.no_password_set",
            "That account has no password on this device. Sign in the way you did before, for example with Google or Apple.",
        );
    };
    if !verify_password(&req.password, hash) {
        tracing::info!(
            wa_id = %cert.wa_id, matched_on = matched.as_str(),
            "login failed: password mismatch — the cert WAS resolved, so this is the credential, \
             not the identifier (PBKDF2-HMAC-SHA256, 100k iters, base64(salt32||key32))"
        );
        // The SAME reason_id and the byte-identical body as the resolve miss
        // above — a caller must not be able to probe which accounts exist
        // (pinned by tests/login_identifier.rs).
        attempt.was_wrong();
        return refuse(
            StatusCode::UNAUTHORIZED,
            "auth.login.invalid_credentials",
            "Invalid username or password. Please try again.",
        );
    }

    attempt.was_right();
    let _ = store::touch_login(&st.engine, &cert.wa_id).await;
    let role = UserRole::from_wa_role(cert.role);
    // The success path logs in the SAME place as the failures, so "it worked"
    // and "it did not" are one grep. A log that only records failures cannot
    // tell an operator whether the request arrived at all.
    tracing::info!(
        wa_id = %cert.wa_id, role = role.as_str(), matched_on = matched.as_str(),
        "login ok"
    );
    (
        StatusCode::OK,
        Json(SessionGrant::issue(&cert.wa_id, &role)),
    )
        .into_response()
}

// ─── POST /v1/auth/logout ───────────────────────────────────────────────────

/// End the CALLING SESSION, and only it (CIRISServer#403).
///
/// This used to `set_active(false)` the token's `wa_cert` — revoking the
/// IDENTITY, not the session. On a personal node that cert is the owner's ROOT,
/// so logging out locked the owner out of their own node irreversibly (nothing
/// reactivates a ROOT) and, with zero active roots, REOPENED first-run — the
/// next claimant could own the node. One tap on "sign out" did all of that.
///
/// Now logout is state-free at the store: the session's nonce goes into the
/// in-process revocation set ([`revoke_session_token`]) and the cert is never
/// touched. Sibling token B under the same `wa_id` stays live — sessions are
/// individually revocable, exactly what "log out" means.
///
/// Idempotent by construction: a second logout of the same token still MAC-
/// verifies (the gate here is [`session_mac_verifies`], NOT the composite), so
/// it answers 204 again. Only a token this process never minted gets a 401.
async fn logout(headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "auth.session.missing_bearer",
            "missing or malformed bearer token",
        );
    };
    // A DELEGATED grant is registry-backed, not MAC-backed: logging out drops
    // the registry row. Removal of an absent row is the same end state (the
    // bearer is dead either way), so this too is idempotent.
    if token.starts_with(DELEGATED_TOKEN_PREFIX) {
        DELEGATED_GRANTS
            .lock()
            .expect("delegated grants lock")
            .remove(token);
        return StatusCode::NO_CONTENT.into_response();
    }
    if revoke_session_token(token) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        refuse(
            StatusCode::UNAUTHORIZED,
            "auth.session.invalid_token",
            "not a session token this node minted — nothing to log out",
        )
    }
}

// ─── GET /v1/auth/me ────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct UserInfo {
    user_id: String,
    username: String,
    role: String,
    permissions: Vec<Permission>,
    active: bool,
}

async fn me(State(st): State<SessionState>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "auth.session.missing_bearer",
            "missing or malformed bearer token",
        );
    };
    // The bearer→session bridge: resolve the opaque session token to its bound,
    // active `wa_cert` row (revoked/logged-out sessions fail closed here).
    match resolve_bearer(&st.engine, token).await {
        Ok(Some(caller)) => (
            StatusCode::OK,
            Json(UserInfo {
                user_id: caller.wa_id,
                username: caller.name,
                role: caller.role.as_str().to_string(),
                permissions: caller.permissions,
                active: true,
            }),
        )
            .into_response(),
        Ok(None) => refuse(
            StatusCode::UNAUTHORIZED,
            "auth.session.inactive",
            "Your sign-in has ended. Sign in again.",
        ),
        // `me` and `refresh` share login's store outage (CIRISServer#1063):
        // each is the app asking whether its sign-in still stands. The cause
        // goes in `detail` and the log, never in `error`.
        Err(e) => refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth.login.store_unavailable",
            "This device could not read its identity store, so sign-in could not be completed. This is a problem with this device, not with your account.",
            format!("store: {e}"),
        ),
    }
}

// ─── POST /v1/auth/refresh ──────────────────────────────────────────────────

async fn refresh(State(st): State<SessionState>, headers: HeaderMap) -> Response {
    let presented = bearer(&headers).map(str::to_owned);
    let Some(wa_id) = presented.as_deref().and_then(|t| wa_id_from_token(t).map(str::to_owned)) else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "auth.session.missing_bearer",
            "missing or malformed bearer token",
        );
    };
    match store::get(&st.engine, &wa_id).await {
        Ok(Some(c)) if c.active => {
            // A refresh REPLACES the token (#431): the presented one is
            // revoked, so a stolen token can't keep minting live siblings.
            if let Some(old) = presented.as_deref() {
                revoke_session_token(old);
            }
            let role = UserRole::from_wa_role(c.role);
            // SYSTEM_ADMIN gets the short (24h) window; others 30d — mirrors the
            // agent's refresh policy.
            // The owner's window is THE session lifetime (one place: a test-anchor
            // build's CIRIS_TEST_SESSION_TTL_SECS shortens a refreshed session
            // too, so a harness can watch it end; CIRISServer#992 follow-up).
            let expires_in = if role == UserRole::SystemAdmin {
                session_ttl_secs()
            } else {
                2_592_000
            };
            (
                StatusCode::OK,
                Json(SessionGrant::issue_with_ttl(&c.wa_id, &role, expires_in)),
            )
                .into_response()
        }
        // The same refusal `me` gives a session whose cert is gone or inactive:
        // one id for "this session no longer stands" (CIRISServer#1063).
        Ok(_) => refuse(
            StatusCode::UNAUTHORIZED,
            "auth.session.inactive",
            "Your sign-in has ended. Sign in again.",
        ),
        // `me` and `refresh` share login's store outage (CIRISServer#1063):
        // each is the app asking whether its sign-in still stands. The cause
        // goes in `detail` and the log, never in `error`.
        Err(e) => refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth.login.store_unavailable",
            "This device could not read its identity store, so sign-in could not be completed. This is a problem with this device, not with your account.",
            format!("store: {e}"),
        ),
    }
}

// ─── GET /v1/auth/owner-hint (unauthenticated) ──────────────────────────────

#[derive(Debug, Serialize)]
struct OwnerHint {
    masked_email: Option<String>,
    first_name: Option<String>,
    auth_type: Option<String>,
    oauth_provider: Option<String>,
}

/// Mask an email for the GDPR-safe owner hint (`a***@e***.com`).
fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let l = local
                .chars()
                .next()
                .map(|c| c.to_string())
                .unwrap_or_default();
            let d = domain
                .chars()
                .next()
                .map(|c| c.to_string())
                .unwrap_or_default();
            format!("{l}***@{d}***")
        }
        None => "***".to_string(),
    }
}

/// **The node owner's record** (CIRISAgent#1316 follow-up: the agent's
/// `GET /v1/users/{id}` 404ed for the node-claimed owner, whose record is not in
/// the brain's table). The founding owner is the earliest active ROOT WaCert,
/// as [`owner_hint`] reads it; `role` is persist's `WaRole` wire form (`"root"`)
/// and `user_role` the session role; `owner_key_id` is `owner_of(node_key_id)`, the
/// fed-ID the node is bound to (`null` for a legacy ROOT with no binding). No
/// field is invented: what the cert does not carry is absent. `None` when the
/// node has no ROOT.
pub async fn owner_record(
    engine: &Engine,
    node_key_id: &str,
) -> Result<Option<serde_json::Value>, store::StoreError> {
    let Some(founder) = store::list_by_role(engine, WaRole::Root, 1000)
        .await?
        .into_iter()
        .min_by_key(|c| c.created)
    else {
        return Ok(None);
    };
    let owner_key_id = crate::auth::ownership::owner_of(
        engine.federation_directory().as_ref(),
        node_key_id,
    )
    .await
    .ok()
    .flatten();
    Ok(Some(serde_json::json!({
        "wa_id": founder.wa_id,
        "name": founder.name,
        // persist's `WaRole` serde form (`"root"`), the agent's WARole.
        "role": founder.role,
        // The session role the same cert resolves to (`"SYSTEM_ADMIN"`).
        "user_role": UserRole::from_wa_role(founder.role).as_str(),
        "created_at": founder.created.to_rfc3339(),
        "owner_key_id": owner_key_id,
        // How the owner signs in, read as `owner_hint` reads it (the cert's
        // token type), plus whether a password is set — both stated by the cert.
        "auth_type": founder.token_type.as_sql_str(),
        "has_password": founder.password_hash.is_some(),
        "oauth_provider": founder.oauth_provider,
    })))
}

async fn owner_hint(State(st): State<SessionState>, ext: axum::http::Extensions, headers: HeaderMap) -> Response {
    let here = super::loopback::caller_is_loopback(&ext, &headers);
    // The founding owner is the earliest ROOT (SYSTEM_ADMIN) WA cert. We list
    // ROOT-role active certs (ordered created DESC) and take the oldest.
    let founder = match store::list_by_role(&st.engine, WaRole::Root, 1000).await {
        Ok(v) => v.into_iter().min_by_key(|c| c.created),
        // CIRISServer#1063: its own id, so the sign-in screen can tell a store
        // outage from a node that names no owner (both used to draw nothing).
        Err(e) => {
            return refuse_detail(
                StatusCode::SERVICE_UNAVAILABLE,
                "auth.owner_hint.store_unavailable",
                "This device couldn't read who owns it right now. Try again shortly.",
                format!("store: {e}"),
            )
        }
    };
    let hint = founder.map(|c| {
        if !here {
            return OwnerHint { masked_email: None, first_name: None, auth_type: Some(c.token_type.as_sql_str().to_string()), oauth_provider: None };
        }
        // The agent surfaces a masked email + first name only (GDPR). The email
        // lives in oauth_links / name; we mask whatever's available.
        let email = c
            .oauth_links
            .as_ref()
            .and_then(|v| v.get("email"))
            .and_then(|v| v.as_str())
            .map(mask_email);
        OwnerHint {
            masked_email: email,
            // The owner's display name (0.6.7) when the node holds one: on
            // 0.6 the cert's own name is `root:<key id>`, which is not a
            // name. Its first word only, as before.
            first_name: c
                .name
                .strip_prefix("root:")
                .and_then(crate::names::owner_hint_name)
                .or_else(|| (!c.name.starts_with("root:")).then(|| c.name.clone()))
                .and_then(|n| n.split_whitespace().next().map(str::to_owned)),
            auth_type: Some(c.token_type.as_sql_str().to_string()),
            oauth_provider: c.oauth_provider,
        }
    });
    (
        StatusCode::OK,
        Json(serde_json::json!({ "owner_hint": hint })),
    )
        .into_response()
}

// ─── helpers ────────────────────────────────────────────────────────────────

/// Extract a bearer token from the `Authorization` header.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

/// The session router — merge onto the read-API listener.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/auth/login", axum::routing::post(login))
        .route("/v1/auth/logout", axum::routing::post(logout))
        .route("/v1/auth/me", axum::routing::get(me))
        .route("/v1/auth/refresh", axum::routing::post(refresh))
        .route("/v1/auth/owner-hint", axum::routing::get(owner_hint))
        .with_state(SessionState { engine })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One account's sessions end, nobody else's; a session renewed from a copy
    /// ends with them; the one that asked goes on, until it is ended itself.
    #[tokio::test]
    async fn an_accounts_sessions_end_together() {
        let (me, friend) = ("wa-end-me", "wa-end-friend");
        let (mine, copy, hers) = (issue_session_token(me), issue_session_token(me), issue_session_token(friend));
        let renewed = issue_session_token_ttl(me, 2_592_000);
        end_sessions_of(me, Some(&mine)).await.unwrap();
        assert!(session_token_is_authentic(&mine) && session_token_is_authentic(&hers));
        assert!(!session_token_is_authentic(&copy) && !session_token_is_authentic(&renewed));
        let new = issue_session_token(me);
        assert!(session_token_is_authentic(&new), "a new sign-in works");
        // Again, from the newer one: the first ends as well.
        end_sessions_of(me, Some(&new)).await.unwrap();
        assert!(session_token_is_authentic(&new) && !session_token_is_authentic(&mine));
        // Neither a stranger's token nor an ended one is kept.
        end_sessions_of(me, Some(&hers)).await.unwrap();
        assert!(!session_token_is_authentic(&new) && session_token_is_authentic(&hers));
        end_sessions_of(me, Some(&mine)).await.unwrap();
        assert!(!session_token_is_authentic(&mine), "what has ended does not come back");
        // Signed out by itself, a kept one stays signed out.
        let last = issue_session_token(me);
        end_sessions_of(me, Some(&last)).await.unwrap();
        assert!(revoke_session_token(&last) && !session_token_is_authentic(&last));
    }

    #[test]
    fn session_token_round_trips_wa_id() {
        let t = issue_session_token("wa-2026-01-01-ABCDEF");
        assert_eq!(wa_id_from_token(&t), Some("wa-2026-01-01-ABCDEF"));
        assert!(t.starts_with("sess:"));
    }

    #[test]
    fn email_masking_is_gdpr_safe() {
        assert_eq!(mask_email("alice@example.com"), "a***@e***");
        assert_eq!(mask_email("nodomain"), "***");
    }

    /// Byte-compat vector produced by the AGENT'S OWN KDF
    /// (`cryptography.PBKDF2HMAC(SHA256, length=32, salt=bytes(range(32)),
    /// iterations=100000).derive(b"correct horse battery staple")`, then
    /// `base64.b64encode(salt + key)`). If this fails, existing agent
    /// `password_hash` rows would stop authenticating after migration.
    #[test]
    fn verify_password_matches_agent_pbkdf2_vector() {
        let agent_hash =
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh/viXCJThHDAjg+nTGyIJeRecLolkEA86maUs3Hzm+fdw==";
        assert!(
            verify_password("correct horse battery staple", agent_hash),
            "must verify the agent-produced PBKDF2-SHA256(100k) hash"
        );
        assert!(
            !verify_password("wrong password", agent_hash),
            "wrong password must fail"
        );
    }

    #[test]
    fn hash_password_round_trips_and_is_salted() {
        let h1 = hash_password("hunter2");
        let h2 = hash_password("hunter2");
        // Fresh random salt each call ⇒ different stored strings (agent parity).
        assert_ne!(h1, h2);
        assert!(verify_password("hunter2", &h1));
        assert!(verify_password("hunter2", &h2));
        assert!(!verify_password("hunter3", &h1));
    }

    #[test]
    fn verify_password_rejects_malformed_hashes() {
        assert!(!verify_password("x", ""), "empty hash ⇒ no password login");
        assert!(!verify_password("x", "not base64 !!!"));
        assert!(!verify_password("x", "dG9vc2hvcnQ="), "too-short blob"); // "tooshort"
    }
}
