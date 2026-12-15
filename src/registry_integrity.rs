//! **Device integrity, as the registry served it** (0.7.0).
//!
//! The six routes CIRISRegistry served under `/v1/integrity/*`, ported so a
//! 0.7.0 node can take over the registry hosts (api., us., eu.
//! registry.ciris-services-1.ai). Field CIRISVerify (5.1 through 23.x) calls
//! them; without them an Android or iOS device drops from attestation level 2
//! to 1.
//!
//! | route | answers |
//! |---|---|
//! | `GET /v1/integrity/nonce[?context=]` | 200 `{nonce, expires_at}` (base64url, no pad) |
//! | `POST /v1/integrity/verify` `{integrity_token, nonce}` | 200 verdict; 400 token over 10 KB; 503 no service account |
//! | `POST /v1/integrity/auth` `{integrity_token, nonce}` | 200 `{authenticated, integrity_verified, authorized, …}`; 400 |
//! | `GET /v1/integrity/ios/nonce[?context=]` | 200 `{nonce, expires_at}` (hex) |
//! | `POST /v1/integrity/ios/verify` `{attestation, key_id, nonce}` | 200 verdict; 400; 409 key already attested; 503 not configured |
//! | `POST /v1/integrity/ios/assert` `{assertion, key_id, client_data, expected_counter?, nonce?}` | 200 verdict; 400; 503 |
//!
//! Every route is rate limited per client address as the registry did (nonce
//! routes 10/min and 100/h, the others 5/min and 50/h); a denial is 429 with
//! `Retry-After` (60 or 3600). Error bodies are the registry's CEG §10.0.1
//! envelope `{"error": {code, http_status, message, request_id, details}}`,
//! and a verdict that fails is a 200 with `verified: false` and `error`, as
//! the registry answered; old clients parse those bodies.
//!
//! Configuration is the registry's environment: `ANDROID_PACKAGE_NAME`
//! (default `ai.ciris.app`), `PLAY_INTEGRITY_SERVICE_ACCOUNT` (the Google
//! service account JSON; never logged), `IOS_APP_ID` (absent or starting
//! `TEAMID` = not configured), `IOS_TEAM_ID`, `IOS_ATTEST_ENVIRONMENT`
//! (`production` | `development`).
//!
//! ## Where this differs from the registry
//!
//! - **Attested keys are kept** in `<data_dir>/app_attest_keys.sqlite`,
//!   node-local and never replicated. The registry kept the public key only
//!   in memory (its Postgres row stored an empty key, used for the 409), so
//!   every assertion after a registry restart answered "Key ID not found".
//! - **`expected_counter` is optional on assert.** No CIRISVerify release
//!   ever sent it (each sends `nonce` instead), so the registry refused every
//!   Verify assertion with axum's 422. Here the counter must exceed both the
//!   stored counter and `expected_counter` when one is given; `nonce` is
//!   accepted and not checked (the registry had no use for it either).
//! - 429 carries `Retry-After`.
//!
//! ## The App Attest chain (#1008)
//!
//! Each certificate in `x5c` must be inside its validity window and signed by
//! the next, and the last by the Apple App Attestation Root CA
//! ([`APPLE_APP_ATTESTATION_ROOT_CA_DER`], pinned). The registry checked
//! structure only; a chain under any other root is now refused. The nonce
//! extension (OID 1.2.840.113635.100.8.2) is still not compared with
//! SHA256(authData || SHA256(nonce)), as in the registry: the app's
//! clientDataHash convention is not confirmed, and a wrong guess would drop
//! every iOS device a level.
//!
//! `POST /v1/integrity/tpm/verify` (Verify's advisory desktop call) is not
//! served: the registry never served it either.
//!
//! The routes are mounted only when `CIRIS_REGISTRY_BUILDS=1`, beside the
//! build registry ([`crate::registry_builds::enabled`]).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Nonce lifetime (the registry's 5 minutes).
pub const NONCE_EXPIRY_SECONDS: u64 = 300;
/// Above this many nonces, issuing one first drops the expired.
const MAX_NONCE_CACHE_SIZE: usize = 10_000;
/// The registry's request body cap.
const MAX_REQUEST_BODY_SIZE: usize = 1024 * 1024;
/// Assertion verdicts are remembered this long per (key_id, client_data).
const ASSERTION_CACHE_TTL_SECONDS: u64 = 300;
const MAX_ASSERTION_CACHE_ENTRIES: usize = 50_000;
const MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

const NONCE_RATE_LIMIT_PER_MINUTE: u32 = 10;
const NONCE_RATE_LIMIT_PER_HOUR: u32 = 100;
const VERIFY_RATE_LIMIT_PER_MINUTE: u32 = 5;
const VERIFY_RATE_LIMIT_PER_HOUR: u32 = 50;

/// The key store's file under the node's data dir.
pub const KEY_STORE_FILE: &str = "app_attest_keys.sqlite";

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn rfc3339(secs: u64) -> String {
    let dt = chrono::DateTime::from_timestamp(i64::try_from(secs).unwrap_or(0), 0).unwrap_or_else(chrono::Utc::now);
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn random_32() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut b).expect("the system random source");
    b
}

// ============================================================================
// Configuration
// ============================================================================

/// The registry's configuration, read from the same environment names.
#[derive(Clone)]
pub struct IntegrityConfig {
    /// `ANDROID_PACKAGE_NAME` (default `ai.ciris.app`).
    pub package_name: String,
    /// `PLAY_INTEGRITY_SERVICE_ACCOUNT`: the Google service account JSON.
    pub service_account_json: Option<String>,
    /// `IOS_APP_ID` (Team ID + Bundle ID). The default `TEAMID.ai.ciris.app`
    /// means not configured.
    pub ios_app_id: String,
    /// `IOS_TEAM_ID`.
    pub ios_team_id: String,
    /// `IOS_ATTEST_ENVIRONMENT`: `production` or `development`.
    pub ios_environment: String,
    /// Google's OAuth token endpoint (a test points it elsewhere).
    pub google_token_url: String,
    /// The Play Integrity API base (a test points it elsewhere).
    pub play_integrity_api_base: String,
    /// The root an App Attest chain must end at (DER): Apple's
    /// ([`APPLE_APP_ATTESTATION_ROOT_CA_DER`]); a test names its own.
    pub app_attest_root_der: Vec<u8>,
}

impl std::fmt::Debug for IntegrityConfig {
    // Never print the service account.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntegrityConfig")
            .field("package_name", &self.package_name)
            .field("service_account_json", &self.service_account_json.as_ref().map(|_| "<set>"))
            .field("ios_app_id", &self.ios_app_id)
            .field("ios_team_id", &self.ios_team_id)
            .field("ios_environment", &self.ios_environment)
            .finish_non_exhaustive()
    }
}

impl IntegrityConfig {
    /// Read the registry's environment names.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            package_name: std::env::var("ANDROID_PACKAGE_NAME").unwrap_or_else(|_| "ai.ciris.app".to_string()),
            service_account_json: std::env::var("PLAY_INTEGRITY_SERVICE_ACCOUNT").ok(),
            ios_app_id: std::env::var("IOS_APP_ID").unwrap_or_else(|_| "TEAMID.ai.ciris.app".to_string()),
            ios_team_id: std::env::var("IOS_TEAM_ID").unwrap_or_else(|_| "TEAMID".to_string()),
            ios_environment: std::env::var("IOS_ATTEST_ENVIRONMENT").unwrap_or_else(|_| "production".to_string()),
            google_token_url: "https://oauth2.googleapis.com/token".to_string(),
            play_integrity_api_base: "https://playintegrity.googleapis.com".to_string(),
            app_attest_root_der: APPLE_APP_ATTESTATION_ROOT_CA_DER.to_vec(),
        }
    }

    /// Nothing configured (the registry's defaults with no environment).
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            package_name: "ai.ciris.app".to_string(),
            service_account_json: None,
            ios_app_id: "TEAMID.ai.ciris.app".to_string(),
            ios_team_id: "TEAMID".to_string(),
            ios_environment: "production".to_string(),
            google_token_url: "https://oauth2.googleapis.com/token".to_string(),
            play_integrity_api_base: "https://playintegrity.googleapis.com".to_string(),
            app_attest_root_der: APPLE_APP_ATTESTATION_ROOT_CA_DER.to_vec(),
        }
    }

    fn ios_configured(&self) -> bool {
        !self.ios_app_id.starts_with("TEAMID")
    }
}

// ============================================================================
// Wire shapes (the registry's, field for field)
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
pub struct IntegrityNonceResponse {
    pub nonce: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IntegrityVerifyRequest {
    pub integrity_token: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceIntegrityResult {
    pub meets_strong_integrity: bool,
    pub meets_device_integrity: bool,
    pub meets_basic_integrity: bool,
    pub verdicts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppIntegrityResult {
    pub verdict: String,
    pub package_name: Option<String>,
    pub certificate_sha256_digest: Vec<String>,
    pub version_code: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountIntegrityResult {
    pub licensing_verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityVerifyResponse {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_details: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_integrity: Option<DeviceIntegrityResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_integrity: Option<AppIntegrityResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_details: Option<AccountIntegrityResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl IntegrityVerifyResponse {
    #[must_use]
    pub fn error(msg: &str) -> Self {
        Self {
            verified: false,
            request_details: None,
            device_integrity: None,
            app_integrity: None,
            account_details: None,
            error: Some(msg.to_string()),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IntegrityAuthResponse {
    pub authenticated: bool,
    pub integrity_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_integrity: Option<DeviceIntegrityResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_integrity: Option<AppIntegrityResult>,
    pub authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AppAttestVerifyRequest {
    pub attestation: String,
    pub key_id: String,
    pub nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AppAttestVerifyResponse {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AppAttestVerifyResponse {
    #[must_use]
    pub fn error(msg: &str) -> Self {
        Self { verified: false, key_id: None, app_id_hash: None, counter: None, environment: None, error: Some(msg.to_string()) }
    }
}

/// The registry's assert request, with `expected_counter` made optional and
/// Verify's `nonce` accepted (see the module docs).
#[derive(Debug, Serialize, Deserialize)]
pub struct AppAttestAssertRequest {
    pub assertion: String,
    pub key_id: String,
    pub client_data: String,
    #[serde(default)]
    pub expected_counter: Option<u32>,
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AppAttestAssertResponse {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AppAttestAssertResponse {
    #[must_use]
    pub fn error(msg: &str) -> Self {
        Self { verified: false, key_id: None, counter: None, error: Some(msg.to_string()) }
    }
}

// ============================================================================
// Nonces (memory, with expiry)
// ============================================================================

#[derive(Clone)]
struct NonceEntry {
    expires_at: u64,
    used: bool,
}

/// Issued nonces, single use, expiring after [`NONCE_EXPIRY_SECONDS`].
#[derive(Default)]
pub struct NonceBook {
    entries: Mutex<HashMap<String, NonceEntry>>,
}

impl NonceBook {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `nonce` as issued at `now`; returns its expiry (unix seconds).
    pub fn issue(&self, nonce: &str, now: u64) -> u64 {
        let expires_at = now + NONCE_EXPIRY_SECONDS;
        let mut m = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_NONCE_CACHE_SIZE {
            m.retain(|_, e| e.expires_at > now);
        }
        m.insert(nonce.to_string(), NonceEntry { expires_at, used: false });
        expires_at
    }

    /// The registry's check, with its messages.
    pub fn validate(&self, nonce: &str, now: u64) -> Result<(), String> {
        let mut m = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = m.get(nonce).cloned() else {
            return Err("Nonce not found or already expired".to_string());
        };
        if entry.used {
            return Err("Nonce already used".to_string());
        }
        if now > entry.expires_at {
            m.remove(nonce);
            return Err("Nonce expired".to_string());
        }
        Ok(())
    }

    pub fn mark_used(&self, nonce: &str) {
        if let Some(e) = self.entries.lock().unwrap_or_else(PoisonError::into_inner).get_mut(nonce) {
            e.used = true;
        }
    }
}

fn nonce_digest() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(random_32());
    h.update(now_secs().to_be_bytes());
    h.finalize().into()
}

// ============================================================================
// Attested keys (node-local sqlite, never replicated)
// ============================================================================

/// An attested App Attest public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAttestationKey {
    pub key_id: String,
    /// SEC1 uncompressed P-256 point (65 bytes).
    pub public_key: Vec<u8>,
    pub counter: u32,
    pub app_id_hash: Vec<u8>,
    pub environment: String,
    pub created_at: u64,
}

/// The node's attested-key store: one small sqlite file under the data dir.
pub struct KeyStore {
    conn: Mutex<rusqlite::Connection>,
}

impl KeyStore {
    /// Open (or create) the store at `path`.
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        Self::init(rusqlite::Connection::open(path)?)
    }

    /// A store that lives only as long as the process.
    pub fn in_memory() -> Result<Self, rusqlite::Error> {
        Self::init(rusqlite::Connection::open_in_memory()?)
    }

    fn init(conn: rusqlite::Connection) -> Result<Self, rusqlite::Error> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_attest_keys (
                key_id      TEXT PRIMARY KEY,
                public_key  BLOB NOT NULL,
                counter     INTEGER NOT NULL,
                app_id_hash BLOB NOT NULL,
                environment TEXT NOT NULL,
                created_at  INTEGER NOT NULL,
                updated_at  INTEGER NOT NULL
            );",
        )?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Insert or replace a key.
    pub fn put(&self, k: &StoredAttestationKey) -> Result<(), rusqlite::Error> {
        self.conn().execute(
            "INSERT INTO app_attest_keys (key_id, public_key, counter, app_id_hash, environment, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT (key_id) DO UPDATE SET public_key = excluded.public_key, counter = excluded.counter,
                 app_id_hash = excluded.app_id_hash, environment = excluded.environment, updated_at = excluded.updated_at",
            rusqlite::params![k.key_id, k.public_key, i64::from(k.counter), k.app_id_hash, k.environment, k.created_at as i64],
        )?;
        Ok(())
    }

    pub fn get(&self, key_id: &str) -> Result<Option<StoredAttestationKey>, rusqlite::Error> {
        use rusqlite::OptionalExtension;
        self.conn()
            .query_row(
                "SELECT key_id, public_key, counter, app_id_hash, environment, created_at FROM app_attest_keys WHERE key_id = ?1",
                [key_id],
                |r| {
                    Ok(StoredAttestationKey {
                        key_id: r.get(0)?,
                        public_key: r.get(1)?,
                        counter: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(u32::MAX),
                        app_id_hash: r.get(3)?,
                        environment: r.get(4)?,
                        created_at: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    })
                },
            )
            .optional()
    }

    pub fn contains(&self, key_id: &str) -> Result<bool, rusqlite::Error> {
        Ok(self.get(key_id)?.is_some())
    }

    /// Raise the counter; never lowers it.
    pub fn update_counter(&self, key_id: &str, counter: u32) -> Result<(), rusqlite::Error> {
        self.conn().execute(
            "UPDATE app_attest_keys SET counter = ?2, updated_at = ?3 WHERE key_id = ?1 AND counter < ?2",
            rusqlite::params![key_id, i64::from(counter), now_secs() as i64],
        )?;
        Ok(())
    }
}

// ============================================================================
// Play Integrity
// ============================================================================

#[derive(Deserialize)]
struct ServiceAccountInfo {
    client_email: String,
    private_key: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

async fn google_access_token(cfg: &IntegrityConfig, http: &reqwest::Client) -> Result<String, String> {
    let sa_json = cfg.service_account_json.as_ref().ok_or("PLAY_INTEGRITY_SERVICE_ACCOUNT not configured")?;
    let sa: ServiceAccountInfo = serde_json::from_str(sa_json).map_err(|e| format!("Invalid service account: {e}"))?;
    let now = now_secs();
    let claims = json!({
        "iss": sa.client_email,
        "sub": sa.client_email,
        "aud": "https://oauth2.googleapis.com/token",
        "iat": now,
        "exp": now + 3600,
        "scope": "https://www.googleapis.com/auth/playintegrity"
    });
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(sa.private_key.as_bytes())
        .map_err(|e| format!("Invalid private key: {e}"))?;
    let jwt = jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), &claims, &key)
        .map_err(|e| format!("Invalid private key: {e}"))?;
    let resp = http
        .post(&cfg.google_token_url)
        .form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", jwt.as_str())])
        .send()
        .await
        .map_err(|e| format!("Token request failed: {e}"))?;
    let t: TokenResponse = resp.json().await.map_err(|e| format!("Token parse failed: {e}"))?;
    Ok(t.access_token)
}

async fn decode_integrity_token(
    cfg: &IntegrityConfig,
    http: &reqwest::Client,
    integrity_token: &str,
    access_token: &str,
) -> Result<serde_json::Value, String> {
    let url = format!("{}/v1/{}:decodeIntegrityToken", cfg.play_integrity_api_base, cfg.package_name);
    let resp = http
        .post(&url)
        .bearer_auth(access_token)
        .json(&json!({ "integrityToken": integrity_token }))
        .send()
        .await
        .map_err(|e| format!("API request failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("API error {status}: {body}"));
    }
    resp.json().await.map_err(|e| format!("Response parse failed: {e}"))
}

async fn verify_play_token(st: &IntegrityState, integrity_token: &str, nonce: &str) -> IntegrityVerifyResponse {
    if let Err(error) = st.play_nonces.validate(nonce, now_secs()) {
        tracing::warn!(error = %error, "play_integrity_nonce_invalid");
        return IntegrityVerifyResponse::error(&format!("Nonce validation failed: {error}"));
    }
    let access_token = match google_access_token(&st.cfg, &st.http).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "play_integrity_auth_failed");
            return IntegrityVerifyResponse::error(&format!("Authentication failed: {e}"));
        }
    };
    let decoded = match decode_integrity_token(&st.cfg, &st.http, integrity_token, &access_token).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "play_integrity_decode_failed");
            return IntegrityVerifyResponse::error(&format!("Token decode failed: {e}"));
        }
    };
    st.play_nonces.mark_used(nonce);
    process_decoded_token(&decoded, nonce)
}

fn str_array(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Google's decoded token → the registry's verdict.
#[must_use]
pub fn process_decoded_token(decoded: &serde_json::Value, expected_nonce: &str) -> IntegrityVerifyResponse {
    let null = serde_json::Value::Null;
    let payload = decoded.get("tokenPayloadExternal").unwrap_or(&null);
    let request_details = payload.get("requestDetails").cloned();
    let request_nonce = request_details.as_ref().and_then(|rd| rd.get("nonce")).and_then(|n| n.as_str()).unwrap_or("");
    if request_nonce != expected_nonce {
        // Logged, not failed (the registry's rule).
        tracing::warn!(expected = %expected_nonce, received = %request_nonce, "play_integrity_nonce_mismatch");
    }

    let device_verdicts = str_array(payload.get("deviceIntegrity").and_then(|d| d.get("deviceRecognitionVerdict")));
    let has = |v: &str| device_verdicts.iter().any(|x| x == v);
    let device_integrity = DeviceIntegrityResult {
        meets_strong_integrity: has("MEETS_STRONG_INTEGRITY"),
        meets_device_integrity: has("MEETS_DEVICE_INTEGRITY"),
        meets_basic_integrity: has("MEETS_BASIC_INTEGRITY"),
        verdicts: device_verdicts.clone(),
    };

    let app = payload.get("appIntegrity").unwrap_or(&null);
    let app_integrity = AppIntegrityResult {
        verdict: app.get("appRecognitionVerdict").and_then(|v| v.as_str()).unwrap_or("UNEVALUATED").to_string(),
        package_name: app.get("packageName").and_then(|v| v.as_str()).map(str::to_string),
        certificate_sha256_digest: str_array(app.get("certificateSha256Digest")),
        version_code: app.get("versionCode").and_then(serde_json::Value::as_i64),
    };

    let account_details = AccountIntegrityResult {
        licensing_verdict: payload
            .get("accountDetails")
            .and_then(|a| a.get("appLicensingVerdict"))
            .and_then(|v| v.as_str())
            .unwrap_or("UNEVALUATED")
            .to_string(),
    };

    let device_ok = device_integrity.meets_basic_integrity
        || device_integrity.meets_device_integrity
        || device_integrity.meets_strong_integrity;
    let app_ok = app_integrity.verdict == "PLAY_RECOGNIZED" || app_integrity.verdict == "UNRECOGNIZED_VERSION";
    let verified = device_ok && app_ok;
    let error = if verified {
        None
    } else {
        let mut reasons = Vec::new();
        if !device_ok {
            reasons.push(format!("device_integrity_failed (verdicts: {device_verdicts:?})"));
        }
        if !app_ok {
            reasons.push(format!("app_not_recognized (verdict: {})", app_integrity.verdict));
        }
        Some(reasons.join("; "))
    };
    tracing::info!(
        verified,
        device_ok,
        app_ok,
        device_verdicts = ?device_verdicts,
        app_verdict = %app_integrity.verdict,
        licensing = %account_details.licensing_verdict,
        "play_integrity_verification_complete"
    );
    IntegrityVerifyResponse {
        verified,
        request_details,
        device_integrity: Some(device_integrity),
        app_integrity: Some(app_integrity),
        account_details: Some(account_details),
        error,
    }
}

// ============================================================================
// App Attest
// ============================================================================

/// A decoded attestation object.
#[derive(Debug)]
pub struct AttestationObject {
    pub fmt: String,
    pub auth_data: Vec<u8>,
    pub x5c: Vec<Vec<u8>>,
    pub receipt: Option<Vec<u8>>,
}

/// A decoded assertion.
#[derive(Debug)]
pub struct AssertionObject {
    pub signature: Vec<u8>,
    pub authenticator_data: Vec<u8>,
}

/// WebAuthn authenticator data, as far as App Attest needs it.
#[derive(Debug)]
pub struct AuthenticatorData {
    pub rp_id_hash: Vec<u8>,
    pub flags: u8,
    pub counter: u32,
    pub attested_credential_data: Option<Vec<u8>>,
}

/// Decode an attestation object (CBOR map `fmt`, `authData`, `attStmt{x5c, receipt}`).
pub fn parse_attestation_cbor(data: &[u8]) -> Result<AttestationObject, String> {
    let value: ciborium::Value = ciborium::from_reader(data).map_err(|e| format!("CBOR decode error: {e}"))?;
    let map = value.as_map().ok_or("Attestation object is not a CBOR map")?;
    let (mut fmt, mut auth_data, mut att_stmt) = (None, None, None);
    for (k, v) in map {
        match k.as_text().ok_or("Map key is not text")? {
            "fmt" => fmt = v.as_text().map(str::to_string),
            "authData" => auth_data = v.as_bytes().cloned(),
            "attStmt" => att_stmt = Some(v.clone()),
            _ => {}
        }
    }
    let fmt = fmt.ok_or("Missing fmt field")?;
    let auth_data = auth_data.ok_or("Missing authData field")?;
    let att_stmt = att_stmt.ok_or("Missing attStmt field")?;
    let mut x5c = Vec::new();
    let mut receipt = None;
    for (k, v) in att_stmt.as_map().ok_or("attStmt is not a map")? {
        match k.as_text().ok_or("attStmt key is not text")? {
            "x5c" => {
                for cert in v.as_array().ok_or("x5c is not an array")? {
                    x5c.push(cert.as_bytes().ok_or("x5c cert is not bytes")?.clone());
                }
            }
            "receipt" => receipt = v.as_bytes().cloned(),
            _ => {}
        }
    }
    if x5c.is_empty() {
        return Err("No certificates in x5c chain".to_string());
    }
    Ok(AttestationObject { fmt, auth_data, x5c, receipt })
}

/// Decode an assertion (CBOR map `signature`, `authenticatorData`).
pub fn parse_assertion_cbor(data: &[u8]) -> Result<AssertionObject, String> {
    let value: ciborium::Value = ciborium::from_reader(data).map_err(|e| format!("CBOR decode error: {e}"))?;
    let map = value.as_map().ok_or("Assertion is not a CBOR map")?;
    let (mut signature, mut authenticator_data) = (None, None);
    for (k, v) in map {
        match k.as_text().ok_or("Map key is not text")? {
            "signature" => signature = v.as_bytes().cloned(),
            "authenticatorData" => authenticator_data = v.as_bytes().cloned(),
            _ => {}
        }
    }
    Ok(AssertionObject {
        signature: signature.ok_or("Missing signature field")?,
        authenticator_data: authenticator_data.ok_or("Missing authenticatorData field")?,
    })
}

/// rpIdHash (32) | flags (1) | counter (4, big-endian) | attested data.
pub fn parse_authenticator_data(data: &[u8]) -> Result<AuthenticatorData, String> {
    if data.len() < 37 {
        return Err("Authenticator data too short".to_string());
    }
    let flags = data[32];
    Ok(AuthenticatorData {
        rp_id_hash: data[0..32].to_vec(),
        flags,
        counter: u32::from_be_bytes([data[33], data[34], data[35], data[36]]),
        attested_credential_data: (flags & 0x40 != 0 && data.len() > 37).then(|| data[37..].to_vec()),
    })
}

/// The chain check: structure, then signatures up to the pinned Apple root (see the module docs).
fn check_certificate_chain(chain: &[Vec<u8>], root_der: &[u8]) -> Result<(), String> {
    if chain.is_empty() {
        return Err("Empty certificate chain".to_string());
    }
    for (i, der) in chain.iter().enumerate() {
        if der.len() < 100 {
            return Err(format!("Certificate {i} too short"));
        }
        if der[0] != 0x30 {
            return Err(format!("Certificate {i} has invalid ASN.1 header"));
        }
        x509_parser::parse_x509_certificate(der).map_err(|e| format!("Certificate {i} parse failed: {e}"))?;
    }
    if chain.len() < 2 {
        return Err("Certificate chain too short (need at least leaf + intermediate)".to_string());
    }
    check_chain_to_root(chain, root_der)?;
    tracing::info!(chain_length = chain.len(), "certificate_chain_validated");
    Ok(())
}

/// Apple App Attestation Root CA (DER), from
/// <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>,
/// sha256 1cb9823b…6242c932, valid 2020-03-18 to 2045-03-15. Every genuine App
/// Attest chain (development and production) ends at it (#1008).
pub const APPLE_APP_ATTESTATION_ROOT_CA_DER: &[u8] = include_bytes!("../assets/registry/apple_app_attestation_root_ca.der");

/// Each certificate of `chain` (leaf first) is signed by the next, and the
/// last by `root_der`; each is inside its validity window now.
fn check_chain_to_root(chain: &[Vec<u8>], root_der: &[u8]) -> Result<(), String> {
    let (_, root) = x509_parser::parse_x509_certificate(root_der).map_err(|e| format!("root parse failed: {e}"))?;
    let mut parsed = Vec::with_capacity(chain.len());
    for (i, der) in chain.iter().enumerate() {
        let (_, c) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("Certificate {i} parse failed: {e}"))?;
        if !c.validity().is_valid() {
            return Err(format!("Certificate {i} is outside its validity window"));
        }
        parsed.push(c);
    }
    for i in 0..parsed.len() {
        let issuer = if i + 1 < parsed.len() { &parsed[i + 1] } else { &root };
        if parsed[i].issuer() != issuer.subject() {
            return Err(format!("Certificate {i} is not issued by the next certificate in the chain"));
        }
        verify_cert_signature(&parsed[i], issuer).map_err(|e| format!("Certificate {i}: {e}"))?;
    }
    Ok(())
}

/// `cert`'s signature under `issuer`'s EC public key (P-256 or P-384;
/// ecdsa-with-SHA256 or -SHA384, the only forms in an App Attest chain).
fn verify_cert_signature(
    cert: &x509_parser::certificate::X509Certificate<'_>,
    issuer: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<(), String> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1};
    let key = &issuer.tbs_certificate.subject_pki.subject_public_key.data;
    let sha384 = match cert.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.10045.4.3.2" => false,
        "1.2.840.10045.4.3.3" => true,
        other => return Err(format!("unsupported signature algorithm {other}")),
    };
    let alg = match (key.len(), sha384) {
        (65, false) => &ECDSA_P256_SHA256_ASN1,
        (65, true) => &ECDSA_P256_SHA384_ASN1,
        (97, false) => &ECDSA_P384_SHA256_ASN1,
        (97, true) => &ECDSA_P384_SHA384_ASN1,
        (n, _) => return Err(format!("unsupported issuer key ({n} bytes)")),
    };
    UnparsedPublicKey::new(alg, key.as_ref())
        .verify(cert.tbs_certificate.as_ref(), cert.signature_value.data.as_ref())
        .map_err(|_| "signature does not verify under its issuer".to_string())
}

/// The leaf's P-256 public key (SEC1 uncompressed, 65 bytes).
fn leaf_public_key(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|e| format!("Failed to parse certificate: {e}"))?;
    let bits = &cert.tbs_certificate.subject_pki.subject_public_key.data;
    if bits.len() != 65 || bits[0] != 0x04 {
        return Err("Invalid P-256 public key format".to_string());
    }
    Ok(bits.to_vec())
}

/// Apple's key id: base64 (standard, padded) of SHA-256 of the public key.
#[must_use]
pub fn compute_key_id(public_key: &[u8]) -> String {
    B64.encode(Sha256::digest(public_key))
}

/// ECDSA P-256 / SHA-256, raw r||s (64 bytes) or DER.
fn verify_p256(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<(), String> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED};
    let alg = if signature.len() == 64 { &ECDSA_P256_SHA256_FIXED } else { &ECDSA_P256_SHA256_ASN1 };
    UnparsedPublicKey::new(alg, public_key)
        .verify(data, signature)
        .map_err(|_| "Signature verification failed: signature does not verify".to_string())
}

fn verify_attestation(st: &IntegrityState, attestation_b64: &str, key_id: &str, nonce: &str) -> AppAttestVerifyResponse {
    if let Err(error) = st.ios_nonces.validate(nonce, now_secs()) {
        tracing::warn!(error = %error, "app_attest_nonce_invalid");
        return AppAttestVerifyResponse::error(&format!("Nonce validation failed: {error}"));
    }
    let bytes = match B64.decode(attestation_b64) {
        Ok(b) => b,
        Err(e) => return AppAttestVerifyResponse::error(&format!("Invalid base64 attestation: {e}")),
    };
    let obj = match parse_attestation_cbor(&bytes) {
        Ok(o) => o,
        Err(e) => return AppAttestVerifyResponse::error(&format!("CBOR parse failed: {e}")),
    };
    if let Err(e) = check_certificate_chain(&obj.x5c, &st.cfg.app_attest_root_der) {
        return AppAttestVerifyResponse::error(&format!("Certificate verification failed: {e}"));
    }
    let public_key = match leaf_public_key(&obj.x5c[0]) {
        Ok(pk) => pk,
        Err(e) => return AppAttestVerifyResponse::error(&format!("Public key extraction failed: {e}")),
    };
    let auth = match parse_authenticator_data(&obj.auth_data) {
        Ok(a) => a,
        Err(e) => return AppAttestVerifyResponse::error(&format!("Auth data parse failed: {e}")),
    };
    if compute_key_id(&public_key) != key_id {
        return AppAttestVerifyResponse::error("Key ID mismatch");
    }
    let expected_app_id_hash = Sha256::digest(st.cfg.ios_app_id.as_bytes());
    if auth.rp_id_hash != expected_app_id_hash.as_slice() {
        tracing::warn!(expected = %hex::encode(expected_app_id_hash), got = %hex::encode(&auth.rp_id_hash), "app_id_hash_mismatch");
        return AppAttestVerifyResponse::error("App ID hash mismatch");
    }
    st.ios_nonces.mark_used(nonce);
    let environment = if st.cfg.ios_environment == "development" { "development" } else { "production" };
    let stored = StoredAttestationKey {
        key_id: key_id.to_string(),
        public_key,
        counter: auth.counter,
        app_id_hash: auth.rp_id_hash.clone(),
        environment: environment.to_string(),
        created_at: now_secs(),
    };
    if let Err(e) = st.keys.put(&stored) {
        tracing::warn!(error = %e, "app_attest: failed to persist attested key");
    }
    tracing::info!(key_id, counter = auth.counter, environment, "app_attest_verification_success");
    AppAttestVerifyResponse {
        verified: true,
        key_id: Some(key_id.to_string()),
        app_id_hash: Some(hex::encode(&auth.rp_id_hash)),
        counter: Some(auth.counter),
        environment: Some(environment.to_string()),
        error: None,
    }
}

fn verify_assertion(st: &IntegrityState, req: &AppAttestAssertRequest) -> AppAttestAssertResponse {
    let stored = match st.keys.get(&req.key_id) {
        Ok(Some(k)) => k,
        Ok(None) => return AppAttestAssertResponse::error("Key ID not found - device not attested"),
        Err(e) => {
            tracing::warn!(error = %e, "app_attest: key store read failed");
            return AppAttestAssertResponse::error("Key ID not found - device not attested");
        }
    };
    let assertion_bytes = match B64.decode(&req.assertion) {
        Ok(b) => b,
        Err(e) => return AppAttestAssertResponse::error(&format!("Invalid base64 assertion: {e}")),
    };
    let client_data = match B64.decode(&req.client_data) {
        Ok(b) => b,
        Err(e) => return AppAttestAssertResponse::error(&format!("Invalid base64 client data: {e}")),
    };
    let assertion = match parse_assertion_cbor(&assertion_bytes) {
        Ok(a) => a,
        Err(e) => return AppAttestAssertResponse::error(&format!("Assertion parse failed: {e}")),
    };
    let auth = match parse_authenticator_data(&assertion.authenticator_data) {
        Ok(a) => a,
        Err(e) => return AppAttestAssertResponse::error(&format!("Auth data parse failed: {e}")),
    };
    let floor = req.expected_counter.unwrap_or(0).max(stored.counter);
    if auth.counter <= floor {
        return AppAttestAssertResponse::error(&format!(
            "Counter not incremented (got {}, expected > {})",
            auth.counter, floor
        ));
    }
    if auth.rp_id_hash != stored.app_id_hash {
        return AppAttestAssertResponse::error("App ID hash mismatch");
    }
    let mut signed = assertion.authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    if let Err(e) = verify_p256(&stored.public_key, &signed, &assertion.signature) {
        return AppAttestAssertResponse::error(&format!("Signature verification failed: {e}"));
    }
    if let Err(e) = st.keys.update_counter(&req.key_id, auth.counter) {
        tracing::warn!(error = %e, "app_attest: failed to persist counter");
    }
    tracing::info!(key_id = %req.key_id, counter = auth.counter, "app_attest_assertion_success");
    AppAttestAssertResponse { verified: true, key_id: Some(req.key_id.clone()), counter: Some(auth.counter), error: None }
}

// ============================================================================
// Rate limits, errors
// ============================================================================

#[derive(Default)]
struct RateLimitBook {
    entries: HashMap<IpAddr, Vec<u64>>,
}

impl RateLimitBook {
    /// `None` = allowed; `Some((message, retry_after))` = denied.
    fn check(&mut self, ip: IpAddr, now: u64, per_minute: u32, per_hour: u32) -> Option<(String, u32)> {
        if self.entries.len() > MAX_RATE_LIMIT_ENTRIES {
            let hour_ago = now.saturating_sub(3600);
            self.entries.retain(|_, t| t.iter().any(|&x| x > hour_ago));
        }
        let times = self.entries.entry(ip).or_default();
        let hour_ago = now.saturating_sub(3600);
        times.retain(|&t| t > hour_ago);
        let minute_ago = now.saturating_sub(60);
        let last_minute = times.iter().filter(|&&t| t > minute_ago).count() as u32;
        if last_minute >= per_minute {
            return Some((format!("Rate limit exceeded: {per_minute} requests/minute. Retry after 60 seconds."), 60));
        }
        if times.len() as u32 >= per_hour {
            return Some((format!("Rate limit exceeded: {per_hour} requests/hour. Retry after 3600 seconds."), 3600));
        }
        times.push(now);
        None
    }
}

const TRUSTED_PROXY_RANGES: &[(&str, u8)] =
    &[("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("127.0.0.0", 8), ("::1", 128), ("fc00::", 7)];

fn is_trusted_proxy(ip: IpAddr) -> bool {
    TRUSTED_PROXY_RANGES.iter().any(|(net, len)| {
        let Ok(net) = net.parse::<IpAddr>() else { return false };
        match (ip, net) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let m = if *len == 0 { 0 } else { !0u32 << (32 - len) };
                u32::from(a) & m == u32::from(b) & m
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let m = if *len == 0 { 0 } else { !0u128 << (128 - u32::from(*len)) };
                u128::from(a) & m == u128::from(b) & m
            }
            _ => false,
        }
    })
}

/// The registry's client-address rule (its AV-8 mitigation):
/// `cf-connecting-ip`; then, only from a trusted-proxy peer, the rightmost
/// untrusted `X-Forwarded-For` hop or `X-Real-IP`; then the peer.
fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>) -> IpAddr {
    let fallback = peer.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let header_ip = |name: &str| headers.get(name).and_then(|h| h.to_str().ok()).and_then(|s| s.trim().parse::<IpAddr>().ok());
    if let Some(ip) = header_ip("cf-connecting-ip") {
        return ip;
    }
    let real_ip = header_ip("x-real-ip");
    let trust = peer.map(is_trusted_proxy).or_else(|| real_ip.map(is_trusted_proxy)).unwrap_or(false);
    if trust {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|h| h.to_str().ok()) {
            let ips: Vec<&str> = xff.split(',').map(str::trim).collect();
            for s in ips.iter().rev() {
                if let Ok(ip) = s.parse::<IpAddr>() {
                    if !is_trusted_proxy(ip) {
                        return ip;
                    }
                }
            }
            if let Some(Ok(ip)) = ips.first().map(|s| s.parse::<IpAddr>()) {
                return ip;
            }
        }
        if let Some(ip) = real_ip {
            return ip;
        }
    }
    fallback
}

/// The registry's error envelope (CEG §10.0.1), from a bare status.
fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    let code = match status {
        StatusCode::BAD_REQUEST => "MALFORMED_REQUEST",
        StatusCode::NOT_FOUND => "NOT_FOUND",
        StatusCode::CONFLICT => "IDEMPOTENT_CONFLICT",
        StatusCode::TOO_MANY_REQUESTS => "RATE_LIMITED",
        StatusCode::SERVICE_UNAVAILABLE => "WITNESS_DIRECTORY_UNAVAILABLE",
        _ => "INTERNAL_ERROR",
    };
    let request_id = uuid::Uuid::new_v4().to_string();
    let body = json!({
        "error": {
            "code": code,
            "http_status": status.as_u16(),
            "message": message.into(),
            "request_id": request_id,
            "details": null,
        }
    });
    let mut resp = (status, Json(body)).into_response();
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("X-Request-Id", v);
    }
    resp
}

// ============================================================================
// Router
// ============================================================================

#[derive(Clone)]
struct IntegrityState {
    cfg: Arc<IntegrityConfig>,
    http: reqwest::Client,
    play_nonces: Arc<NonceBook>,
    ios_nonces: Arc<NonceBook>,
    keys: Arc<KeyStore>,
    nonce_limits: Arc<Mutex<RateLimitBook>>,
    verify_limits: Arc<Mutex<RateLimitBook>>,
    assertion_cache: Arc<Mutex<HashMap<(String, String), (bool, u32, u64)>>>,
}

impl IntegrityState {
    fn limited(&self, nonce_tier: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<Response> {
        let ip = client_ip(headers, peer);
        let (book, per_min, per_hour) = if nonce_tier {
            (&self.nonce_limits, NONCE_RATE_LIMIT_PER_MINUTE, NONCE_RATE_LIMIT_PER_HOUR)
        } else {
            (&self.verify_limits, VERIFY_RATE_LIMIT_PER_MINUTE, VERIFY_RATE_LIMIT_PER_HOUR)
        };
        let denied = book.lock().unwrap_or_else(PoisonError::into_inner).check(ip, now_secs(), per_min, per_hour);
        denied.map(|(msg, retry)| {
            tracing::warn!(ip = %ip, error = %msg, "integrity_rate_limit_exceeded");
            let mut r = api_error(StatusCode::TOO_MANY_REQUESTS, msg);
            r.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from(retry));
            r
        })
    }
}

/// The socket peer's address, where the listener recorded one.
struct Peer(Option<IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Peer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())))
    }
}

#[derive(Deserialize)]
struct NonceParams {
    context: Option<String>,
}

async fn integrity_nonce(
    State(st): State<IntegrityState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Query(p): Query<NonceParams>,
) -> Response {
    if let Some(r) = st.limited(true, &headers, peer) {
        return r;
    }
    let nonce = URL_SAFE_NO_PAD.encode(nonce_digest());
    let expires_at = st.play_nonces.issue(&nonce, now_secs());
    tracing::info!(context = ?p.context, "play_integrity_nonce_generated");
    Json(IntegrityNonceResponse { nonce, expires_at: rfc3339(expires_at) }).into_response()
}

async fn integrity_verify(
    State(st): State<IntegrityState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Json(req): Json<IntegrityVerifyRequest>,
) -> Response {
    if let Some(r) = st.limited(false, &headers, peer) {
        return r;
    }
    if req.integrity_token.len() > 10_000 {
        return api_error(StatusCode::BAD_REQUEST, "integrity_token exceeds maximum size (10KB)");
    }
    if st.cfg.service_account_json.is_none() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Play Integrity API not configured (PLAY_INTEGRITY_SERVICE_ACCOUNT missing)",
        );
    }
    Json(verify_play_token(&st, &req.integrity_token, &req.nonce).await).into_response()
}

async fn integrity_auth(
    State(st): State<IntegrityState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Json(req): Json<IntegrityVerifyRequest>,
) -> Response {
    if let Some(r) = st.limited(false, &headers, peer) {
        return r;
    }
    if req.integrity_token.len() > 10_000 {
        return api_error(StatusCode::BAD_REQUEST, "integrity_token exceeds maximum size (10KB)");
    }
    if st.cfg.service_account_json.is_none() {
        return Json(IntegrityAuthResponse {
            authenticated: false,
            integrity_verified: false,
            user_id: None,
            email: None,
            device_integrity: None,
            app_integrity: None,
            authorized: false,
            reason: Some("Play Integrity API not configured".to_string()),
        })
        .into_response();
    }
    // A bearer is noted, not decoded (the registry had no user auth either).
    let has_bearer = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("Bearer "));
    let result = verify_play_token(&st, &req.integrity_token, &req.nonce).await;
    let integrity_verified = result.verified;
    let authorized = has_bearer && integrity_verified;
    let reason = (!authorized).then(|| {
        result.error.clone().unwrap_or_else(|| {
            if has_bearer { "Integrity verification failed".to_string() } else { "Missing Bearer token".to_string() }
        })
    });
    Json(IntegrityAuthResponse {
        authenticated: has_bearer,
        integrity_verified,
        user_id: None,
        email: None,
        device_integrity: result.device_integrity,
        app_integrity: result.app_integrity,
        authorized,
        reason,
    })
    .into_response()
}

async fn ios_nonce(
    State(st): State<IntegrityState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Query(p): Query<NonceParams>,
) -> Response {
    if let Some(r) = st.limited(true, &headers, peer) {
        return r;
    }
    let nonce = hex::encode(nonce_digest());
    let expires_at = st.ios_nonces.issue(&nonce, now_secs());
    tracing::info!(context = ?p.context, "app_attest_nonce_generated");
    Json(IntegrityNonceResponse { nonce, expires_at: rfc3339(expires_at) }).into_response()
}

const IOS_NOT_CONFIGURED: &str = "iOS App Attest not configured (IOS_APP_ID, IOS_TEAM_ID missing)";

async fn ios_verify(
    State(st): State<IntegrityState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Json(req): Json<AppAttestVerifyRequest>,
) -> Response {
    if let Some(r) = st.limited(false, &headers, peer) {
        return r;
    }
    if req.attestation.len() > 50_000 {
        return api_error(StatusCode::BAD_REQUEST, "attestation exceeds maximum size (50KB)");
    }
    if req.key_id.len() > 1000 {
        return api_error(StatusCode::BAD_REQUEST, "key_id exceeds maximum size");
    }
    if !st.cfg.ios_configured() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, IOS_NOT_CONFIGURED);
    }
    match st.keys.contains(&req.key_id) {
        Ok(true) => {
            return api_error(
                StatusCode::CONFLICT,
                "This key_id has already been attested. Use /assert for subsequent requests.",
            )
        }
        Ok(false) => {}
        // The registry's rule: a store error does not block.
        Err(e) => tracing::warn!(error = %e, "app_attest: key store read failed"),
    }
    Json(verify_attestation(&st, &req.attestation, &req.key_id, &req.nonce)).into_response()
}

async fn ios_assert(
    State(st): State<IntegrityState>,
    Peer(peer): Peer,
    headers: HeaderMap,
    Json(req): Json<AppAttestAssertRequest>,
) -> Response {
    if let Some(r) = st.limited(false, &headers, peer) {
        return r;
    }
    if req.assertion.len() > 50_000 {
        return api_error(StatusCode::BAD_REQUEST, "assertion exceeds maximum size (50KB)");
    }
    if req.client_data.len() > 10_000 {
        return api_error(StatusCode::BAD_REQUEST, "client_data exceeds maximum size (10KB)");
    }
    if !st.cfg.ios_configured() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, IOS_NOT_CONFIGURED);
    }
    let now = now_secs();
    let cache_key = (req.key_id.clone(), hex::encode(Sha256::digest(req.client_data.as_bytes())));
    if let Some(&(verified, counter, expires_at)) =
        st.assertion_cache.lock().unwrap_or_else(PoisonError::into_inner).get(&cache_key)
    {
        if expires_at > now {
            return Json(AppAttestAssertResponse { verified, key_id: Some(req.key_id.clone()), counter: Some(counter), error: None })
                .into_response();
        }
    }
    let result = verify_assertion(&st, &req);
    if let Some(counter) = result.counter {
        let mut c = st.assertion_cache.lock().unwrap_or_else(PoisonError::into_inner);
        if c.len() > MAX_ASSERTION_CACHE_ENTRIES {
            c.retain(|_, v| v.2 > now);
        }
        c.insert(cache_key, (result.verified, counter, now + ASSERTION_CACHE_TTL_SECONDS));
    }
    Json(result).into_response()
}

/// The integrity routes, configured from the environment, with the attested
/// keys under `data_dir`.
pub fn router(data_dir: &Path) -> Router {
    let cfg = IntegrityConfig::from_env();
    tracing::info!(
        play_integrity = cfg.service_account_json.is_some(),
        app_attest = cfg.ios_configured(),
        "registry integrity routes mounted"
    );
    router_with(cfg, Some(data_dir.join(KEY_STORE_FILE)))
}

/// The routes with an explicit configuration; `key_store` `None` keeps the
/// attested keys in memory.
pub fn router_with(cfg: IntegrityConfig, key_store: Option<PathBuf>) -> Router {
    let keys = key_store
        .and_then(|p| match KeyStore::open(&p) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(path = %p.display(), error = %e, "app_attest: key store did not open; keeping keys in memory");
                None
            }
        })
        .or_else(|| KeyStore::in_memory().ok())
        .expect("an in-memory sqlite store opens");
    router_with_store(cfg, Arc::new(keys))
}

/// The routes over a given key store.
pub fn router_with_store(cfg: IntegrityConfig, keys: Arc<KeyStore>) -> Router {
    let st = IntegrityState {
        cfg: Arc::new(cfg),
        http: reqwest::Client::new(),
        play_nonces: Arc::new(NonceBook::new()),
        ios_nonces: Arc::new(NonceBook::new()),
        keys,
        nonce_limits: Arc::default(),
        verify_limits: Arc::default(),
        assertion_cache: Arc::default(),
    };
    Router::new()
        .route("/v1/integrity/nonce", get(integrity_nonce))
        .route("/v1/integrity/verify", post(integrity_verify))
        .route("/v1/integrity/auth", post(integrity_auth))
        .route("/v1/integrity/ios/nonce", get(ios_nonce))
        .route("/v1/integrity/ios/verify", post(ios_verify))
        .route("/v1/integrity/ios/assert", post(ios_assert))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_SIZE))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_expires_and_is_single_use() {
        let book = NonceBook::new();
        let exp = book.issue("n", 1000);
        assert_eq!(exp, 1300);
        assert!(book.validate("n", 1300).is_ok());
        book.mark_used("n");
        assert_eq!(book.validate("n", 1001).unwrap_err(), "Nonce already used");
        book.issue("m", 1000);
        assert_eq!(book.validate("m", 1301).unwrap_err(), "Nonce expired");
        assert_eq!(book.validate("m", 1000).unwrap_err(), "Nonce not found or already expired");
    }

    #[test]
    fn rate_limit_minute_then_hour() {
        let mut b = RateLimitBook::default();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        for _ in 0..5 {
            assert!(b.check(ip, 10_000, 5, 50).is_none());
        }
        assert_eq!(b.check(ip, 10_000, 5, 50).unwrap().1, 60);
        let mut t = 10_100;
        for _ in 0..45 {
            assert!(b.check(ip, t, 5, 50).is_none());
            t += 13;
        }
        assert_eq!(b.check(ip, t + 61, 5, 50).unwrap().1, 3600);
    }

    #[test]
    fn forwarded_for_only_from_a_trusted_proxy() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7, 10.0.0.2"));
        let public: IpAddr = "203.0.113.1".parse().unwrap();
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(client_ip(&h, Some(public)), public);
        assert_eq!(client_ip(&h, Some(proxy)), "198.51.100.7".parse::<IpAddr>().unwrap());
    }
}
