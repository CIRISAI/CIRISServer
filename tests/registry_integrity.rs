//! **Device integrity routes, as field CIRISVerify reads them** (0.7.0).
//!
//! Drives `registry_integrity::router_with` in-process. Responses are decoded
//! with copies of CIRISVerify v23.16.1's own client structs
//! (`play_integrity.rs`, `app_attest.rs`; same field names, same serde
//! defaults), since a 200 that does not decode is a schema fault on the
//! device. Verify's tests carry no wiremock fixtures for these routes, so the
//! structs are the contract.
//!
//! App Attest end to end: no real Apple chain can be minted, but the port
//! (like the registry) checks the chain's STRUCTURE only, so a chain made
//! under a test root with rcgen drives the whole verify → assert path. That
//! the same chain passes is itself the gap the module docs name.

mod rooms_support;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciris_server::own_facts::OwnFacts;
use ciris_server::registry_integrity::{
    self as ri, IntegrityConfig, KeyStore, StoredAttestationKey,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const APP_ID: &str = "ABCDE12345.ai.ciris.app";

// ---- CIRISVerify v23.16.1 client structs (the contract) -------------------

#[derive(Debug, Deserialize)]
struct IntegrityNonce {
    nonce: String,
    expires_at: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct DeviceIntegrity {
    #[serde(default)]
    meets_strong_integrity: bool,
    #[serde(default)]
    meets_device_integrity: bool,
    #[serde(default)]
    meets_basic_integrity: bool,
    #[serde(default)]
    verdicts: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AppIntegrity {
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    package_name: Option<String>,
    #[serde(default)]
    version_code: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AccountDetails {
    #[serde(default)]
    licensing_verdict: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct IntegrityVerifyResponse {
    verified: bool,
    #[serde(default)]
    device_integrity: Option<DeviceIntegrity>,
    #[serde(default)]
    app_integrity: Option<AppIntegrity>,
    #[serde(default)]
    account_details: Option<AccountDetails>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AppAttestVerifyResponse {
    verified: bool,
    #[serde(default)]
    device_environment: Option<serde_json::Value>,
    #[serde(default)]
    app_identity: Option<serde_json::Value>,
    #[serde(default)]
    receipt: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AppAttestAssertionResponse {
    verified: bool,
    #[serde(default)]
    counter: Option<u64>,
    #[serde(default)]
    error: Option<String>,
}

// ---- helpers ---------------------------------------------------------------

/// A fresh directory per test and process.
fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ciris-registry-integrity-{tag}-{}-{}", std::process::id(), hex::encode(rand_8())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// This node's own facts in a store under `dir`, as a start opens them.
async fn facts(dir: &std::path::Path) -> Arc<OwnFacts> {
    let dsn = format!("sqlite:///{}", dir.join("ciris.db").display());
    let engine = ciris_persist::prelude::Engine::with_signer(rooms_support::signer_of(0x71, "qa-integrity-node"), &dsn).await.expect("engine");
    OwnFacts::of(Arc::new(engine), dir)
}

fn rand_8() -> [u8; 8] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    ring::rand::SystemRandom::new().fill(&mut b).unwrap();
    b
}

fn ios_config() -> IntegrityConfig {
    let mut c = IntegrityConfig::unconfigured();
    c.ios_app_id = APP_ID.to_string();
    c.ios_team_id = "ABCDE12345".to_string();
    c.app_attest_root_der = test_root().der.clone();
    c
}

/// One test root for the run, standing in for Apple's App Attestation Root CA.
struct TestRoot {
    der: Vec<u8>,
    cert: rcgen::Certificate,
    kp: rcgen::KeyPair,
}

fn test_root() -> &'static TestRoot {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
    static ROOT: std::sync::OnceLock<TestRoot> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut rp = CertificateParams::new(vec![]).unwrap();
        rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = rp.self_signed(&kp).unwrap();
        TestRoot { der: cert.der().to_vec(), cert, kp }
    })
}

async fn call(app: &axum::Router, method: &str, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut b = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

fn envelope(bytes: &[u8]) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    v["error"].clone()
}

/// rcgen P-256 leaf under a P-256 "intermediate" under a test root.
struct DeviceKey {
    leaf_der: Vec<u8>,
    inter_der: Vec<u8>,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

fn device_key() -> DeviceKey {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
    let (root, root_kp) = (&test_root().cert, &test_root().kp);
    let inter_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ip = CertificateParams::new(vec![]).unwrap();
    ip.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let inter = ip.signed_by(&inter_kp, root, root_kp).unwrap();
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["device".into()]).unwrap().signed_by(&leaf_kp, &inter, &inter_kp).unwrap();
    DeviceKey {
        leaf_der: leaf.der().to_vec(),
        inter_der: inter.der().to_vec(),
        public_key: leaf_kp.public_key_raw().to_vec(),
        pkcs8: leaf_kp.serialize_der(),
    }
}

fn auth_data(counter: u32, attested: bool) -> Vec<u8> {
    let mut d = Sha256::digest(APP_ID.as_bytes()).to_vec();
    d.push(if attested { 0x40 } else { 0x00 });
    d.extend_from_slice(&counter.to_be_bytes());
    if attested {
        d.extend_from_slice(b"appattest\0\0\0\0\0\0\0"); // aaguid-shaped filler
    }
    d
}

fn cbor(v: &ciborium::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    out
}

fn attestation(dev: &DeviceKey) -> String {
    use ciborium::Value as V;
    let obj = V::Map(vec![
        (V::Text("fmt".into()), V::Text("apple-appattest".into())),
        (
            V::Text("attStmt".into()),
            V::Map(vec![
                (V::Text("x5c".into()), V::Array(vec![V::Bytes(dev.leaf_der.clone()), V::Bytes(dev.inter_der.clone())])),
                (V::Text("receipt".into()), V::Bytes(vec![1, 2, 3])),
            ]),
        ),
        (V::Text("authData".into()), V::Bytes(auth_data(0, true))),
    ]);
    B64.encode(cbor(&obj))
}

fn assertion(dev: &DeviceKey, counter: u32, client_data: &[u8]) -> String {
    use ciborium::Value as V;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &dev.pkcs8, &rng).unwrap();
    let ad = auth_data(counter, false);
    let mut signed = ad.clone();
    signed.extend_from_slice(&Sha256::digest(client_data));
    let sig = kp.sign(&rng, &signed).unwrap();
    let obj = V::Map(vec![
        (V::Text("signature".into()), V::Bytes(sig.as_ref().to_vec())),
        (V::Text("authenticatorData".into()), V::Bytes(ad)),
    ]);
    B64.encode(cbor(&obj))
}

// ---- tests -----------------------------------------------------------------

#[tokio::test]
async fn nonces_decode_as_verify_reads_them() {
    let app = ri::router_with(IntegrityConfig::unconfigured(), KeyStore::in_memory());
    let (s, _, b) = call(&app, "GET", "/v1/integrity/nonce?context=test", None).await;
    assert_eq!(s, StatusCode::OK);
    let n: IntegrityNonce = serde_json::from_slice(&b).unwrap();
    assert_eq!(n.nonce.len(), 43, "base64url, no padding, of 32 bytes");
    assert!(!n.nonce.contains('=') && !n.nonce.contains('+') && !n.nonce.contains('/'));
    let exp = chrono::DateTime::parse_from_rfc3339(&n.expires_at).unwrap();
    let ahead = exp.timestamp() - chrono::Utc::now().timestamp();
    assert!((295..=301).contains(&ahead), "expires about 5 minutes out: {ahead}");

    let (s, _, b) = call(&app, "GET", "/v1/integrity/ios/nonce", None).await;
    assert_eq!(s, StatusCode::OK);
    let n: IntegrityNonce = serde_json::from_slice(&b).unwrap();
    assert_eq!(n.nonce.len(), 64);
    assert!(hex::decode(&n.nonce).is_ok());
}

#[tokio::test]
async fn unconfigured_is_503_with_the_registry_envelope() {
    let app = ri::router_with(IntegrityConfig::unconfigured(), KeyStore::in_memory());
    let (s, _, b) = call(&app, "POST", "/v1/integrity/verify", Some(serde_json::json!({"integrity_token": "t", "nonce": "n"}))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let e = envelope(&b);
    assert_eq!(e["code"], "WITNESS_DIRECTORY_UNAVAILABLE");
    assert_eq!(e["http_status"], 503);
    assert_eq!(e["message"], "Play Integrity API not configured (PLAY_INTEGRITY_SERVICE_ACCOUNT missing)");
    assert!(e["request_id"].is_string());

    let body = serde_json::json!({"attestation": "AA==", "key_id": "k", "nonce": "n"});
    let (s, _, b) = call(&app, "POST", "/v1/integrity/ios/verify", Some(body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(envelope(&b)["message"], "iOS App Attest not configured (IOS_APP_ID, IOS_TEAM_ID missing)");

    let body = serde_json::json!({"assertion": "AA==", "key_id": "k", "client_data": "AA==", "nonce": "n"});
    let (s, _, _) = call(&app, "POST", "/v1/integrity/ios/assert", Some(body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    // /auth answers 200 with a reason, as the registry did.
    let (s, _, b) = call(&app, "POST", "/v1/integrity/auth", Some(serde_json::json!({"integrity_token": "t", "nonce": "n"}))).await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v, serde_json::json!({"authenticated": false, "integrity_verified": false, "authorized": false, "reason": "Play Integrity API not configured"}));
}

#[tokio::test]
async fn oversize_token_is_400_before_config() {
    let app = ri::router_with(IntegrityConfig::unconfigured(), KeyStore::in_memory());
    let big = "x".repeat(10_001);
    let (s, _, b) = call(&app, "POST", "/v1/integrity/verify", Some(serde_json::json!({"integrity_token": big, "nonce": "n"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(envelope(&b)["code"], "MALFORMED_REQUEST");
}

#[tokio::test]
async fn rate_limit_is_429_with_retry_after() {
    let app = ri::router_with(IntegrityConfig::unconfigured(), KeyStore::in_memory());
    for _ in 0..10 {
        let (s, _, _) = call(&app, "GET", "/v1/integrity/nonce", None).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, h, b) = call(&app, "GET", "/v1/integrity/nonce", None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h.get("retry-after").unwrap(), "60");
    assert_eq!(envelope(&b)["code"], "RATE_LIMITED");
}

#[test]
fn play_verdict_decodes_as_verify_reads_it() {
    let decoded = serde_json::json!({"tokenPayloadExternal": {
        "requestDetails": {"nonce": "abc", "requestPackageName": "ai.ciris.app"},
        "appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED", "packageName": "ai.ciris.app",
                          "certificateSha256Digest": ["d1"], "versionCode": "42"},
        "deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY", "MEETS_BASIC_INTEGRITY"]},
        "accountDetails": {"appLicensingVerdict": "LICENSED"}
    }});
    let r = ri::process_decoded_token(&decoded, "abc");
    let wire = serde_json::to_vec(&r).unwrap();
    let v: IntegrityVerifyResponse = serde_json::from_slice(&wire).unwrap();
    assert!(v.verified);
    let d = v.device_integrity.unwrap();
    assert!(d.meets_device_integrity && d.meets_basic_integrity && !d.meets_strong_integrity);
    assert_eq!(v.app_integrity.unwrap().verdict, "PLAY_RECOGNIZED");
    assert_eq!(v.account_details.unwrap().licensing_verdict, "LICENSED");
    assert!(v.error.is_none());

    let bad = serde_json::json!({"tokenPayloadExternal": {"appIntegrity": {"appRecognitionVerdict": "UNRECOGNIZED"}}});
    let v: IntegrityVerifyResponse = serde_json::from_slice(&serde_json::to_vec(&ri::process_decoded_token(&bad, "x")).unwrap()).unwrap();
    assert!(!v.verified);
    assert_eq!(v.error.as_deref(), Some("device_integrity_failed (verdicts: []); app_not_recognized (verdict: UNRECOGNIZED)"));
}

#[tokio::test]
async fn play_verify_with_unknown_nonce_is_a_200_refusal() {
    let mut cfg = IntegrityConfig::unconfigured();
    cfg.service_account_json = Some("{}".into());
    let app = ri::router_with(cfg, KeyStore::in_memory());
    let (s, _, b) = call(&app, "POST", "/v1/integrity/verify", Some(serde_json::json!({"integrity_token": "t", "nonce": "never-issued"}))).await;
    assert_eq!(s, StatusCode::OK);
    let v: IntegrityVerifyResponse = serde_json::from_slice(&b).unwrap();
    assert!(!v.verified);
    assert_eq!(v.error.as_deref(), Some("Nonce validation failed: Nonce not found or already expired"));
}

#[test]
fn cbor_and_authenticator_data_decode() {
    let dev = device_key();
    let bytes = B64.decode(attestation(&dev)).unwrap();
    let obj = ri::parse_attestation_cbor(&bytes).unwrap();
    assert_eq!(obj.fmt, "apple-appattest");
    assert_eq!(obj.x5c.len(), 2);
    assert_eq!(obj.receipt.as_deref(), Some(&[1u8, 2, 3][..]));
    let ad = ri::parse_authenticator_data(&obj.auth_data).unwrap();
    assert_eq!(ad.counter, 0);
    assert_eq!(ad.rp_id_hash, Sha256::digest(APP_ID.as_bytes()).to_vec());
    assert!(ad.attested_credential_data.is_some());
    assert_eq!(ri::parse_authenticator_data(&[0u8; 36]).unwrap_err(), "Authenticator data too short");
    assert!(ri::parse_attestation_cbor(b"\xa0").unwrap_err().contains("Missing fmt field"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_store_round_trips_and_counter_only_rises() {
    let dir = scratch_dir("roundtrip");
    let k = StoredAttestationKey {
        key_id: "kid".into(),
        public_key: vec![4; 65],
        counter: 3,
        app_id_hash: vec![9; 32],
        environment: "production".into(),
        created_at: 1_700_000_000,
    };
    {
        let s = KeyStore::of(facts(&dir).await);
        s.put(&k).await.unwrap();
        s.update_counter("kid", 7).await.unwrap();
        s.update_counter("kid", 5).await.unwrap();
        s.update_counter("nobody", 5).await.unwrap();
    }
    let s = KeyStore::of(facts(&dir).await);
    let got = s.get("kid").await.unwrap().unwrap();
    assert_eq!(got.counter, 7);
    assert_eq!(StoredAttestationKey { counter: 3, ..got }, k);
    assert!(s.get("other").await.unwrap().is_none() && s.get("nobody").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_attest_verify_then_assert_across_a_restart() {
    let dir = scratch_dir("restart");
    let dev = device_key();
    let key_id = ri::compute_key_id(&dev.public_key);
    let app = ri::router_with(ios_config(), KeyStore::of(facts(&dir).await));

    let (_, _, b) = call(&app, "GET", "/v1/integrity/ios/nonce", None).await;
    let nonce: IntegrityNonce = serde_json::from_slice(&b).unwrap();
    let req = serde_json::json!({"attestation": attestation(&dev), "key_id": key_id, "nonce": nonce.nonce});
    let (s, _, b) = call(&app, "POST", "/v1/integrity/ios/verify", Some(req.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let v: AppAttestVerifyResponse = serde_json::from_slice(&b).unwrap();
    assert!(v.verified, "{:?}", v.error);
    let raw: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(raw["key_id"], key_id);
    assert_eq!(raw["counter"], 0);
    assert_eq!(raw["environment"], "production");

    // Re-attesting the same key is the registry's 409.
    let (s, _, b) = call(&app, "POST", "/v1/integrity/ios/verify", Some(req)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(envelope(&b)["code"], "IDEMPOTENT_CONFLICT");

    // Verify's assertion request: `nonce`, no `expected_counter`.
    let cd = b"client-data-1";
    let body = serde_json::json!({"assertion": assertion(&dev, 1, cd), "key_id": key_id, "client_data": B64.encode(cd), "nonce": "n"});
    let (s, _, b) = call(&app, "POST", "/v1/integrity/ios/assert", Some(body)).await;
    assert_eq!(s, StatusCode::OK);
    let a: AppAttestAssertionResponse = serde_json::from_slice(&b).unwrap();
    assert!(a.verified, "{:?}", a.error);
    assert_eq!(a.counter, Some(1));

    // A node restart: a fresh router over the same store still knows the key
    // and its counter.
    drop(app);
    let app = ri::router_with(ios_config(), KeyStore::of(facts(&dir).await));
    let cd2 = b"client-data-2";
    let replay = serde_json::json!({"assertion": assertion(&dev, 1, cd2), "key_id": key_id, "client_data": B64.encode(cd2), "nonce": "n"});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/assert", Some(replay)).await;
    let a: AppAttestAssertionResponse = serde_json::from_slice(&b).unwrap();
    assert!(!a.verified);
    assert_eq!(a.error.as_deref(), Some("Counter not incremented (got 1, expected > 1)"));

    // The registry's shape (expected_counter, no nonce) still works.
    let cd3 = b"client-data-3";
    let body = serde_json::json!({"assertion": assertion(&dev, 2, cd3), "key_id": key_id, "client_data": B64.encode(cd3), "expected_counter": 1});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/assert", Some(body)).await;
    let a: AppAttestAssertionResponse = serde_json::from_slice(&b).unwrap();
    assert!(a.verified, "{:?}", a.error);
    assert_eq!(a.counter, Some(2));

    // A signature by another key fails.
    let other = device_key();
    let cd4 = b"client-data-4";
    let body = serde_json::json!({"assertion": assertion(&other, 9, cd4), "key_id": key_id, "client_data": B64.encode(cd4)});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/assert", Some(body)).await;
    let a: AppAttestAssertionResponse = serde_json::from_slice(&b).unwrap();
    assert!(!a.verified);
    assert!(a.error.unwrap().starts_with("Signature verification failed"));
}

#[tokio::test]
async fn attestation_refusals() {
    let app = ri::router_with(ios_config(), KeyStore::in_memory());
    let dev = device_key();
    let key_id = ri::compute_key_id(&dev.public_key);

    // A nonce never issued.
    let req = serde_json::json!({"attestation": attestation(&dev), "key_id": key_id, "nonce": "nope"});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/verify", Some(req)).await;
    let v: AppAttestVerifyResponse = serde_json::from_slice(&b).unwrap();
    assert_eq!(v.error.as_deref(), Some("Nonce validation failed: Nonce not found or already expired"));

    // A key id that is not the leaf's.
    let (_, _, b) = call(&app, "GET", "/v1/integrity/ios/nonce", None).await;
    let nonce: IntegrityNonce = serde_json::from_slice(&b).unwrap();
    let req = serde_json::json!({"attestation": attestation(&dev), "key_id": "AAAA", "nonce": nonce.nonce});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/verify", Some(req)).await;
    let v: AppAttestVerifyResponse = serde_json::from_slice(&b).unwrap();
    assert!(!v.verified);
    assert_eq!(v.error.as_deref(), Some("Key ID mismatch"));

    // An unknown key on assert.
    let body = serde_json::json!({"assertion": "AA==", "key_id": "unknown", "client_data": "AA=="});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/assert", Some(body)).await;
    let a: AppAttestAssertionResponse = serde_json::from_slice(&b).unwrap();
    assert_eq!(a.error.as_deref(), Some("Key ID not found - device not attested"));
}

/// #1008: a chain that does not end at the configured root is refused; with
/// no root named, the root is Apple's.
#[tokio::test]
async fn a_chain_under_another_root_is_refused() {
    let mut cfg = ios_config();
    cfg.app_attest_root_der = ri::APPLE_APP_ATTESTATION_ROOT_CA_DER.to_vec();
    assert_eq!(IntegrityConfig::unconfigured().app_attest_root_der, ri::APPLE_APP_ATTESTATION_ROOT_CA_DER);
    let app = ri::router_with(cfg, KeyStore::in_memory());
    let dev = device_key();
    let key_id = ri::compute_key_id(&dev.public_key);
    let (_, _, b) = call(&app, "GET", "/v1/integrity/ios/nonce", None).await;
    let nonce: IntegrityNonce = serde_json::from_slice(&b).unwrap();
    let req = serde_json::json!({"attestation": attestation(&dev), "key_id": key_id, "nonce": nonce.nonce});
    let (_, _, b) = call(&app, "POST", "/v1/integrity/ios/verify", Some(req)).await;
    let v: AppAttestVerifyResponse = serde_json::from_slice(&b).unwrap();
    assert!(!v.verified);
    let e = v.error.unwrap();
    assert!(e.starts_with("Certificate verification failed: Certificate 1"), "{e}");
}

#[test]
fn key_store_arc_router_builds() {
    let _ = ri::router_with(ios_config(), KeyStore::in_memory());
}
