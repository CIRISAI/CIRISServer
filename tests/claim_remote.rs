//! Claim-remote (the SUBSTRATE-NATIVE, node-to-node 1-phase owner-binding).
//!
//! Node L (the responsible user's LOCAL node, holding a USER identity) claims
//! target node T:
//!
//!   - L builds + substrate-signs the `delegates_to(user → T, infra:*)`
//!     owner-binding with the USER's key ([`build_signed_owner_binding`] /
//!     `claim_remote::build_claim_for_target`);
//!   - T receives via the 1-phase `POST /v1/setup/root`, verifies the USER's
//!     hybrid signature, registers the user, persists a delegates_to whose
//!     signature verifies against the USER's pubkeys (`scrub_key_id == user`),
//!     binds ROOT, and `is_steward_bound(T) == the user`;
//!   - tamper (agency scope / attested != T / wrong sig) → rejected, no ROOT.
//!
//! Both the directory-level pieces (build on L, apply on T directly) AND the full
//! L→T HTTP round-trip are exercised in-process.

use ciris_server::attestation_reads::AllAttestations as _;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::types::{attestation_type, cohort_scope, identity_type};
use ciris_persist::prelude::{Engine, HybridPolicy, LocalSigner};
use ciris_persist::verify::canonical::ceg_produce_canonicalize;
use ciris_persist::wa_cert::WaRole;

use ciris_server::auth::bootstrap;
use ciris_server::auth::ownership::{
    apply_signed_owner_binding, build_signed_owner_binding, is_steward_bound,
    OWNER_BINDING_INFRA_SCOPES,
};
use ciris_server::auth::store;
use ciris_server::claim_remote;
use ciris_server::nodecode::NodeCode;

const T_NODE_ALIAS: &str = "ciris-target-node";
const L_USER_ALIAS: &str = "ciris-local-user";
const TEST_CLAIM_PIN: &str = "TEST-PIN1";

/// T's registered node id: `<alias>-<fp>` of `target_node`'s Ed25519 key —
/// persist v59 (CIRISPersist#1103) refuses any other shape at registration.
fn t_node_key_id() -> String {
    let ed = SigningKey::from_bytes(&[0xA1; 32]);
    ciris_persist::federation::key_id::derive_key_id(T_NODE_ALIAS, ed.verifying_key().as_bytes())
}

/// The responsible user's registered id, derived the same way from
/// `local_user_signer`'s key; the signer is named by it (the production pen).
fn l_user_key_id() -> String {
    let ed = SigningKey::from_bytes(&[0xF1; 32]);
    ciris_persist::federation::key_id::derive_key_id(L_USER_ALIAS, ed.verifying_key().as_bytes())
}

/// Target node T's in-memory substrate, keyed by its node-steward signer.
async fn target_node(key_id: &str) -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&[0xA1; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xA2; 32], format!("{key_id}-pqc"))
            .expect("node ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        key_id.to_string(),
        Some(pqc),
        Some(format!("{key_id}-pqc")),
    ));
    Arc::new(
        Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("Engine::with_signer"),
    )
}

/// Node T's federation pubkey (base64) — matches `target_node`'s seed.
fn t_node_pubkey_b64() -> String {
    BASE64.encode(
        SigningKey::from_bytes(&[0xA1; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// The responsible USER's signer held by the LOCAL node L (distinct keypair).
fn local_user_signer(key_id: &str) -> LocalSigner {
    let signing_key = SigningKey::from_bytes(&[0xF1; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xF2; 32], format!("{key_id}-pqc"))
            .expect("user ML-DSA-65 seed"),
    );
    LocalSigner::from_parts(
        signing_key,
        key_id.to_string(),
        Some(pqc),
        Some(format!("{key_id}-pqc")),
    )
}

/// Register T's own node key (identity_type "node") — the FK precondition for
/// inbound delegates_to rows.
async fn register_target(engine: &Engine, key_id: &str) {
    // Through the ONE door (CIRISServer#402). This fixture used to hand-roll the
    // KeyRecord beside a `{"key_id": …}` envelope that named neither the identity
    // type nor either pubkey — the pre-#659 shape, which persist v31 refuses
    // because "an envelope that does not name its subject stands for ANY record
    // it is pasted onto".
    ciris_server::attest::register_key(
        engine,
        ciris_server::attest::KeySigner::Engine(engine),
        key_id,
        "node",
        serde_json::Value::Null,
    )
    .await
    .expect("register target node key");
}

fn infra_scopes() -> Vec<String> {
    OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// T's NodeCode with a `transport_hint` pointing at `base` (so claim_remote can
/// reach it over HTTP).
fn target_node_code(base: &str) -> String {
    let nc = NodeCode {
        key_id: t_node_key_id(),
        pubkey_ed25519_base64: t_node_pubkey_b64(),
        transport_hint: Some(base.to_string()),
        alias_hint: None,
    };
    ciris_server::nodecode::encode(&nc).expect("encode node code")
}

/// Serve T's 1-phase `POST /v1/setup/root`.
async fn serve_target(engine: Arc<Engine>) -> (String, tokio::task::JoinHandle<()>) {
    let app = bootstrap::router(
        engine,
        HybridPolicy::Strict,
        t_node_key_id(),
        t_node_pubkey_b64(),
        Some(TEST_CLAIM_PIN.to_string()),
        None,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

// ─── Directory-level: L builds, T applies (no HTTP) ──────────────────────────

#[tokio::test]
async fn l_builds_and_t_applies_owner_binding_directly() {
    let t = target_node(T_NODE_ALIAS).await;
    register_target(&t, &t_node_key_id()).await;
    let user = local_user_signer(&l_user_key_id());

    // L builds + substrate-signs the owner-binding (the responsible USER's key).
    let binding = build_signed_owner_binding(
        &user,
        &t_node_key_id(),
        &infra_scopes(),
        ciris_persist::federation::types::cohort_scope::SELF,
    )
    .await
    .expect("L builds signed owner-binding");
    assert_eq!(binding.attesting_key_id, l_user_key_id());

    // T applies it: verify + register user + persist the user-signed delegates_to.
    // CIRISServer#125: claimed self-scoped (the default, structurally-invisible).
    let applied = apply_signed_owner_binding(
        &t,
        &t_node_key_id(),
        cohort_scope::SELF,
        HybridPolicy::Strict,
        &binding,
    )
    .await
    .expect("T applies the owner-binding");
    assert_eq!(applied.responsible_user_key_id, l_user_key_id());

    // T now reads a user-signed owner edge.
    assert_eq!(
        is_steward_bound(&t, &t_node_key_id()).await.as_deref(),
        Some(l_user_key_id().as_str())
    );

    // The user is registered as identity_type "user".
    let uk = t
        .federation_directory()
        .lookup_public_key(&l_user_key_id())
        .await
        .unwrap()
        .expect("user registered");
    assert_eq!(uk.identity_type, identity_type::USER);

    // The persisted delegates_to is genuinely USER-signed.
    let edges = t
        .federation_directory()
        .attestations_to_all(&t_node_key_id())
        .await
        .unwrap();
    let row = edges
        .iter()
        .find(|e| e.attestation_type == attestation_type::DELEGATES_TO)
        .expect("a delegates_to exists");
    assert_eq!(row.scrub_key_id, l_user_key_id());
    // CIRISServer#125: the binding is stamped with the CLAIMED cohort (self),
    // not a hardcoded FEDERATION; tier stays federation (genuinely hybrid-signed).
    assert_eq!(row.cohort_scope, cohort_scope::SELF);
    assert_eq!(
        row.tier,
        ciris_persist::federation::types::attestation_tier::FEDERATION
    );
    let canonical = ceg_produce_canonicalize(&row.attestation_envelope).unwrap();
    assert!(ciris_persist::prelude::verify_hybrid(
        &canonical,
        &row.scrub_signature_classical,
        row.scrub_signature_pqc.as_deref(),
        &uk.pubkey_ed25519_base64,
        uk.pubkey_ml_dsa_65_base64.as_deref(),
        HybridPolicy::Strict,
        None,
    )
    .is_ok());
}

// ─── Full L→T HTTP round-trip via claim_remote ───────────────────────────────

#[tokio::test]
async fn claim_remote_http_round_trip_binds_root_to_user() {
    let t = target_node(T_NODE_ALIAS).await;
    register_target(&t, &t_node_key_id()).await;
    let (base, _h) = serve_target(Arc::clone(&t)).await;
    let user = local_user_signer(&l_user_key_id());

    let http = reqwest::Client::new();
    let result = claim_remote::claim_remote(
        &http,
        &user,
        &target_node_code(&base),
        TEST_CLAIM_PIN,
        // CIRISServer#125: self-scoped claim (the default). A `family`/`community`
        // owner-binding now (correctly) hits the substrate write-cohort membership
        // gate at put_attestation — it needs a cohort_target_id the owner-binding
        // flow does not yet supply — so the field-proven path is `self`.
        "self",
        None, // no self-fallback: this test drives a real transport_hint target
        None, // no owner password (this test doesn't exercise the login path)
        None, // no owner username
        None, // no OAuth identity (password/OAuth session paths are exercised below)
        None, // no claimer key record (see the second-device test below)
        None, // no roster proof (the signer is its own self here; CIRISServer#806)
    )
    .await
    .expect("L claims T over HTTP");

    assert_eq!(result["identity_key_id"], l_user_key_id());
    assert_eq!(result["cohort_scope"], "self");
    assert_eq!(result["role"], "SYSTEM_ADMIN");

    // T bound ROOT to the user.
    let roots = store::list_by_role(&t, WaRole::Root, 10).await.unwrap();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].pubkey, l_user_key_id());

    // is_steward_bound(T) == the user.
    assert_eq!(
        is_steward_bound(&t, &t_node_key_id()).await.as_deref(),
        Some(l_user_key_id().as_str())
    );
}

// ─── Tamper rejection (no ROOT) ──────────────────────────────────────────────

#[tokio::test]
async fn apply_rejects_agency_attested_mismatch_and_wrong_sig() {
    let t = target_node(T_NODE_ALIAS).await;
    register_target(&t, &t_node_key_id()).await;
    let user = local_user_signer(&l_user_key_id());
    let good = build_signed_owner_binding(
        &user,
        &t_node_key_id(),
        &infra_scopes(),
        ciris_persist::federation::types::cohort_scope::SELF,
    )
    .await
    .expect("build");

    // (a) agency scope → rejected.
    let mut agency = good.clone();
    agency.envelope["scope"] = serde_json::json!(["agency:reason"]);
    assert!(apply_signed_owner_binding(
        &t,
        &t_node_key_id(),
        cohort_scope::SELF,
        HybridPolicy::Strict,
        &agency
    )
    .await
    .is_err());

    // (b) attested != T → rejected.
    let mut wrong_node = good.clone();
    wrong_node.envelope["node_key_id"] = "another-node".into();
    assert!(apply_signed_owner_binding(
        &t,
        &t_node_key_id(),
        cohort_scope::SELF,
        HybridPolicy::Strict,
        &wrong_node
    )
    .await
    .is_err());

    // (c) wrong signature (imposter sig over the same envelope) → rejected.
    let mut wrong_sig = good.clone();
    let imposter = local_user_signer("ciris-imposter");
    // imposter uses different seeds via key_id-derived pqc alias only; force a
    // genuinely different keypair:
    let imposter = {
        let _ = imposter;
        let sk = SigningKey::from_bytes(&[0x55; 32]);
        let pqc = Arc::new(
            MlDsa65SoftwareSigner::from_seed_bytes(&[0x66; 32], "imp-pqc".to_string()).unwrap(),
        );
        LocalSigner::from_parts(
            sk,
            "ciris-imposter".to_string(),
            Some(pqc),
            Some("imp-pqc".into()),
        )
    };
    let canonical = ceg_produce_canonicalize(&good.envelope).unwrap();
    let bad = imposter.sign_hybrid(&canonical).await.unwrap();
    wrong_sig.ed25519_sig_b64 = BASE64.encode(&bad.classical.signature);
    wrong_sig.ml_dsa_65_sig_b64 = BASE64.encode(&bad.pqc.signature);
    assert!(apply_signed_owner_binding(
        &t,
        &t_node_key_id(),
        cohort_scope::SELF,
        HybridPolicy::Strict,
        &wrong_sig
    )
    .await
    .is_err());

    // No ROOT bound, node still unowned.
    assert!(store::list_by_role(&t, WaRole::Root, 10)
        .await
        .unwrap()
        .is_empty());
    assert!(is_steward_bound(&t, &t_node_key_id()).await.is_none());
}

/// **CIRISServer#384 — an OAuth owner can obtain the owner session.**
///
/// The claim installs the ROOT cert and ROTATES the setup bearer, so every later
/// `:4243` call 401s by design and the only route back is `/v1/auth/login`. A
/// password owner has `owner_password`; an OAuth owner has no password, so the
/// claim succeeded and then the owner could authenticate to NOTHING — age band
/// and announce were silently skipped while the wizard still reported success.
///
/// The fix is not a new route: `resolve_oauth_user` (the sign-in path) looks up
/// `get_by_oauth`, so a ROOT cert carrying `(provider, sub)` is found and
/// returned. This asserts the property that matters to the user —
/// signing in with Google lands on the OWNER cert, at ROOT/SYSTEM_ADMIN — and
/// asserts the pre-fix behaviour is genuinely different, so the test would fail
/// against a ROOT minted with `oauth_provider: None`.
#[tokio::test]
async fn oauth_owner_claim_yields_the_owner_session_not_a_fresh_user() {
    use ciris_server::auth::oauth::{resolve_oauth_user, OAuthIdentity};
    use ciris_server::auth::roles::UserRole;

    let t = target_node(T_NODE_ALIAS).await;
    register_target(&t, &t_node_key_id()).await;
    let (base, _h) = serve_target(Arc::clone(&t)).await;
    let user = local_user_signer(&l_user_key_id());

    let ident = OAuthIdentity {
        provider: "google".to_string(),
        external_id: "108423319902184623111".to_string(),
        email: Some("eric@ciris.ai".to_string()),
        name: Some("Eric".to_string()),
        // Remote claim binds an identity; it never forwards a provider token
        // (CIRISServer#434 is the desktop hand-off, a different surface).
        id_token: None,
    };

    let result = claim_remote::claim_remote(
        &reqwest::Client::new(),
        &user,
        &target_node_code(&base),
        TEST_CLAIM_PIN,
        "self",
        None,
        None, // the whole point: an OAuth owner has NO password
        None,
        Some((ident.provider.as_str(), ident.external_id.as_str())),
        None,
        None, // no roster proof (the signer is its own self here; CIRISServer#806)
    )
    .await
    .expect("L claims T over HTTP");
    assert_eq!(result["role"], "SYSTEM_ADMIN");

    // The claim-minted ROOT carries the OAuth identity.
    let roots = store::list_by_role(&t, WaRole::Root, 10).await.unwrap();
    assert_eq!(roots.len(), 1, "exactly one ROOT after the claim");
    let root = &roots[0];
    assert_eq!(root.oauth_provider.as_deref(), Some("google"));
    assert_eq!(
        root.oauth_external_id.as_deref(),
        Some(ident.external_id.as_str())
    );

    // THE PROPERTY: the owner signs in with Google and gets the OWNER cert.
    // Handed the LOWEST role on purpose: if this CREATED a row instead of
    // resolving the ROOT cert (the #384 behaviour) it returns an
    // `oauth-google-…` observer, and the owner still cannot record an age band
    // or announce. Resolution must win over creation.
    let wa_id = resolve_oauth_user(&t, &ident, UserRole::Observer)
        .await
        .expect("oauth sign-in resolves to the owner's identity");
    assert_eq!(
        wa_id, root.wa_id,
        "OAuth sign-in must resolve to the OWNER ROOT cert, not mint a new user"
    );
    let resolved = store::get_by_oauth(&t, &ident.provider, &ident.external_id)
        .await
        .unwrap()
        .expect("cert found by (provider, external_id)");
    assert_eq!(resolved.role, WaRole::Root, "the session is the OWNER's");
    assert_eq!(
        UserRole::from_wa_role(resolved.role),
        UserRole::SystemAdmin,
        "ROOT maps to SYSTEM_ADMIN — the role age/announce require"
    );
    // Still exactly one ROOT: the sign-in reused, it did not mint a second.
    assert_eq!(
        store::list_by_role(&t, WaRole::Root, 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

// ─── A device claimed by ANOTHER device keeps its session (CIRISServer#678) ───

/// A key record naming ANOTHER node — the claimer. Its signatures are not real:
/// the target admits it through the peering gate or refuses it, and the claim
/// stands either way, so the test reads only what the key id decides.
fn claimer_record(key_id: &str) -> ciris_persist::federation::types::SignedKeyRecord {
    use ciris_persist::federation::types::{algorithm, KeyRecord, SignedKeyRecord};
    let now = chrono::Utc::now();
    SignedKeyRecord {
        record: KeyRecord {
            key_id: key_id.to_string(),
            pubkey_ed25519_base64: BASE64.encode([7u8; 32]),
            pubkey_ml_dsa_65_base64: None,
            algorithm: algorithm::HYBRID.into(),
            identity_type: identity_type::NODE.into(),
            identity_ref: key_id.to_string(),
            valid_from: now,
            valid_until: None,
            registration_envelope: serde_json::json!({ "key_id": key_id }),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: key_id.to_string(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            capability_roles: Vec::new(),
            attestation_evidence: None,
            consent_role: None,
            additional_scrubs: Vec::new(),
        },
    }
}

/// Serve T with connect-info, so its loopback-only routes answer a 127.0.0.1
/// caller the way the real listener does.
async fn serve_target_with_loopback(engine: Arc<Engine>) -> String {
    let app = bootstrap::router(
        engine,
        HybridPolicy::Strict,
        t_node_key_id(),
        t_node_pubkey_b64(),
        Some(TEST_CLAIM_PIN.to_string()),
        None,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    format!("http://{addr}")
}

/// The client team's review of #678: "the claim response carries the new
/// device's owner session through the approving device". It no longer does. The
/// session stays on the claimed device for its own wizard, which collects it
/// once, over loopback, with the PIN it showed — and a wrong PIN or a second
/// collection is refused by name.
#[tokio::test]
async fn a_device_claimed_by_another_keeps_its_session_for_its_own_wizard() {
    let t = target_node(T_NODE_ALIAS).await;
    register_target(&t, &t_node_key_id()).await;
    let base = serve_target_with_loopback(Arc::clone(&t)).await;
    let user = local_user_signer(&l_user_key_id());
    let claimer = claimer_record("ciris-approving-device");

    let http = reqwest::Client::new();
    let result = claim_remote::claim_remote(
        &http,
        &user,
        &target_node_code(&base),
        TEST_CLAIM_PIN,
        "self",
        None,
        None,
        None,
        None,
        Some(&claimer),
        None, // no roster proof (the signer is its own self here; CIRISServer#806)
    )
    .await
    .expect("the approving device claims T");

    assert_eq!(result["identity_key_id"], l_user_key_id());
    assert!(
        result.get("access_token").is_none(),
        "the new device's owner session crossed to the approving device: {result}"
    );
    assert_eq!(result["session_pickup"], "local", "{result}");

    let pickup = format!("{base}/v1/setup/claimed-session");
    let wrong = http
        .post(&pickup)
        .json(&serde_json::json!({ "claim_pin": "NOT-THE-PIN" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status().as_u16(), 401);
    let wrong: serde_json::Value = wrong.json().await.unwrap();
    assert_eq!(wrong["reason_id"], "auth.claim.pin_invalid");

    let got = http
        .post(&pickup)
        .json(&serde_json::json!({ "claim_pin": TEST_CLAIM_PIN }))
        .send()
        .await
        .unwrap();
    assert_eq!(got.status().as_u16(), 200);
    let got: serde_json::Value = got.json().await.unwrap();
    assert!(
        got["access_token"].as_str().is_some_and(|s| !s.is_empty()),
        "{got}"
    );
    assert_eq!(got["role"], "SYSTEM_ADMIN");

    let again = http
        .post(&pickup)
        .json(&serde_json::json!({ "claim_pin": TEST_CLAIM_PIN }))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status().as_u16(), 404);
    let again: serde_json::Value = again.json().await.unwrap();
    assert_eq!(again["reason_id"], "auth.claim.no_pending_session");

    // A second claim of the same node is refused by name, on the target and as
    // the approving device reports it.
    let second = claim_remote::claim_remote(
        &http,
        &user,
        &target_node_code(&base),
        TEST_CLAIM_PIN,
        "self",
        None,
        None,
        None,
        None,
        Some(&claimer),
        None, // no roster proof (the signer is its own self here; CIRISServer#806)
    )
    .await
    .expect_err("a claimed node refuses a second claim");
    match second {
        claim_remote::ClaimRemoteError::TargetRejected { status, body } => {
            assert!(status == 401 || status == 409, "{status} {body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(
                matches!(
                    v["reason_id"].as_str(),
                    Some("auth.claim.not_armed" | "auth.claim.already_claimed")
                ),
                "{body}"
            );
        }
        other => panic!("expected the target's refusal, got {other}"),
    }
}

// ─── CIRISServer#806: a roster-key claim names the fedID on the target ───────

/// The manager's case: the claim is signed by a ROSTER KEY of the owner's
/// fedID (#793), not the fedID itself. With the roster proof in the claim the
/// target resolves its owner to the fedID at claim time; without it the owner is
/// the bare roster key until the roster replicates.
#[tokio::test]
async fn a_roster_key_claim_names_the_fedid_on_the_target() {
    let root = std::env::temp_dir().join(format!(
        "ciris-806-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let usb = root.join("usb");
    std::fs::create_dir_all(&usb).unwrap();
    let identity =
        ciris_server::identity::mint_portable_software_occurrence(&usb, "owner-portable-806")
            .await
            .expect("mint the fedID");
    let fed_id = identity.key_id.clone();
    let authorizer =
        ciris_server::identity::open_portable_identity_transiently(&usb, "owner-portable-806")
            .expect("open the fedID's custody");

    // The claiming node L: the fedID's record, then this device's roster key
    // recorded with a row the fedID signs (what associate now does).
    let l = target_node("ciris-local-claimer").await;
    l.register_federation_key(identity.key_record.clone())
        .await
        .expect("L admits the fedID's record");
    let seed = root.join("home").join("identity").join("user");
    let device = ciris_server::identity::mint_local_device_occurrence(&seed, &fed_id)
        .await
        .expect("mint the roster key");
    assert!(
        ciris_server::auth::portable_occurrence::record_signed_roster_occurrence(
            &l,
            &authorizer,
            &fed_id,
            &device,
        )
        .await
        .is_ok(),
        "the fedID signs this device into its roster"
    );
    let proof = claim_remote::roster_proof_for(&l, &device.key_id)
        .await
        .expect("L holds a signed roster row for its key");
    let roster_signer = ciris_server::identity::hardware_user_local_signer(
        ciris_server::identity::UserIdentityBackend::Software,
        &fed_id,
        seed.clone(),
    )
    .await
    .expect("open the roster key as the node does");

    let t = target_node(T_NODE_ALIAS).await;
    register_target(&t, &t_node_key_id()).await;
    let base = serve_target_with_loopback(Arc::clone(&t)).await;
    claim_remote::claim_remote(
        &reqwest::Client::new(),
        &roster_signer,
        &target_node_code(&base),
        TEST_CLAIM_PIN,
        "self",
        None,
        None,
        None,
        None,
        None,
        Some(&proof),
    )
    .await
    .expect("the roster key claims T");

    assert_eq!(
        is_steward_bound(&t, &t_node_key_id()).await.as_deref(),
        Some(fed_id.as_str()),
        "T's owner is the fedID, not the roster key that signed the binding"
    );
    let _ = std::fs::remove_dir_all(&root);
}
