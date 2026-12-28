//! Owner-directed federation operations — the on-demand `consent:replication`
//! peering keystone (`GET /v1/federation/self-key-record` +
//! `POST /v1/federation/peering`).
//!
//! These are owner-AUTHORITY operations on the node, not "endpoints for a
//! client": the node authors its OWN directed `consent:replication:v1` grant
//! (`attesting_key_id` = this node), and the owner gate authorizes the cross-node
//! data flow. This test drives the real router over a bound TCP listener (full
//! HTTP + auth stack) and proves:
//!
//!   1. `POST /v1/federation/peering` with a synthetic peer's *self-signed*
//!      `SignedKeyRecord` → the peer key is ADMITTED into this node's federation
//!      directory AND this node's directed `consent:replication:v1` grant exists,
//!      carrying the caller-supplied prefixes SORTED + DEDUPED.
//!   2. An unauthorized caller (no session / insufficient role) is REJECTED
//!      (401 / 403) and authors NO grant.
//!   3. `GET /v1/federation/self-key-record` returns a record that round-trips
//!      through `register_federation_key` on a FRESH engine (it really is an
//!      admissible self-signed key record).

use ciris_server::attestation_reads::AllAttestations as _;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner as _};
use ciris_persist::federation::types::{
    algorithm, attestation_type, identity_type, KeyRecord, SignedKeyRecord,
};
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_persist::verify::canonical::ceg_produce_canonicalize;
use ciris_persist::wa_cert::{TokenType, WaCert, WaRole};

use ciris_persist::federation::rooting::{root_binding_anchored, RootingVerdict};
use ciris_verify_core::federation_self_record::{
    produce_scrubbed_key_record, produce_self_key_record, ScrubTarget,
    SignedKeyRecord as VerifySignedKeyRecord,
};
use ciris_verify_core::self_at_login::HybridSigningIdentity;

use ciris_server::auth::store;
use ciris_server::federation_admin;
use ciris_server::peer::CONSENT_DIMENSION;

/// verify's `SignedKeyRecord` → persist's admit shape (serde round-trip).
fn to_persist(v: &VerifySignedKeyRecord) -> SignedKeyRecord {
    serde_json::from_value(serde_json::to_value(v).expect("serialize verify record"))
        .expect("deserialize into persist record")
}

const NODE_A_KEY_ID: &str = "ciris-server";
/// The peer's alias; its registered id is [`peer_key_id`].
const PEER_ALIAS: &str = "ciris-status";
const PEER_ED_SEED: [u8; 32] = [0xB0; 32];

/// The peer's registered id: `<alias>-<fp>` of its own Ed25519 key — persist v59
/// (CIRISPersist#1103) refuses any other key_id shape at registration.
fn peer_key_id() -> String {
    let ed = SigningKey::from_bytes(&PEER_ED_SEED);
    ciris_persist::federation::key_id::derive_key_id(PEER_ALIAS, ed.verifying_key().as_bytes())
}

/// A fresh software hybrid identity named `<label>-<fp>` of its own Ed25519 key
/// (persist v59 #1103) — `HybridSigningIdentity::generate(label)` names it `label`.
fn generate(label: &str) -> HybridSigningIdentity {
    let ed = ciris_crypto::Ed25519Signer::random().expect("ed25519 signer");
    let key_id = ciris_persist::federation::key_id::derive_key_id(label, ed.verifying_key().as_bytes());
    let mldsa = ciris_crypto::MlDsa65Signer::new().expect("ML-DSA-65 signer");
    HybridSigningIdentity::new(key_id, ed, mldsa)
}

/// This node's deterministic Ed25519 / ML-DSA-65 seeds. Named because
/// [`self_key_record_json`] must mint the SAME identity the engine signs under —
/// two copies of a seed is two identities the moment one of them is edited.
const NODE_ED_SEED: [u8; 32] = [0xA1; 32];
const NODE_PQC_SEED: [u8; 32] = [0xA2; 32];

/// Stand up THIS node: an in-memory substrate keyed by a HYBRID node-identity
/// signer so `sign_hybrid` (the self-record + consent emit) works. Mirrors
/// `tests/peer_replication.rs::node_a`.
async fn node() -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&NODE_ED_SEED);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&NODE_PQC_SEED, format!("{NODE_A_KEY_ID}-pqc"))
            .expect("node ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        NODE_A_KEY_ID.to_string(),
        Some(pqc),
        Some(format!("{NODE_A_KEY_ID}-pqc")),
    ));
    let engine = Engine::with_signer(signer, "sqlite::memory:")
        .await
        .expect("Engine::with_signer (sqlite::memory:) must succeed");
    Arc::new(engine)
}

/// The node's #247 DERIVED federation key_id (== prod's `cfg.key_id` ==
/// `local_derived_key_id()`, what `emit_attestation_self` attests under). The
/// `NODE_A_KEY_ID` const is the keystore ALIAS, not the wire key_id — the whole
/// peering flow (register_self / bind_owner / router) keys off the derived id.
async fn node_a_key_id(engine: &Engine) -> String {
    engine
        .local_derived_key_id()
        .await
        .expect("derive node-A federation key_id")
}

/// Register this node's own steward key via the canonical admission gate — the
/// `put_attestation` attesting-key FK precondition for the consent emit. Under
/// the DERIVED key_id (peer.rs's emit now flows through emit_attestation_self).
async fn register_self(engine: &Engine) {
    let key_id = node_a_key_id(engine).await;
    // Through the ONE door (CIRISServer#402): the registration envelope now BINDS
    // ITS SUBJECT. The hand-rolled `{"key_id": …}` shape named neither the
    // identity type nor either pubkey, and persist v31 refuses it — an envelope
    // that does not name its subject stands for any record it is pasted onto
    // (CIRISPersist#659).
    ciris_server::attest::register_key(
        engine,
        ciris_server::attest::KeySigner::Engine(engine),
        &key_id,
        identity_type::STEWARD,
        serde_json::Value::Null,
    )
    .await
    .expect("register node steward key via admission gate");
}

/// The responsible-party (owner) user key_id the owner-binding tests use.
const OWNER_USER_KEY_ID: &str = "ciris-owner-user";

/// Establish the CC 3.2 owner-binding for THIS node: register a `user`-role
/// responsible party in the directory, then emit
/// `delegates_to(user → node, infra:*)`. After this, `is_steward_bound(node)` is
/// `Some(owner)` and the serve-only-floor gate on peering passes. The node key
/// must already be registered ([`register_self`]).
async fn bind_owner(engine: &Engine) {
    // Register the responsible party as a `user`-role key with the user signer's
    // REAL hybrid pubkeys — persist v9.0.0's federation-tier ingest gate verifies
    // the owner-binding against `attesting_key_id` (== the user), so the user must
    // be registered with the keys it actually signs the binding with.
    use ciris_keyring::PqcSigner as _;
    let owner_signer = owner_user_signer();
    let owner_ed_pub = BASE64.encode(
        SigningKey::from_bytes(&OWNER_ED_SEED)
            .verifying_key()
            .to_bytes(),
    );
    let owner_mldsa_pub = {
        let pqc = MlDsa65SoftwareSigner::from_seed_bytes(
            &OWNER_PQC_SEED,
            format!("{OWNER_USER_KEY_ID}-pqc"),
        )
        .expect("owner ML-DSA-65 seed");
        BASE64.encode(pqc.public_key().await.expect("owner ML-DSA-65 pubkey"))
    };
    let now = chrono::Utc::now();
    let envelope = serde_json::json!({ "key_id": OWNER_USER_KEY_ID });
    let canonical = ceg_produce_canonicalize(&envelope).expect("canonicalize owner envelope");
    let record = KeyRecord {
        key_id: OWNER_USER_KEY_ID.to_string(),
        pubkey_ed25519_base64: owner_ed_pub,
        pubkey_ml_dsa_65_base64: Some(owner_mldsa_pub),
        algorithm: algorithm::HYBRID.into(),
        identity_type: identity_type::USER.into(),
        identity_ref: OWNER_USER_KEY_ID.to_string(),
        valid_from: now,
        valid_until: None,
        registration_envelope: envelope,
        original_content_hash: hex::encode(Sha256::digest(&canonical)),
        scrub_signature_classical: String::new(),
        scrub_signature_pqc: None,
        scrub_key_id: OWNER_USER_KEY_ID.to_string(),
        scrub_timestamp: now,
        pqc_completed_at: Some(now),
        persist_row_hash: String::new(),
        capability_roles: Vec::new(),
        attestation_evidence: None,
        consent_role: None,
        additional_scrubs: Vec::new(),
    };
    engine
        .federation_directory()
        .put_public_key(SignedKeyRecord { record })
        .await
        .expect("register responsible-party user key");

    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let node_key_id = node_a_key_id(engine).await;
    ciris_server::auth::ownership::emit_steward_binding(
        engine,
        &owner_signer,
        &node_key_id,
        &scopes,
    )
    .await
    .expect("emit owner-binding delegates_to(user -> node, infra:*)");
}

/// The owner user's deterministic Ed25519 / ML-DSA-65 seeds (distinct from the
/// node steward's `[0xA1;32]`/`[0xA2;32]`).
const OWNER_ED_SEED: [u8; 32] = [0xF1; 32];
const OWNER_PQC_SEED: [u8; 32] = [0xF2; 32];

/// The owner user's `LocalSigner` (hybrid) — matches the pubkeys [`bind_owner`]
/// registers; signs the owner-binding (attester == signer for the v9.0.0 gate).
fn owner_user_signer() -> LocalSigner {
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&OWNER_PQC_SEED, format!("{OWNER_USER_KEY_ID}-pqc"))
            .expect("owner ML-DSA-65 seed"),
    );
    LocalSigner::from_parts(
        SigningKey::from_bytes(&OWNER_ED_SEED),
        OWNER_USER_KEY_ID.to_string(),
        Some(pqc),
        Some(format!("{OWNER_USER_KEY_ID}-pqc")),
    )
}

/// Build THIS node's own self-signed `SignedKeyRecord` JSON exactly as
/// `compose::self_key_record_json` does (so the GET served value matches).
///
/// Through verify's single-source `produce_self_key_record` — the SAME producer
/// `compose::build_self_key_record` rides — over an identity minted from the node's
/// own seeds, so key_id and both pubkeys are this engine's. The hand-rolled
/// `{"key_id": …}` envelope this used to build was a stale copy of a shape production
/// left behind: it named neither the identity type nor either pubkey, so the served
/// record no longer registered anywhere (CIRISPersist#659), which is precisely what
/// the round-trip test below asks.
async fn self_key_record_json(engine: &Engine) -> String {
    use ciris_crypto::{Ed25519Signer, MlDsa65Signer};
    let key_id = node_a_key_id(engine).await;
    let identity = HybridSigningIdentity::new(
        key_id,
        Ed25519Signer::from_seed(&NODE_ED_SEED).expect("node ed25519 signer"),
        MlDsa65Signer::from_seed(&NODE_PQC_SEED).expect("node ml-dsa-65 signer"),
    );
    let record = produce_self_key_record(
        &identity,
        identity_type::STEWARD,
        &chrono::Utc::now().to_rfc3339(),
        None,
        &[],
    )
    .await
    .expect("produce this node's self-signed key record");
    serde_json::to_string(&record).expect("serialize self key record")
}

/// A synthetic PEER's self-signed `SignedKeyRecord` (proof-of-possession) — the
/// JSON the owner POSTs. The peer signs the registration envelope with its OWN
/// hybrid keys (`scrub_key_id == key_id`), over `ceg_produce_canonicalize`, PQC
/// bound over `canonical || ed_sig` (what `verify_hybrid` checks). Mirrors
/// `tests/peer_replication.rs::NodeB`.
async fn peer_signed_key_record() -> SignedKeyRecord {
    let ed = SigningKey::from_bytes(&PEER_ED_SEED);
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0xB1; 32], format!("{PEER_ALIAS}-pqc"))
        .expect("peer ML-DSA-65 seed");
    let peer_key_id = peer_key_id();

    let now = chrono::Utc::now();
    let ed_pub = BASE64.encode(ed.verifying_key().to_bytes());
    let pqc_pub = BASE64.encode(mldsa.public_key().await.expect("ml-dsa pk"));
    // The peer's registration envelope must BIND ITS SUBJECT — key_id,
    // identity_type and both pubkeys — or the signature over it stands for any
    // record it is pasted onto, and this node's admission gate refuses it
    // (CIRISPersist#659). Bound by persist's OWN binder, the one
    // `attest::register_key` calls; the door itself is not usable here because
    // this is the record a REMOTE peer produces and the owner POSTs.
    let mut envelope = serde_json::json!({ "key_id": peer_key_id });
    ciris_persist::federation::admission::bind_subject_into_envelope(
        &mut envelope,
        &peer_key_id,
        identity_type::WITNESS,
        &ed_pub,
        Some(&pqc_pub),
        None,
    )
    .expect("bind the subject into the peer's registration envelope (#659)");
    let canonical = ceg_produce_canonicalize(&envelope).expect("canonicalize peer registration");
    let original_content_hash = hex::encode(Sha256::digest(&canonical));

    let ed_sig = ed.sign(&canonical).to_bytes();
    let mut bound = Vec::with_capacity(canonical.len() + ed_sig.len());
    bound.extend_from_slice(&canonical);
    bound.extend_from_slice(&ed_sig);
    let pqc_sig = mldsa.sign(&bound).await.expect("ml-dsa sign peer reg");

    let record = KeyRecord {
        key_id: peer_key_id.clone(),
        pubkey_ed25519_base64: ed_pub,
        pubkey_ml_dsa_65_base64: Some(pqc_pub),
        algorithm: algorithm::HYBRID.into(),
        identity_type: identity_type::WITNESS.into(),
        identity_ref: peer_key_id.clone(),
        valid_from: now,
        valid_until: None,
        registration_envelope: envelope,
        original_content_hash,
        scrub_signature_classical: BASE64.encode(ed_sig),
        scrub_signature_pqc: Some(BASE64.encode(&pqc_sig)),
        scrub_key_id: peer_key_id,
        scrub_timestamp: now,
        pqc_completed_at: Some(now),
        persist_row_hash: String::new(),
        capability_roles: Vec::new(),
        attestation_evidence: None,
        consent_role: None,
        additional_scrubs: Vec::new(),
    };
    SignedKeyRecord { record }
}

/// Mint an active `wa_cert` of the given role + return a bound session bearer
/// token (`sess:<wa_id>:<rand>` — the exact shape `resolve_bearer` parses).
async fn mint_session(engine: &Engine, wa_id: &str, role: WaRole) -> String {
    let now = chrono::Utc::now();
    let cert = WaCert {
        wa_id: wa_id.to_string(),
        name: wa_id.to_string(),
        role,
        // Session rows require a non-empty pubkey; a placeholder is fine — the
        // session bridge only checks `wa_id` + `active`.
        pubkey: BASE64.encode([0u8; 32]),
        jwt_kid: format!("kid-{wa_id}"),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: None,
        oauth_external_id: None,
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        parent_wa_id: None,
        parent_signature: None,
        scopes: serde_json::json!([]),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Session,
        created: now,
        last_login: None,
        active: true,
    };
    store::upsert(engine, cert).await.expect("mint wa_cert");
    ciris_server::auth::session::test_support_issue_session_token(wa_id)
}

/// Serve the federation-admin router on an ephemeral port; return its base URL +
/// the JoinHandle (dropped at test end).
async fn serve(
    engine: Arc<Engine>,
    self_key_record_json: String,
) -> (String, tokio::task::JoinHandle<()>) {
    let node_key_id = node_a_key_id(&engine).await;
    let app = federation_admin::router(engine, node_key_id, self_key_record_json, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn owner_peering_admits_peer_and_authors_directed_consent() {
    let engine = node().await;
    register_self(&engine).await;
    // Serve-only floor (CC 3.2 / CC 1.13.5): peering requires a responsible party
    // bound to the node — establish the owner-binding first.
    bind_owner(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    let peer_record = peer_signed_key_record().await;
    // Caller-supplied prefixes deliberately UNSORTED + with a duplicate + an empty
    // entry, to prove the handler normalizes (sorts / dedupes / drops empty).
    let body = serde_json::json!({
        "peer_key_id": peer_key_id(),
        "peer_key_record": peer_record,
        "attestation_prefixes": ["health:", "capacity:", "capacity:", "  "],
    });

    let resp = client
        .post(format!("{base}/v1/federation/peering"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("POST peering");
    assert_eq!(resp.status(), 200, "owner peering must succeed");
    let json: serde_json::Value = resp.json().await.expect("peering response json");
    assert_eq!(json["peer_key_id"], peer_key_id());
    assert_eq!(json["freshly_emitted"], true);
    assert!(
        json["grant_attestation_id"].as_str().is_some(),
        "response carries the grant attestation_id"
    );
    assert!(
        json["grant_content_hash"].as_str().is_some(),
        "response carries the grant content_hash"
    );
    assert_eq!(
        json["attestation_prefixes"],
        serde_json::json!(["capacity:", "health:"]),
        "prefixes echoed sorted + deduped + empty-dropped"
    );

    // ── The peer key is ADMITTED into this node's federation directory ────────
    let peer_key = engine
        .federation_directory()
        .lookup_public_key(&peer_key_id())
        .await
        .expect("lookup peer key")
        .expect("peer key present after peering");
    assert_eq!(peer_key.identity_type, identity_type::WITNESS);

    // ── This node authored a directed consent:replication:v1 grant at the peer ─
    let by_node = engine
        .federation_directory()
        .attestations_by_all(&node_a_key_id(&engine).await)
        .await
        .expect("list attestations by node");
    let grant = by_node
        .iter()
        .find(|a| {
            a.attestation_envelope
                .get("dimension")
                .and_then(|d| d.as_str())
                == Some(CONSENT_DIMENSION)
        })
        .expect("node must have a consent:replication:v1 grant");
    assert_eq!(grant.attestation_type, attestation_type::SCORES);
    assert_eq!(grant.attesting_key_id, node_a_key_id(&engine).await);
    assert_eq!(grant.subject_key_ids, vec![peer_key_id()]);
    let prefixes: Vec<String> = grant.attestation_envelope["payload"]["attestation_prefixes"]
        .as_array()
        .expect("prefixes array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        prefixes,
        vec!["capacity:".to_string(), "health:".to_string()],
        "the grant carries the caller-supplied prefixes, sorted + deduped"
    );

    // ── Idempotent re-POST: no fresh grant, same attestation_id ───────────────
    let resp2 = client
        .post(format!("{base}/v1/federation/peering"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("second POST peering");
    assert_eq!(resp2.status(), 200);
    let json2: serde_json::Value = resp2.json().await.expect("second peering json");
    assert_eq!(
        json2["freshly_emitted"], false,
        "re-POST is an idempotent no-op"
    );
    assert_eq!(
        json2["grant_attestation_id"], json["grant_attestation_id"],
        "idempotent no-op echoes the existing grant id"
    );
}

#[tokio::test]
async fn unauthorized_caller_is_rejected_and_authors_no_grant() {
    let engine = node().await;
    register_self(&engine).await;
    // Owner-bind the node so this test exercises the SESSION/ROLE gate (401/403),
    // not the serve-only-floor gate (which would 403 an unbound node regardless).
    bind_owner(&engine).await;
    let skr = self_key_record_json(&engine).await;
    // A non-owner (Observer) session + the no-session case.
    let observer = mint_session(&engine, "wa-observer", WaRole::Observer).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    let peer_record = peer_signed_key_record().await;
    let body = serde_json::json!({
        "peer_key_id": peer_key_id(),
        "peer_key_record": peer_record,
        "attestation_prefixes": ["capacity:"],
    });

    // No bearer at all → 401.
    let no_auth = client
        .post(format!("{base}/v1/federation/peering"))
        .json(&body)
        .send()
        .await
        .expect("POST peering (no auth)");
    assert_eq!(no_auth.status(), 401, "missing session ⇒ 401");

    // Insufficient role (Observer, not SYSTEM_ADMIN) → 403.
    let forbidden = client
        .post(format!("{base}/v1/federation/peering"))
        .bearer_auth(&observer)
        .json(&body)
        .send()
        .await
        .expect("POST peering (observer)");
    assert_eq!(forbidden.status(), 403, "non-owner role ⇒ 403");

    // Neither rejected call may have admitted the peer or authored a grant.
    assert!(
        engine
            .federation_directory()
            .lookup_public_key(&peer_key_id())
            .await
            .expect("lookup peer key")
            .is_none(),
        "a rejected peering must admit NO peer key"
    );
    let grants = engine
        .federation_directory()
        .attestations_by_all(&node_a_key_id(&engine).await)
        .await
        .expect("list attestations by node")
        .into_iter()
        .filter(|a| {
            a.attestation_envelope
                .get("dimension")
                .and_then(|d| d.as_str())
                == Some(CONSENT_DIMENSION)
        })
        .count();
    assert_eq!(grants, 0, "a rejected peering must author NO consent grant");
}

#[tokio::test]
async fn self_key_record_round_trips_through_register_on_a_fresh_engine() {
    let engine = node().await;
    register_self(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    // GET is unauthenticated by design (a federation key record is public).
    let resp = client
        .get(format!("{base}/v1/federation/self-key-record"))
        .send()
        .await
        .expect("GET self-key-record");
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.expect("self-key-record body");
    let record: SignedKeyRecord =
        serde_json::from_str(&text).expect("served body is a SignedKeyRecord");
    assert_eq!(record.record.key_id, node_a_key_id(&engine).await);

    // It really is an admissible self-signed key record: a FRESH peer engine
    // registers it through the fail-secure admission gate without error.
    let peer_engine = {
        let signing_key = SigningKey::from_bytes(&[0xC1; 32]);
        let pqc = Arc::new(
            MlDsa65SoftwareSigner::from_seed_bytes(&[0xC2; 32], "fresh-pqc".to_string())
                .expect("fresh ML-DSA-65 seed"),
        );
        let signer = Arc::new(LocalSigner::from_parts(
            signing_key,
            "fresh-peer".to_string(),
            Some(pqc),
            Some("fresh-pqc".to_string()),
        ));
        Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("fresh Engine")
    };
    peer_engine
        .register_federation_key(record)
        .await
        .expect("served self-key-record must register on a fresh engine (admissible)");
    assert!(
        peer_engine
            .federation_directory()
            .lookup_public_key(&node_a_key_id(&engine).await)
            .await
            .expect("lookup")
            .is_some(),
        "the round-tripped record is admitted on the fresh engine"
    );
}

/// Serve-only floor (CC 3.2 / CC 1.13.5): an UNOWNED node (no responsible-party
/// owner-binding) REFUSES federation peering — even from a SYSTEM_ADMIN session.
/// The node has no accountable party to root the cross-node authority in, so it
/// may only serve cleartext from the canonical root.
/// Sharing traces has one door (steward 2026-11-04: two consents): an owner who
/// has not chosen it cannot have `trace:` named for them by a peering or consent
/// call, supplied or defaulted. The name comes out and the rest of the grant stands,
/// because the wizard sends this a moment before the capture consent, and refusing
/// it failed every yes.
#[tokio::test]
async fn naming_trace_without_the_traces_consent_leaves_it_out() {
    let engine = node().await;
    register_self(&engine).await;
    bind_owner(&engine).await;
    admit_peer(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();
    for (route, body) in [
        (
            "peering",
            serde_json::json!({
                "peer_key_id": peer_key_id(),
                "peer_key_record": peer_signed_key_record().await,
                "attestation_prefixes": ["trace:", "capacity:"],
            }),
        ),
        (
            "consent",
            serde_json::json!({
                "peer_key_id": peer_key_id(),
                "attestation_prefixes": ["trace:", "capacity:"],
            }),
        ),
    ] {
        let resp = client
            .post(format!("{base}/v1/federation/{route}"))
            .bearer_auth(&owner)
            .json(&body)
            .send()
            .await
            .expect("POST");
        assert!(resp.status().is_success(), "{route}: {}", resp.status());
    }
    // What the routes do to the request. Their responses can't show it here: the
    // fixture's peer already holds a grant, and that row is what they answer with.
    let node = engine.local_derived_key_id().await.expect("node key");
    let mut prefixes = vec!["trace:".to_owned(), "capacity:".to_owned()];
    ciris_server::peer::drop_unchosen_traces(&engine, &node, &mut prefixes).await;
    assert_eq!(prefixes, ["capacity:"]);
}

/// Turning traces off takes `trace:` off a live grant and leaves the rest; a
/// second pass, as a healing cycle would be, finds nothing to do and adds nothing.
#[tokio::test]
async fn turning_traces_off_narrows_the_grant_and_stays_off() {
    let engine = node().await;
    register_self(&engine).await;
    bind_owner(&engine).await;
    admit_peer(&engine).await;
    let me = engine.local_derived_key_id().await.expect("derive");
    ciris_server::peer::emit_replication_consent(
        &engine,
        &me,
        &peer_key_id(),
        &["trace:", "ownership:"],
    )
    .await
    .expect("a grant carrying traces");
    let changed = ciris_server::peer::drop_traces_from_grants(&engine, &me, &peer_key_id())
        .await
        .expect("narrow");
    assert!(changed >= 1, "the grant carried trace:");
    let grants = ciris_server::peer::live_consent_grants_for_machine(&engine, &me)
        .await
        .expect("read");
    let peer = peer_key_id();
    let grant = grants
        .iter()
        .find(|g| g.subject_key_ids.contains(&peer))
        .expect("the grant is still live");
    let live = ciris_server::peer::grant_receipt(grant)["consent_prefixes"].clone();
    assert_eq!(live, serde_json::json!(["ownership:"]));
    let again = ciris_server::peer::drop_traces_from_grants(&engine, &me, &peer_key_id())
        .await
        .expect("again");
    assert_eq!(again, 0, "nothing re-added it");
}

#[tokio::test]
async fn unowned_node_refuses_peering_even_for_system_admin() {
    let engine = node().await;
    register_self(&engine).await;
    // Deliberately DO NOT bind_owner — the node is owner-unbound.
    assert!(
        ciris_server::auth::ownership::is_steward_bound(&engine, &node_a_key_id(&engine).await)
            .await
            .is_none(),
        "precondition: node is owner-unbound"
    );
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    let peer_record = peer_signed_key_record().await;
    let body = serde_json::json!({
        "peer_key_id": peer_key_id(),
        "peer_key_record": peer_record,
        "attestation_prefixes": ["capacity:"],
    });

    let resp = client
        .post(format!("{base}/v1/federation/peering"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("POST peering (unowned)");
    assert_eq!(
        resp.status(),
        403,
        "an unowned node must refuse peering (serve-only floor) even for SYSTEM_ADMIN"
    );

    // No peer admitted, no grant authored.
    assert!(
        engine
            .federation_directory()
            .lookup_public_key(&peer_key_id())
            .await
            .expect("lookup peer")
            .is_none(),
        "a floor-refused peering must admit NO peer key"
    );

    // Now bind an owner and re-POST: it succeeds (the floor lifts).
    bind_owner(&engine).await;
    assert!(
        ciris_server::auth::ownership::is_steward_bound(&engine, &node_a_key_id(&engine).await)
            .await
            .is_some(),
        "node is owner-bound after bind_owner"
    );
    let resp2 = client
        .post(format!("{base}/v1/federation/peering"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("POST peering (owned)");
    assert_eq!(
        resp2.status(),
        200,
        "once a responsible party is bound, peering succeeds"
    );
}

/// `POST /v1/federation/adopt-scrubbed` (CIRISServer#150) — the seed producer's
/// REMOTE leg. An accord-holder (A1)-scrubbed record, produced off-node (on the
/// operator's crypto-ops machine), is delivered here and adopted onto an existing
/// self-signed row so it ROOTS at the seeded anchor. Owner-gated; idempotent.
#[tokio::test]
async fn adopt_scrubbed_upgrades_a_self_signed_row_and_roots() {
    let engine = node().await;
    register_self(&engine).await;
    bind_owner(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let observer = mint_session(&engine, "wa-observer", WaRole::Observer).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().to_rfc3339();

    // Seed the A1 accord anchor (persist v12.0.2 first-boot-seeds this in prod).
    let a1 = generate("humanity-accord-a1-test");
    let anchor = produce_self_key_record(&a1, "steward,accord_holder", &now, None, &[])
        .await
        .expect("A1 anchor");
    let a1_ed: [u8; 32] = BASE64
        .decode(&anchor.record.pubkey_ed25519_base64)
        .expect("a1 ed b64")
        .try_into()
        .expect("32-byte a1 ed");
    engine
        .register_federation_key({
            let mut r = to_persist(&anchor);
            r.record.attestation_evidence = Some(accord_test_evidence());
            r
        })
        .await
        .expect("seed A1 anchor");

    // A target node's boot-time SELF-signed own row (the row to be upgraded).
    let target = generate("adopt-target-test");
    let target_id = target.key_id().to_string();
    let t_self = produce_self_key_record(&target, "node", &now, None, &[])
        .await
        .expect("target self record");
    let t_ed = t_self.record.pubkey_ed25519_base64.clone();
    let t_mldsa = t_self
        .record
        .pubkey_ml_dsa_65_base64
        .clone()
        .expect("target ml_dsa");
    engine
        .register_federation_key(to_persist(&t_self))
        .await
        .expect("register target self-signed row");

    // A1 scrub-signs the target (produced off-node in the real flow).
    let scrubbed = produce_scrubbed_key_record(
        &a1,
        ScrubTarget {
            key_id: target_id.clone(),
            pubkey_ed25519_base64: t_ed.clone(),
            pubkey_ml_dsa_65_base64: t_mldsa,
            identity_type: "node".to_string(),
            roles: Vec::new(),
        },
        &now,
        None,
        &[],
    )
    .await
    .expect("A1 scrub-signs target");
    let body = serde_json::json!({ "record": scrubbed });

    let backend = engine.sqlite_backend().expect("sqlite backend");
    let anchor_set = [a1_ed];
    // Precondition: the self-signed row does NOT root.
    assert!(
        !matches!(
            root_binding_anchored(backend.as_ref(), &target_id, &t_ed, &anchor_set).await,
            RootingVerdict::Confirmed { .. }
        ),
        "precondition: self-signed row must not root"
    );

    // No bearer → 401.
    let no_auth = client
        .post(format!("{base}/v1/federation/adopt-scrubbed"))
        .json(&body)
        .send()
        .await
        .expect("POST adopt-scrubbed (no auth)");
    assert_eq!(no_auth.status(), 401, "missing session ⇒ 401");

    // Non-owner (Observer) → 403.
    let forbidden = client
        .post(format!("{base}/v1/federation/adopt-scrubbed"))
        .bearer_auth(&observer)
        .json(&body)
        .send()
        .await
        .expect("POST adopt-scrubbed (observer)");
    assert_eq!(forbidden.status(), 403, "non-owner role ⇒ 403");

    // Owner → 200 upgraded.
    let ok = client
        .post(format!("{base}/v1/federation/adopt-scrubbed"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("POST adopt-scrubbed (owner)");
    assert_eq!(ok.status(), 200, "owner adopt must succeed");
    let j: serde_json::Value = ok.json().await.expect("adopt response json");
    assert_eq!(j["key_id"], target_id);
    assert_eq!(j["outcome"], "upgraded", "first adopt upgrades the row");

    // The target row now ROOTS at the accord anchor.
    assert!(
        matches!(
            root_binding_anchored(backend.as_ref(), &target_id, &t_ed, &anchor_set).await,
            RootingVerdict::Confirmed { .. }
        ),
        "after adopt-scrubbed the row must ROOT at the anchor"
    );

    // Idempotent: re-POST ⇒ already_adopted.
    let again = client
        .post(format!("{base}/v1/federation/adopt-scrubbed"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("POST adopt-scrubbed (re-apply)");
    assert_eq!(again.status(), 200);
    let j2: serde_json::Value = again.json().await.expect("re-adopt json");
    assert_eq!(
        j2["outcome"], "already_adopted",
        "second adopt is idempotent"
    );
}

/// CIRISPersist#443/v17 made accord-holder `attestation_evidence` MANDATORY at
/// registration (was lenient in v16). Production A1 holders ARE FIPS YubiKeys
/// and carry a real chain (`accord_provision.rs`); this software fixture supplies
/// the minimal STRUCTURALLY-valid `{platform_attestation, nonce_captured_at}` the
/// persist gate checks for presence — the real chain validation is the CONSUMER's
/// job (CC 4.2.2.1, `src/hardware_attestation.rs`), not this admission gate.
fn accord_test_evidence() -> serde_json::Value {
    serde_json::json!({
        "platform_attestation": {
            "ExternalSecureElement": {
                "hardware_class": "YubiKey_5_FIPS",
                "attestation_cert_der": [1u8, 2, 3],
                "attestation_chain_der": [[4u8, 5, 6]],
                "firmware": "5.7.4",
                "serial": 12_345_678u64,
                "fips_certified": true,
                "touch_always": true,
            }
        },
        "nonce_captured_at": chrono::Utc::now().to_rfc3339(),
    })
}

// ─── POST /v1/federation/consent — the explicit, owner-authored consent act ───
//
// Consent is ALWAYS an owner-authored CEG claim (the boot path authors NONE —
// see federation_delivery::prime_canonicals). This route is what the agent's
// setup wizard calls (post owner-claim) when the owner opts into sharing. Unlike
// peering it does NOT register a key: the peer must already be admitted.

/// Admit [`peer_key_id`] directly (its self-signed PoP record) so the consent
/// route — which authors consent but never registers keys — has a peer to
/// consent to. In production the canonical is admitted via the baked seed.
async fn admit_peer(engine: &Engine) {
    engine
        .register_federation_key(peer_signed_key_record().await)
        .await
        .expect("admit peer key via admission gate");
}

#[tokio::test]
async fn owner_consent_authors_directed_grant_at_admitted_peer() {
    let engine = node().await;
    register_self(&engine).await;
    bind_owner(&engine).await;
    admit_peer(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    // Explicit scope, deliberately UNSORTED + duplicate + empty entry — proves the
    // handler normalizes (sorts / dedupes / drops empty), like peering.
    let body = serde_json::json!({
        "peer_key_id": peer_key_id(),
        "attestation_prefixes": ["health:", "capacity:", "capacity:", "  "],
    });
    let resp = client
        .post(format!("{base}/v1/federation/consent"))
        .bearer_auth(&owner)
        .json(&body)
        .send()
        .await
        .expect("POST consent");
    assert_eq!(
        resp.status(),
        200,
        "owner consent to an admitted peer must succeed"
    );
    let json: serde_json::Value = resp.json().await.expect("consent response json");
    assert_eq!(json["consented"], true);
    assert_eq!(json["peer_key_id"], peer_key_id());
    assert_eq!(json["freshly_emitted"], true);
    assert_eq!(
        json["attestation_prefixes"],
        serde_json::json!(["capacity:", "health:"]),
        "explicit scope echoed sorted + deduped + empty-dropped"
    );

    // The node authored a directed consent:replication:v1 grant AT the peer.
    let by_node = engine
        .federation_directory()
        .attestations_by_all(&node_a_key_id(&engine).await)
        .await
        .expect("list attestations by node");
    let grant = by_node
        .iter()
        .find(|a| {
            a.attestation_envelope
                .get("dimension")
                .and_then(|d| d.as_str())
                == Some(CONSENT_DIMENSION)
        })
        .expect("node authored a consent:replication:v1 grant");
    assert_eq!(grant.attestation_type, attestation_type::SCORES);
    assert!(
        grant.subject_key_ids.iter().any(|s| *s == peer_key_id()),
        "the grant is directed at the peer"
    );
}

#[tokio::test]
async fn consent_with_empty_scope_is_refused() {
    // Consent is always explicit about WHAT it covers — an empty scope is a 400,
    // never a silent default.
    let engine = node().await;
    register_self(&engine).await;
    bind_owner(&engine).await;
    admit_peer(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/v1/federation/consent"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "peer_key_id": peer_key_id(), "attestation_prefixes": [] }))
        .send()
        .await
        .expect("POST consent");
    assert_eq!(
        resp.status(),
        400,
        "consent must name an explicit scope — empty is refused"
    );
}

#[tokio::test]
async fn consent_to_unadmitted_peer_is_refused() {
    // This route authors consent, it does not register keys — an unknown peer is
    // fail-closed (register via peering first).
    let engine = node().await;
    register_self(&engine).await;
    bind_owner(&engine).await;
    // NOTE: peer deliberately NOT admitted.
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/v1/federation/consent"))
        .bearer_auth(&owner)
        .json(
            &serde_json::json!({ "peer_key_id": peer_key_id(), "attestation_prefixes": ["capacity:"] }),
        )
        .send()
        .await
        .expect("POST consent");
    assert_eq!(
        resp.status(),
        400,
        "consent to an unadmitted peer is refused (register it first)"
    );
}

#[tokio::test]
async fn consent_on_unowned_node_is_refused() {
    // The route requires a live owner-binding — so the wizard can only author
    // consent AFTER the owner claim (setup/root). Pre-claim it is a 403.
    let engine = node().await;
    register_self(&engine).await;
    // NO bind_owner — the node has no responsible party yet.
    admit_peer(&engine).await;
    let skr = self_key_record_json(&engine).await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine), skr).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/v1/federation/consent"))
        .bearer_auth(&owner)
        .json(
            &serde_json::json!({ "peer_key_id": peer_key_id(), "attestation_prefixes": ["capacity:"] }),
        )
        .send()
        .await
        .expect("POST consent");
    assert_eq!(
        resp.status(),
        403,
        "an unowned node authors no cross-node consent — claim ownership first"
    );
}
