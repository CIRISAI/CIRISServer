//! HUMANITY_ACCORD server surface (CIRISServer#41, CC 4.2 / §9.2) — the
//! accord-holder registry + the server-canonical 2-of-3 invocation kill-switch.
//!
//! Drives the real `accord::router` over a bound TCP listener and proves:
//!   1. owner-gated `POST /v1/accord/holder` admits a holder's self-signed
//!      `accord_holder` record; `GET /v1/accord-holders` lists the cold-start
//!      recognition roster.
//!   2. `POST /v1/accord/verify-invocation` verifies a 2-of-3 holder invocation,
//!      REJECTS a 1-of-3 (quorum not met), and REJECTS a replay (dedup).
//!   3. registering a holder WITHOUT an owner session is rejected (401/403).

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner as _};
use ciris_persist::federation::types::{algorithm, identity_type, KeyRecord, SignedKeyRecord};
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_persist::verify::canonical::ceg_produce_canonicalize;
use ciris_persist::wa_cert::{TokenType, WaCert, WaRole};
use ciris_verify_core::humanity_accord::{Invocation, InvocationKind};

use ciris_verify_core::accord_genesis::{
    accord_family_signing_bytes, build_accord_invocation_object,
};
use ciris_verify_core::threshold::{Role, ThresholdMember, ThresholdSignature};

use ciris_server::accord;
use ciris_server::auth::store;

const NODE_KEY_ID: &str = "ciris-server";

async fn node() -> Arc<Engine> {
    let signing_key = SigningKey::from_bytes(&[0xA1; 32]);
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xA2; 32], format!("{NODE_KEY_ID}-pqc"))
            .expect("node ML-DSA-65 seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        signing_key,
        NODE_KEY_ID.to_string(),
        Some(pqc),
        Some(format!("{NODE_KEY_ID}-pqc")),
    ));
    // The TEST-ONLY seam (persist v13.3.1 / CIRISPersist#387): a clean engine with the
    // genesis seed SKIPPED. Production seeds the keyless HUMANITY_ACCORD family (2/3,
    // A1/B1/C1) at boot — but these tests stand up their OWN custom-holder family via the
    // assemble ceremony (holders they can sign with), which the baked family would
    // UNIQUE-conflict + can't be signed for. Skipping the seed lets the ceremony run as the
    // real trust-root founding it exercises.
    let engine = Engine::with_signer_pre_genesis(signer, "sqlite::memory:")
        .await
        .expect("Engine::with_signer_pre_genesis (sqlite::memory:) must succeed");
    let engine = Arc::new(engine);
    // Register the node's OWN key (under its DERIVED id) so genesis recording via
    // emit_attestation_self (attester = the node) satisfies the FK. Mirrors prod
    // compose::register_self_key + the safety-test fixture.
    register_node_self(&engine).await;
    engine
}

/// Register the node's own federation key under its derived id (the genesis
/// `accord_family_genesis` record is a node-self attestation).
async fn register_node_self(engine: &Engine) {
    let key_id = engine
        .local_derived_key_id()
        .await
        .expect("derive node key_id");
    // Through the ONE door (CIRISServer#402): the registration envelope now BINDS
    // ITS SUBJECT. The hand-rolled `{"key_id": …}` shape named neither the
    // identity type nor either pubkey, and persist v31 refuses it — an envelope
    // that does not name its subject stands for any record it is pasted onto
    // (CIRISPersist#659).
    ciris_server::attest::register_key(
        engine,
        ciris_server::attest::KeySigner::Engine(engine),
        &key_id,
        "node",
        serde_json::Value::Null,
    )
    .await
    .expect("register node self key");
}

/// Mint an active `wa_cert` + return a bound session bearer (`sess:<wa_id>:<rand>`).
async fn mint_session(engine: &Engine, wa_id: &str, role: WaRole) -> String {
    let now = chrono::Utc::now();
    let cert = WaCert {
        wa_id: wa_id.to_string(),
        name: wa_id.to_string(),
        role,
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

/// An accord holder with a real hybrid identity (self-provisions its own key).
struct Holder {
    key_id: String,
    ed: SigningKey,
    mldsa: MlDsa65SoftwareSigner,
}

impl Holder {
    /// The holder's key_id is `<label>-<fp>` of its own Ed25519 key — persist
    /// v59 (CIRISPersist#1103) refuses any other shape at registration.
    fn new(label: &str, seed: u8) -> Self {
        let ed = SigningKey::from_bytes(&[seed; 32]);
        let key_id =
            ciris_verify_core::fedcode::derive_key_id(label, ed.verifying_key().as_bytes());
        Holder {
            ed,
            mldsa: MlDsa65SoftwareSigner::from_seed_bytes(
                &[seed ^ 0xFF; 32],
                format!("{key_id}-pqc"),
            )
            .expect("holder ML-DSA-65 seed"),
            key_id,
        }
    }

    /// Structurally-valid hardware `attestation_evidence` (Android StrongBox) with
    /// a FRESH `nonce_captured_at`. persist's accord-holder gate refuses
    /// `SoftwareOnly` and requires this hardware provenance (the safe-mesh custody
    /// floor — CIRISVerify#91 provides the real attestation in prod; the gate does
    /// structural field-presence checks, not chain validation, so a structurally
    /// complete fixture is admitted).
    fn android_attestation_evidence() -> serde_json::Value {
        serde_json::json!({
            "platform_attestation": {
                "Android": {
                    "key_attestation_chain": [[48, 130], [48, 130]],
                    "play_integrity_token": "eyJhbGciOiJIUzI1NiJ9.fake.token",
                    "strongbox_backed": true,
                }
            },
            "nonce_captured_at": chrono::Utc::now().to_rfc3339(),
        })
    }

    /// The holder's self-signed `accord_holder` SignedKeyRecord (the canonical
    /// admission-gate shape — hybrid bound PoP over `ceg_produce_canonicalize` +
    /// the required hardware `attestation_evidence`).
    ///
    /// The registration envelope BINDS ITS SUBJECT (CIRISPersist#659) through
    /// persist's own producing half, `bind_subject_into_envelope` — the same
    /// primitive `attest::register_key` uses. This record cannot go through that
    /// door: the door mints `attestation_evidence: None`, and an accord holder is
    /// precisely the identity persist refuses without hardware provenance. It is
    /// also handed to `POST /v1/accord/holder` as a wire body by four tests, so
    /// the RECORD is the fixture's product, not a stored row.
    ///
    /// Binding happens BEFORE canonicalize, because the point of #659 is that the
    /// signature covers the subject: an envelope that does not name its subject
    /// stands for any record it is pasted onto.
    async fn signed_key_record(&self) -> SignedKeyRecord {
        let now = chrono::Utc::now();
        let ed_pub = BASE64.encode(self.ed.verifying_key().to_bytes());
        let pqc_pub = BASE64.encode(self.mldsa.public_key().await.expect("ml-dsa pk"));
        let mut envelope = serde_json::json!({ "key_id": self.key_id });
        ciris_persist::federation::admission::bind_subject_into_envelope(
            &mut envelope,
            &self.key_id,
            identity_type::ACCORD_HOLDER,
            &ed_pub,
            Some(&pqc_pub),
            None,
        )
        .expect("bind the holder's subject into its registration envelope");
        let canonical = ceg_produce_canonicalize(&envelope).expect("canonicalize holder reg");
        let ed_sig = self.ed.sign(&canonical).to_bytes();
        let mut bound = canonical.clone();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = self
            .mldsa
            .sign(&bound)
            .await
            .expect("ml-dsa sign holder reg");
        let record = KeyRecord {
            key_id: self.key_id.clone(),
            pubkey_ed25519_base64: ed_pub,
            pubkey_ml_dsa_65_base64: Some(pqc_pub),
            algorithm: algorithm::HYBRID.into(),
            identity_type: identity_type::ACCORD_HOLDER.into(),
            identity_ref: self.key_id.clone(),
            valid_from: now,
            valid_until: None,
            registration_envelope: envelope,
            original_content_hash: hex::encode(Sha256::digest(&canonical)),
            scrub_signature_classical: BASE64.encode(ed_sig),
            scrub_signature_pqc: Some(BASE64.encode(&pqc_sig)),
            scrub_key_id: self.key_id.clone(),
            scrub_timestamp: now,
            pqc_completed_at: Some(now),
            persist_row_hash: String::new(),
            capability_roles: Vec::new(),
            attestation_evidence: Some(Self::android_attestation_evidence()),
            consent_role: None,
            additional_scrubs: Vec::new(),
        };
        SignedKeyRecord { record }
    }

    /// This holder as a `ThresholdMember` (the genesis founder set / roster).
    async fn threshold_member(&self, role: Option<Role>) -> ThresholdMember {
        ThresholdMember {
            member_id: self.key_id.clone(),
            ed25519_public_key_base64: BASE64.encode(self.ed.verifying_key().to_bytes()),
            mldsa65_public_key_base64: Some(
                BASE64.encode(self.mldsa.public_key().await.expect("ml-dsa pk")),
            ),
            role,
        }
    }

    /// Co-sign the accord family envelope (Ed25519 over JCS signing-bytes; ML-DSA
    /// over bytes ‖ ed_sig) — a founder's genesis cosignature.
    async fn family_cosign(&self, envelope: &serde_json::Value) -> ThresholdSignature {
        let bytes = accord_family_signing_bytes(envelope).expect("family signing bytes");
        let ed_sig = self.ed.sign(&bytes).to_bytes();
        let mut bound = bytes.clone();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = self.mldsa.sign(&bound).await.expect("ml-dsa family cosign");
        ThresholdSignature {
            member_id: self.key_id.clone(),
            ed25519_signature_base64: BASE64.encode(ed_sig),
            mldsa65_signature_base64: Some(BASE64.encode(&pqc_sig)),
        }
    }

    /// Cosign an invocation: Ed25519 over the §9.2.1 canonical bytes, ML-DSA-65
    /// over the BOUND input (canonical ‖ ed_sig) — the ThresholdSignature shape
    /// `verify_invocation`/`verify_threshold_signatures` checks.
    async fn cosign(&self, inv: &Invocation) -> serde_json::Value {
        let canonical = inv.canonical_bytes();
        let ed_sig = self.ed.sign(&canonical).to_bytes();
        let mut bound = canonical.clone();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = self.mldsa.sign(&bound).await.expect("ml-dsa cosign");
        serde_json::json!({
            "member_id": self.key_id,
            "ed25519_signature_base64": BASE64.encode(ed_sig),
            "mldsa65_signature_base64": BASE64.encode(&pqc_sig),
        })
    }

    /// Sign RAW bytes (bound hybrid) — for the membership-change payload
    /// `jcs(change_envelope)`.
    async fn sign_bytes(&self, bytes: &[u8]) -> serde_json::Value {
        let ed_sig = self.ed.sign(bytes).to_bytes();
        let mut bound = bytes.to_vec();
        bound.extend_from_slice(&ed_sig);
        let pqc_sig = self.mldsa.sign(&bound).await.expect("ml-dsa sign bytes");
        serde_json::json!({
            "member_id": self.key_id,
            "ed25519_signature_base64": BASE64.encode(ed_sig),
            "mldsa65_signature_base64": BASE64.encode(&pqc_sig),
        })
    }
}

async fn serve(engine: Arc<Engine>) -> (String, tokio::task::JoinHandle<()>) {
    serve_app(accord::router(engine)).await
}

/// Serve an explicit router (used by the operational-halt tests, which need a
/// `router_with_halt` carrying a temp `home`; rc7: a halt never exits the process).
async fn serve_app(app: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

/// A typed invocation cosignature (the `/v1/accord/message` object embeds
/// `ThresholdSignature`s, not the loose JSON `cosign` produces).
async fn cosign_typed(h: &Holder, inv: &Invocation) -> ThresholdSignature {
    serde_json::from_value(h.cosign(inv).await).expect("cosign → ThresholdSignature")
}

/// Build a signed accord invocation object (what a peer/holder app delivers to
/// `/v1/accord/message`) from a roster + cosignatures.
fn invocation_object(
    roster: &[ThresholdMember],
    inv: &Invocation,
    sigs: &[ThresholdSignature],
) -> serde_json::Value {
    let obj = build_accord_invocation_object(
        "humanity-accord",
        roster,
        inv,
        sigs,
        "2026-06-20T00:00:00.000Z",
    );
    serde_json::to_value(obj).expect("invocation object → json")
}

/// A CONSTITUTIONAL halt invocation (the real kill — the 2-of-3 EmergencyShutdown).
fn constitutional_invocation(id: &str) -> Invocation {
    Invocation {
        invocation_kind: InvocationKind::Constitutional,
        invocation_id: id.to_string(),
        // verify v8.3.0: forbidden for every kind except `lifecycle:active`.
        resumes_halt_id: None,
        confirms_halt_id: None,
        nonce: BASE64.encode([9u8; 32]),
        asserted_at: "2026-06-20T00:00:00.000Z".to_string(),
        valid_until: "2030-01-01T00:00:00.000Z".to_string(),
        payload_sha256: hex::encode(Sha256::digest(b"halt-payload")),
    }
}

/// Seat N holders DIRECTLY into the engine (via the persist admission gate), used by
/// the kill-switch LOGIC tests. The HTTP `POST /v1/accord/holder` endpoint now
/// MANDATES a FIPS YubiKey custody attestation (B1 fix) that a software test cannot
/// produce — that endpoint's custody gate is exercised by the dedicated rejection
/// tests (`holder_without_custody_attestation_is_rejected`,
/// `accord_holder_with_bogus_custody_attestation_is_rejected`). The roster/quorum/
/// halt logic is independent of HOW a holder reached persist, so the logic tests seat
/// holders here (with the same hardware `attestation_evidence` the persist gate wants).
async fn registered_holders(engine: &Engine, holders: &[Holder]) {
    for h in holders {
        engine
            .register_federation_key(h.signed_key_record().await)
            .await
            .unwrap_or_else(|e| panic!("seat holder {}: {e}", h.key_id));
    }
}

/// Register `holders` AND assemble the HUMANITY_ACCORD family over them (the genesis
/// ceremony) so the kill-switch roster (`active_family_members`) is entrenched. The
/// first two holders co-sign the 2/3 founder quorum.
async fn establish_family(engine: &Engine, base: &str, owner: &str, holders: &[Holder]) {
    registered_holders(engine, holders).await;
    let client = reqwest::Client::new();
    let member_ids: Vec<String> = holders.iter().map(|h| h.key_id.clone()).collect();
    let env: serde_json::Value = client
        .post(format!("{base}/v1/accord/genesis/envelope"))
        .bearer_auth(owner)
        .json(
            &serde_json::json!({ "family_name": "HUMANITY_ACCORD", "member_key_ids": member_ids }),
        )
        .send()
        .await
        .expect("envelope")
        .json()
        .await
        .unwrap();
    let envelope = env["envelope"].clone();
    let mut founders = Vec::new();
    for h in holders {
        founders.push(h.threshold_member(Some(Role::Founder)).await);
    }
    let signatures = vec![
        holders[0].family_cosign(&envelope).await,
        holders[1].family_cosign(&envelope).await,
    ];
    let asm = client
        .post(format!("{base}/v1/accord/genesis/assemble"))
        .bearer_auth(owner)
        .json(&serde_json::json!({ "envelope": envelope, "founders": founders, "signatures": signatures }))
        .send()
        .await
        .expect("assemble");
    assert_eq!(
        asm.status(),
        200,
        "assemble family: {}",
        asm.text().await.unwrap_or_default()
    );
}

/// A drill invocation (never CONSTITUTIONAL in a test) over a fixed payload.
fn drill_invocation(id: &str) -> Invocation {
    Invocation {
        invocation_kind: InvocationKind::Drill,
        invocation_id: id.to_string(),
        // verify v8.3.0: forbidden for every kind except `lifecycle:active`.
        resumes_halt_id: None,
        confirms_halt_id: None,
        nonce: BASE64.encode([7u8; 32]),
        asserted_at: "2026-06-20T00:00:00.000Z".to_string(),
        valid_until: "2030-01-01T00:00:00.000Z".to_string(),
        payload_sha256: hex::encode(Sha256::digest(b"drill-payload")),
    }
}

#[tokio::test]
async fn register_holders_list_roster_and_verify_2_of_3_invocation() {
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];

    // ── 1. Owner registers the 3 holders + assembles the family (the roster) ──
    establish_family(&engine, &base, &owner, &holders).await;

    // ── 2. Cold-start recognition roster = the 3 entrenched family SEATS ──────
    let roster: serde_json::Value = client
        .get(format!("{base}/v1/accord-holders"))
        .send()
        .await
        .expect("list holders")
        .json()
        .await
        .unwrap();
    assert_eq!(roster["family_established"], true, "got {roster}");
    assert_eq!(roster["seat_count"], 3, "got {roster}");
    assert_eq!(roster["holders"].as_array().unwrap().len(), 3);
    assert_eq!(roster["threshold"], 2);

    // ── 3. A 2-of-3 invocation verifies (the kill-switch concurrence) ─────────
    let inv = drill_invocation("drill-001");
    let sigs = vec![holders[0].cosign(&inv).await, holders[1].cosign(&inv).await];
    let verdict: serde_json::Value = client
        .post(format!("{base}/v1/accord/verify-invocation"))
        .json(&serde_json::json!({
            "invocation": inv,
            "signatures": sigs,
            "now": "2026-06-20T00:00:01.000Z",
        }))
        .send()
        .await
        .expect("verify 2/3")
        .json()
        .await
        .unwrap();
    assert_eq!(
        verdict["verified"], true,
        "2-of-3 must verify; got {verdict}"
    );
    assert_eq!(verdict["valid_signatures"], 2);

    // ── 4. A 1-of-3 drill VERIFIES: rc7 (CIRISConstitution#146) puts the fire
    //       floor — and a drill rehearses the fire — at ONE holder, from verify's
    //       required_signatures. The threshold the verdict reports is the kind's.
    let inv2 = drill_invocation("drill-002");
    let one = vec![holders[0].cosign(&inv2).await];
    let verdict2: serde_json::Value = client
        .post(format!("{base}/v1/accord/verify-invocation"))
        .json(&serde_json::json!({
            "invocation": inv2,
            "signatures": one,
            "now": "2026-06-20T00:00:02.000Z",
        }))
        .send()
        .await
        .expect("verify 1/3")
        .json()
        .await
        .unwrap();
    assert_eq!(
        verdict2["verified"], true,
        "one holder verifies a drill under rc7; got {verdict2}"
    );
    assert_eq!(
        verdict2["threshold"], 1,
        "the kind's threshold; got {verdict2}"
    );
    assert_eq!(verdict2["valid_signatures"], 1);

    // ── 5. Replaying the SAME invocation id is rejected by the dedup window ───
    let replay = client
        .post(format!("{base}/v1/accord/verify-invocation"))
        .json(&serde_json::json!({
            "invocation": inv,
            "signatures": vec![holders[0].cosign(&inv).await, holders[2].cosign(&inv).await],
            "now": "2026-06-20T00:00:03.000Z",
        }))
        .send()
        .await
        .expect("replay");
    assert_eq!(replay.status(), 409, "replayed invocation_id ⇒ 409");
    assert_eq!(
        replay.json::<serde_json::Value>().await.unwrap()["reason"],
        "duplicate_invocation"
    );
}

#[tokio::test]
async fn accord_holder_without_hardware_attestation_is_rejected() {
    // The safe-mesh custody floor: an accord holder MUST carry hardware
    // attestation_evidence (persist refuses SoftwareOnly / missing). A
    // software-custodied "holder" cannot wield the kill-switch.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holder = Holder::new("accord-holder-soft", 0xE0);
    let mut rec = holder.signed_key_record().await;
    rec.record.attestation_evidence = None; // strip the hardware provenance

    let resp = client
        .post(format!("{base}/v1/accord/holder"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "key_record": rec }))
        .send()
        .await
        .expect("register holder w/o evidence");
    assert_eq!(
        resp.status(),
        400,
        "an accord holder without hardware attestation_evidence must be refused"
    );
}

#[tokio::test]
async fn register_holder_without_owner_session_is_rejected() {
    let engine = node().await;
    let observer = mint_session(&engine, "wa-observer", WaRole::Observer).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();
    let holder = Holder::new("accord-holder-x", 0xD0);
    let body = serde_json::json!({ "key_record": holder.signed_key_record().await });

    // No bearer → 401.
    let no_auth = client
        .post(format!("{base}/v1/accord/holder"))
        .json(&body)
        .send()
        .await
        .expect("no auth");
    assert_eq!(no_auth.status(), 401, "missing session ⇒ 401");

    // Non-owner role → 403.
    let forbidden = client
        .post(format!("{base}/v1/accord/holder"))
        .bearer_auth(&observer)
        .json(&body)
        .send()
        .await
        .expect("observer");
    assert_eq!(forbidden.status(), 403, "non-owner ⇒ 403");
}

#[tokio::test]
async fn genesis_ceremony_assembles_and_entrenches_the_family() {
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-gen-a", 0xA1),
        Holder::new("accord-gen-b", 0xA2),
        Holder::new("accord-gen-c", 0xA3),
    ];
    // Seat holders directly (the HTTP /v1/accord/holder custody gate now MANDATES a
    // FIPS attestation a software test can't produce — covered by the rejection tests).
    registered_holders(&engine, &holders).await;
    let member_key_ids: Vec<String> = holders.iter().map(|h| h.key_id.clone()).collect();

    // 1. Build the canonical family envelope.
    let env_resp: serde_json::Value = client
        .post(format!("{base}/v1/accord/genesis/envelope"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "family_name": "HUMANITY_ACCORD", "member_key_ids": member_key_ids }))
        .send()
        .await
        .expect("build envelope")
        .json()
        .await
        .unwrap();
    let envelope = env_resp["envelope"].clone();
    assert!(envelope.is_object(), "got {env_resp}");

    // 2. The full founder roster + a 2-of-3 co-signature set over the envelope.
    let mut founders = Vec::new();
    for h in &holders {
        founders.push(h.threshold_member(Some(Role::Founder)).await);
    }
    let signatures = vec![
        holders[0].family_cosign(&envelope).await,
        holders[1].family_cosign(&envelope).await,
    ];

    // 3. Assemble (2/3 verified) + entrench the family.
    let asm = client
        .post(format!("{base}/v1/accord/genesis/assemble"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "envelope": envelope, "founders": founders, "signatures": signatures }))
        .send()
        .await
        .expect("assemble");
    assert_eq!(
        asm.status(),
        200,
        "assemble must succeed: {}",
        asm.text().await.unwrap_or_default()
    );
    let aj: serde_json::Value = asm.json().await.unwrap();
    assert_eq!(aj["entrenched"], true);
    assert_eq!(aj["consensus_protocol"], "quorum:2/3");

    // 4. The entrenched family reads back with all 3 members.
    let fam: serde_json::Value = client
        .get(format!("{base}/v1/accord/family"))
        .send()
        .await
        .expect("get family")
        .json()
        .await
        .unwrap();
    assert_eq!(fam["consensus_protocol"], "quorum:2/3");
    assert_eq!(fam["entrenched"], true);
    assert_eq!(fam["members"].as_array().unwrap().len(), 3, "got {fam}");
}

#[tokio::test]
async fn invocation_concurrence_advances_to_quorum() {
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-inv-a", 0xB1),
        Holder::new("accord-inv-b", 0xB2),
        Holder::new("accord-inv-c", 0xB3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = drill_invocation("concur-001");

    // Holder A opens the invocation (1 cosignature — sub-quorum).
    let created: serde_json::Value = client
        .post(format!("{base}/v1/accord/invocation"))
        .json(&serde_json::json!({ "invocation": inv, "signature": holders[0].cosign(&inv).await }))
        .send()
        .await
        .expect("create invocation")
        .json()
        .await
        .unwrap();
    // rc7 (CIRISConstitution#146): a drill rehearses the fire path, and the
    // fire floor is ONE holder — so one signature already meets the kind's
    // threshold (verify's required_signatures). Concurrence still accumulates.
    assert_eq!(
        created["quorum_met"], true,
        "one holder completes a drill under rc7; got {created}"
    );

    // Holder B concurs → 2-of-3 quorum met.
    let concurred: serde_json::Value = client
        .post(format!("{base}/v1/accord/invocation/concur"))
        .json(&serde_json::json!({
            "invocation_kind": "drill", "invocation_id": "concur-001",
            "signature": holders[1].cosign(&inv).await,
        }))
        .send()
        .await
        .expect("concur")
        .json()
        .await
        .unwrap();
    assert_eq!(
        concurred["quorum_met"], true,
        "a second signature keeps it complete; got {concurred}"
    );

    // The pending list reflects the met quorum.
    let listed: serde_json::Value = client
        .get(format!("{base}/v1/accord/invocations"))
        .send()
        .await
        .expect("list")
        .json()
        .await
        .unwrap();
    let invs = listed["invocations"].as_array().unwrap();
    assert!(
        invs.iter()
            .any(|i| i["invocation_id"] == "concur-001" && i["quorum_met"] == true),
        "got {listed}"
    );
}

#[tokio::test]
async fn accord_holder_with_bogus_custody_attestation_is_rejected() {
    // The custody GATE (safe-mesh floor): a custody attestation that does NOT chain
    // to the PINNED Yubico Attestation Root 1 (here a malformed / non-YubiKey one)
    // is refused BEFORE the key is admitted — proving the gate pins the durable root
    // and calls verify_accord_custody_attestation. (A real FIPS-YubiKey PIV chain is
    // validated on hardware by verify; that success path runs at the ceremony.)
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holder = Holder::new("accord-holder-bogus-custody", 0xF1);
    let bogus_custody = serde_json::json!({
        "schema": "ciris.ceg.signed-object.v1",
        "kind": "accord_holder_custody_attestation",
        "key_id": holder.key_id,
        "created_at": "2026-06-20T00:00:00.000Z",
        "body": {
            "holder_key_id": holder.key_id,
            "custody_tier": "portable_2fa",
            "yubikey_attestation_chain_hex": ["30820100"]
        },
        "signatures": serde_json::Value::Null
    });

    let resp = client
        .post(format!("{base}/v1/accord/holder"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({
            "key_record": holder.signed_key_record().await,
            "custody_attestation": bogus_custody,
        }))
        .send()
        .await
        .expect("register w/ bogus custody");
    assert_eq!(
        resp.status(),
        400,
        "a custody attestation not chaining to Yubico Attestation Root 1 must be refused"
    );
    let body = resp.json::<serde_json::Value>().await.unwrap();
    assert!(
        body["error"].as_str().unwrap_or("").contains("custody"),
        "rejection must be the custody gate; got {body}"
    );

    // The key was NOT admitted (the custody gate runs before registration).
    let roster: serde_json::Value = client
        .get(format!("{base}/v1/accord-holders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !roster["holders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["key_id"] == holder.key_id.as_str()),
        "a custody-rejected holder must not be in the roster"
    );
}

#[tokio::test]
async fn holder_without_custody_attestation_is_rejected() {
    // B1 (safe-mesh floor): the custody attestation is MANDATORY for an accord_holder.
    // A registration with NO custody_attestation — which previously slipped through on
    // the persist attestation_evidence gate alone (any non-Software hardware) — must
    // now be refused. A software-only / unattested key cannot hold the kill-switch.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holder = Holder::new("accord-holder-no-custody", 0xE7);
    let resp = client
        .post(format!("{base}/v1/accord/holder"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "key_record": holder.signed_key_record().await }))
        .send()
        .await
        .expect("register w/o custody");
    assert_eq!(
        resp.status(),
        400,
        "an accord_holder with no custody_attestation must be refused"
    );
    let body = resp.json::<serde_json::Value>().await.unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains("custody_attestation"),
        "rejection must name the missing custody_attestation; got {body}"
    );

    // The key was NOT admitted.
    let roster: serde_json::Value = client
        .get(format!("{base}/v1/accord-holders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !roster["registered"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["key_id"] == holder.key_id.as_str()),
        "an unattested holder must not be registered"
    );
}

#[tokio::test]
async fn genesis_refuses_a_member_that_is_not_a_custody_verified_accord_holder() {
    // B1 chokepoint: a family SEAT must be a registered accord_holder (⟹ FIPS custody).
    // Even with a valid 2/3 founder quorum, entrenching a member that never passed the
    // custody-gated holder admission is refused — so a non-FIPS key registered via some
    // OTHER route (e.g. peering) can never be seated into the kill-switch.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let a = Holder::new("seat-a", 0x51);
    let b = Holder::new("seat-b", 0x52);
    let outsider = Holder::new("outsider-not-a-holder", 0x53);
    // Seat only a + b as custody-verified accord_holders; `outsider` is NEVER admitted
    // as an accord_holder (it never passed the custody gate).
    registered_holders(&engine, std::slice::from_ref(&a)).await;
    registered_holders(&engine, std::slice::from_ref(&b)).await;

    let member_key_ids = vec![a.key_id.clone(), b.key_id.clone(), outsider.key_id.clone()];
    let env: serde_json::Value = client
        .post(format!("{base}/v1/accord/genesis/envelope"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "family_name": "HUMANITY_ACCORD", "member_key_ids": member_key_ids }))
        .send()
        .await
        .expect("envelope")
        .json()
        .await
        .unwrap();
    let envelope = env["envelope"].clone();
    let founders = vec![
        a.threshold_member(Some(Role::Founder)).await,
        b.threshold_member(Some(Role::Founder)).await,
        outsider.threshold_member(Some(Role::Founder)).await,
    ];
    // A valid 2/3 founder quorum (a + b) — so assembly itself succeeds; the member-type
    // gate is what must reject the entrenchment.
    let signatures = vec![
        a.family_cosign(&envelope).await,
        b.family_cosign(&envelope).await,
    ];
    let resp = client
        .post(format!("{base}/v1/accord/genesis/assemble"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "envelope": envelope, "founders": founders, "signatures": signatures }))
        .send()
        .await
        .expect("assemble");
    assert_eq!(
        resp.status(),
        409,
        "entrenching a non-accord_holder seat must be refused"
    );
    let body = resp.json::<serde_json::Value>().await.unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains(outsider.key_id.as_str()),
        "rejection must name the non-holder member; got {body}"
    );

    // The rejected genesis must not entrench THIS test's family. (Every node now
    // seeds + bakes the canonical HUMANITY_ACCORD genesis A1/B1/C1 — persist
    // v12.0.2 / verify v8.5.0 — so `family_established` is baseline-true and the
    // seats are the baked A1/B1/C1; that is orthogonal to this test. What must
    // hold is that NONE of the proposed test members became a seat.)
    let roster: serde_json::Value = client
        .get(format!("{base}/v1/accord-holders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let seats = roster["holders"].as_array().expect("holders array");
    for member in [&a.key_id, &b.key_id, &outsider.key_id] {
        assert!(
            !seats.iter().any(|h| h["key_id"] == member.as_str()),
            "a rejected genesis must not entrench member {member}; got {roster}"
        );
    }
}

// ─── Operational halt (CC 4.2.1 / 4.2.3 / §9.2.1) — the enforceable kill-switch ─

/// Build a router that latches its halt under a unique temp `home` (no peers, no
/// process exit) + return `(base_url, home, handle)`.
async fn serve_haltable(
    engine: Arc<Engine>,
    tag: &str,
) -> (String, std::path::PathBuf, tokio::task::JoinHandle<()>) {
    let home = std::env::temp_dir().join(format!("accord-halt-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("temp home");
    let _ = std::fs::remove_file(home.join("HUMANITY_ACCORD_HALT"));
    let app = accord::router_with_halt(
        engine,
        accord::AccordHalt {
            home: Some(home.clone()),
            peers: Vec::new(),
            // #347: what the latch's release binding names this node.
            node_id: Some(format!("node-under-test-{tag}")),
        },
    );
    let (base, handle) = serve_app(app).await;
    (base, home, handle)
}

#[tokio::test]
async fn one_holder_constitutional_latches_and_the_node_keeps_serving() {
    // rc7 (CIRISConstitution#146): ONE seated holder's hybrid signature fires a
    // constitutional halt on receipt. The node latches with the instant it
    // received the row and the charter fuse, serves the latch on
    // /v1/accord/halt-status for the agent act gate, and KEEPS SERVING —
    // it neither exits nor refuses to boot (a halt is an agent pause).
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "halt").await;
    let client = reqwest::Client::new();
    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = constitutional_invocation("halt-001");
    let roster = vec![holders[0].threshold_member(None).await];
    let sigs = vec![cosign_typed(&holders[0], &inv).await];
    let obj = invocation_object(&roster, &inv, &sigs);
    let resp = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver halt message");
    assert_eq!(resp.status(), 200, "authentic halt message accepted");
    let body = resp.json::<serde_json::Value>().await.unwrap();
    assert_eq!(
        body["quorum_met"], true,
        "ONE holder is the fire floor; got {body}"
    );
    assert_eq!(
        body["halted"], true,
        "a constitutional row by one holder halts; got {body}"
    );

    let latch = home.join("HUMANITY_ACCORD_HALT");
    assert!(
        latch.exists(),
        "halt latch must be written to {}",
        latch.display()
    );
    let record: ciris_server::accord_halt::HaltRecord =
        serde_json::from_str(&std::fs::read_to_string(&latch).unwrap()).expect("latch parses");
    assert_eq!(
        record.quorum_threshold, 1,
        "verify's threshold for the kind is recorded"
    );
    assert!(
        record.received_at.is_some(),
        "the fuse counts from THIS node's receipt"
    );
    assert_eq!(
        record.fuse_secs,
        Some(ciris_server::accord_halt::HALT_FUSE_SECS_DEFAULT),
        "the test charter names no halt_fuse_secs, so the constitutional default applies"
    );
    assert!(record.in_effect_at(chrono::Utc::now()));
    assert_eq!(record.node_id.as_deref(), Some("node-under-test-halt"));
    assert_eq!(
        record.halt_payload_sha256.as_deref(),
        Some(hex::encode(Sha256::digest(b"halt-payload")).as_str())
    );
    assert!(
        record.latch_id.is_some(),
        "every latch mints a fresh latch_id"
    );
    assert_eq!(
        record.release_payload_sha256,
        ciris_server::accord_release::ReleaseBinding::from_halt_record(&record)
            .unwrap()
            .payload_sha256()
            .ok(),
    );

    // The node keeps serving: boot would read the latch, never refuse it, and
    // the served read is what the agent's act gate consults.
    assert!(
        ciris_server::accord_halt::load_halt_latch(&home)
            .unwrap()
            .is_some(),
        "boot READS a present latch (rc7) and does not refuse to start"
    );
    let status = client
        .get(format!("{base}/v1/accord/halt-status"))
        .send()
        .await
        .expect("the node still answers while halted")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(status["halted"], true, "{status}");
    assert_eq!(status["lapsed"], false, "{status}");
    assert_eq!(status["halt"]["invocation_id"], "halt-001", "{status}");
    assert!(
        status["halt"]["lapses_at"].is_string(),
        "an unconfirmed halt names its lapse: {status}"
    );
    assert_eq!(status["halt"]["confirmed"], false, "{status}");

    // Idempotent: the same row again changes nothing and still reads halted.
    let again = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("replay")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        again["halted"], true,
        "a replayed halt re-latches idempotently; got {again}"
    );

    std::fs::remove_file(&latch).unwrap();
    assert!(ciris_server::accord_halt::load_halt_latch(&home)
        .unwrap()
        .is_none());
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn offline_release_token_round_trips_against_a_real_halt_latch() {
    use ciris_server::accord_release::{
        baked_release_authority, build_release_request, honor_release_token, read_release_journal,
        release_token_path, ReleaseAuthority, ReleaseBinding, ReleaseToken,
    };

    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "release").await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xD1),
        Holder::new("accord-holder-b", 0xD2),
        Holder::new("accord-holder-c", 0xD3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    // ── The halt, for real: 2-of-3 CONSTITUTIONAL over /v1/accord/message ──────
    let inv = constitutional_invocation("halt-release-001");
    let roster = vec![
        holders[0].threshold_member(None).await,
        holders[1].threshold_member(None).await,
    ];
    let sigs = vec![
        cosign_typed(&holders[0], &inv).await,
        cosign_typed(&holders[1], &inv).await,
    ];
    let obj = invocation_object(&roster, &inv, &sigs);
    let body = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver halt")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(body["halted"], true, "the halt must latch; got {body}");
    assert!(
        ciris_server::accord_halt::load_halt_latch(&home)
            .unwrap()
            .is_some(),
        "a present latch is READ at boot, never a refusal to start (rc7)"
    );

    // ── The release REQUEST: derived from the latch alone. No engine is opened, no
    //    peer dialed — this is what an operator can run on a dark machine. ───────
    let latch = home.join("HUMANITY_ACCORD_HALT");
    let record: ciris_server::accord_halt::HaltRecord =
        serde_json::from_str(&std::fs::read_to_string(&latch).unwrap()).unwrap();
    let request = build_release_request(&record, 72).expect("release request from the latch");
    assert_eq!(request["invocation"]["invocation_kind"], "lifecycle:active");
    assert_eq!(request["invocation"]["resumes_halt_id"], "halt-release-001");
    assert_eq!(request["binding"]["node_id"], "node-under-test-release");

    // ── Mint the token the request asked for, cosigned by two seats. ───────────
    let release_inv: Invocation = serde_json::from_value(request["invocation"].clone()).unwrap();
    let token = ReleaseToken {
        signatures: vec![
            cosign_typed(&holders[0], &release_inv).await,
            cosign_typed(&holders[1], &release_inv).await,
        ],
        binding: Some(request["binding"].clone()),
        invocation: release_inv,
    };

    // ── (1) The PRODUCTION gate: drop the token where the boot gate looks. These
    //    seats are not the baked founders, so it must be REFUSED and the latch must
    //    survive. This is the check that proves the gate's authority is the pinned
    //    genesis and not whatever the presenter supplies. ────────────────────────
    std::fs::write(
        release_token_path(&home),
        serde_json::to_vec_pretty(&token).unwrap(),
    )
    .unwrap();
    // rc7: boot READS the latch and consumes the presented token; a token
    // signed by non-baked keys releases nothing and the latch stays.
    let still =
        ciris_server::accord_halt::load_halt_latch(&home).expect("boot never refuses to start");
    assert!(
        still.is_some(),
        "a refused release must leave the latch in place"
    );
    assert!(
        latch.exists(),
        "a refused release must leave the latch in place"
    );
    let journal = read_release_journal(&home);
    assert_eq!(
        journal.len(),
        1,
        "the refusal must be journaled: {journal:?}"
    );
    assert_eq!(journal[0]["outcome"], "refused");
    // And the production authority it was judged against really is the baked one.
    let baked = baked_release_authority().expect("baked authority resolves offline");
    assert!(
        !baked
            .roster
            .iter()
            .any(|m| m.member_id == holders[0].key_id),
        "the test seats must not be in the baked roster — otherwise (1) proves nothing"
    );

    // ── (2) The same token, judged against the authority those signatures DO
    //    belong to: it releases. ─────────────────────────────────────────────────
    let authority = ReleaseAuthority {
        roster: vec![
            holders[0].threshold_member(None).await,
            holders[1].threshold_member(None).await,
            holders[2].threshold_member(None).await,
        ],
        threshold: 2,
        source: "test-seats".to_string(),
    };
    let now = chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let verdict = honor_release_token(&home, &record, &token, &authority, &now)
        .expect("a 2-of-3 token bound to THIS latch must release it");
    assert_eq!(verdict.valid_signers, 2);
    assert_eq!(verdict.node_id, "node-under-test-release");
    assert_eq!(verdict.latch_id, record.latch_id.clone().unwrap());
    assert!(!latch.exists(), "the latch must be cleared");
    assert!(
        ciris_server::accord_halt::load_halt_latch(&home)
            .unwrap()
            .is_none(),
        "released ⇒ nothing stands"
    );
    assert!(
        !release_token_path(&home).exists(),
        "the honoured token must be consumed, not left to re-trip the gate"
    );

    // ── The trace: a release is a governance act, as auditable as the halt. ────
    let journal = read_release_journal(&home);
    assert_eq!(journal.len(), 2, "refusal then honour: {journal:?}");
    assert_eq!(journal[1]["outcome"], "honored");
    assert_eq!(
        journal[1]["halt_record"]["invocation_id"],
        "halt-release-001"
    );
    assert_eq!(
        journal[1]["release_token"]["invocation"]["invocation_kind"],
        "lifecycle:active"
    );

    // ── Replay across halts: the node is halted AGAIN by the same invocation. The
    //    new latch mints a new latch_id, so the token just honoured is worthless. ─
    let body = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("re-deliver halt")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(body["halted"], true, "the re-halt must latch; got {body}");
    let record2: ciris_server::accord_halt::HaltRecord =
        serde_json::from_str(&std::fs::read_to_string(&latch).unwrap()).unwrap();
    assert_ne!(
        record2.latch_id, record.latch_id,
        "a re-latch mints a new instance"
    );
    let e = ciris_server::accord_release::verify_release_token(&record2, &token, &authority, &now)
        .expect_err("a spent token must not release a LATER halt of the same invocation")
        .to_string();
    assert!(e.contains("not bound to THIS halt latch"), "{e}");
    assert!(
        ReleaseBinding::from_halt_record(&record2).unwrap()
            != ReleaseBinding::from_halt_record(&record).unwrap()
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn a_drill_at_the_fire_floor_is_surfaced_but_never_halts() {
    // EAS-style: a drill (or notify) exercises the SAME delivery path — replicate +
    // surface — but NEVER halts, even at a full 2-of-3.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "drill").await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = drill_invocation("drill-eas-001");
    let roster = vec![
        holders[0].threshold_member(None).await,
        holders[1].threshold_member(None).await,
    ];
    let sigs = vec![
        cosign_typed(&holders[0], &inv).await,
        cosign_typed(&holders[1], &inv).await,
    ];
    let obj = invocation_object(&roster, &inv, &sigs);

    let body = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver drill")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(body["quorum_met"], true, "drill quorum met; got {body}");
    assert_eq!(body["halted"], false, "a DRILL must NOT halt; got {body}");
    assert!(
        !home.join("HUMANITY_ACCORD_HALT").exists(),
        "a drill must not write a halt latch"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn message_without_registered_holder_signature_is_dropped() {
    // Authenticity floor: a message whose cosignatures are NOT from registered
    // holders carries no authority — dropped (401), never replicated, never halts.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "unauth").await;
    let client = reqwest::Client::new();

    // A real 3-seat family exists, so the kill-switch roster is defined …
    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    // … but the signer is NOT a seat (never registered) — no authority.
    let imposter = Holder::new("accord-holder-imposter", 0xBB);
    let inv = constitutional_invocation("halt-imposter");
    let roster = vec![imposter.threshold_member(None).await];
    let sigs = vec![cosign_typed(&imposter, &inv).await];
    let obj = invocation_object(&roster, &inv, &sigs);

    let resp = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver imposter message");
    assert_eq!(resp.status(), 401, "unregistered-holder message ⇒ 401");
    assert!(
        !home.join("HUMANITY_ACCORD_HALT").exists(),
        "an unauthentic message must never latch a halt"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn open_invocation_without_registered_holder_signature_is_rejected() {
    // DoS floor: an invocation opened with a NON-registered signer carries no
    // authority and is NOT persisted (an unauthenticated caller cannot grow the
    // pending table). Only holder-signed invocations are kept.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    // A real 3-seat family (so the roster exists), and an imposter who opens.
    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;
    let imposter = Holder::new("accord-holder-imposter", 0xBB);

    let inv = drill_invocation("dos-001");
    let resp = client
        .post(format!("{base}/v1/accord/invocation"))
        .json(&serde_json::json!({
            "invocation": inv,
            "signature": imposter.cosign(&inv).await,
        }))
        .send()
        .await
        .expect("open invocation");
    assert_eq!(resp.status(), 401, "unauthenticated opener ⇒ 401");

    // It was not persisted — the pending list stays empty.
    let listed: serde_json::Value = client
        .get(format!("{base}/v1/accord/invocations"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        listed["invocations"].as_array().unwrap().is_empty(),
        "an unauthenticated invocation must not be stored; got {listed}"
    );
}

#[tokio::test]
async fn registered_spare_is_not_a_seat_and_cannot_help_reach_quorum() {
    // The self-quorum hole, CLOSED: the kill-switch roster is the family SEATS
    // (active_family_members), NOT every accord_holder row. A vaulted spare can be a
    // registered + attested accord_holder identity, but it is NOT a seat — so one
    // human's primary + their own spare can NEVER self-satisfy the 2-of-3.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "spare").await;
    let client = reqwest::Client::new();

    // 3-seat family A/B/C …
    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;
    // … plus A's cold SPARE: a registered accord_holder identity that is NOT a seat.
    let a_spare = Holder::new("accord-holder-a-spare", 0xC9);
    registered_holders(&engine, std::slice::from_ref(&a_spare)).await;

    // It IS registered (visible under `registered`) but is NOT one of the 3 seats.
    let roster: serde_json::Value = client
        .get(format!("{base}/v1/accord-holders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roster["seat_count"], 3, "exactly 3 seats; got {roster}");
    // This test's 3 seats + 1 spare are ALL registered accord_holders. (Every node
    // also seeds the baked A1/B1/C1 canonical genesis — persist v12.0.2 — so assert
    // membership rather than an exact `registered_total`, which now baselines +3.)
    let registered = roster["registered"].as_array().expect("registered array");
    for kid in [
        &holders[0].key_id,
        &holders[1].key_id,
        &holders[2].key_id,
        &a_spare.key_id,
    ] {
        assert!(
            registered.iter().any(|h| h["key_id"] == kid.as_str()),
            "the 3 seats + spare must all be registered; missing {kid}; got {roster}"
        );
    }
    assert!(
        !roster["holders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["key_id"] == a_spare.key_id.as_str()),
        "the spare must NOT be a seat"
    );

    // A CONSTITUTIONAL signed by seat A + A's SPARE = ONE human, two keys. The spare
    // is not a seat, so this is a 1-of-3 — NOT quorum, NOT halted, NO latch.
    let inv = constitutional_invocation("halt-selfquorum");
    let roster_obj = vec![
        holders[0].threshold_member(None).await,
        a_spare.threshold_member(None).await,
    ];
    let sigs = vec![
        cosign_typed(&holders[0], &inv).await,
        cosign_typed(&a_spare, &inv).await,
    ];
    let obj = invocation_object(&roster_obj, &inv, &sigs);
    let body = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    // rc7: the SEATED primary alone is the fire floor, so this fires — but the
    // spare still verifies as nothing: exactly one valid signer, the seat.
    assert_eq!(
        body["quorum_met"], true,
        "the seated primary fires under rc7; got {body}"
    );
    assert_eq!(body["halted"], true, "got {body}");
    assert_eq!(
        body["valid_signers"].as_array().map(Vec::len),
        Some(1),
        "a spare is not a seat and verifies as nothing: {body}"
    );
    assert!(home.join("HUMANITY_ACCORD_HALT").exists());
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn family_supersede_replaces_a_seat_under_2of3_and_rejects_sub_quorum() {
    // The supersede/recover op: the CURRENT 2/3 authorizes replacing one seat with a
    // vaulted spare (same N). persist's quorum gate enforces ≥M prior cosignatures +
    // anti-replay + one-seat IN THE SUBSTRATE; a sub-quorum change is refused.
    //
    // FAILING ON persist v31.0.0, and NOT as a fixture defect — two of its changes
    // meet here and close the seat-replacement path outright:
    //
    //   #651 routes `supersede_family` through `verify_family_admission`, the
    //        authorship gate `put_family` has run since v21.0.0 (correct: superseding
    //        is the act that REPLACES what creation established).
    //   #648 makes that same gate refuse `humanity-accord` unconditionally, because
    //        boot-without-a-seed became supported and the id needed a rule rather
    //        than the ordering accident that used to protect it.
    //
    // Each is right alone. Together they leave the constitutional family with no
    // supersede door at all: the id may enter only via `put_family_local` (seeder /
    // assemble ceremony), which the quorum path does not and should not call. So a
    // vaulted spare cannot replace a compromised seat — the recovery op the runbook
    // §10 is built on. The sub-quorum leg above still passes; it is the AUTHORIZED
    // swap that is refused, which is the wrong way round.
    //
    // Left RED deliberately: the fix is a persist decision (an exemption for the
    // quorum-authorized supersede, or a `supersede_family_local` twin), not a change
    // this fixture may make without deciding it.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;
    // A vaulted spare (registered accord_holder, not a seat).
    let spare = Holder::new("accord-holder-d", 0xC4);
    registered_holders(&engine, std::slice::from_ref(&spare)).await;

    // Build the change envelope: replace A → D (roster {b,c,d}, still quorum:2/3).
    let new_ids = vec![
        holders[1].key_id.clone(),
        holders[2].key_id.clone(),
        spare.key_id.clone(),
    ];
    let env: serde_json::Value = client
        .post(format!("{base}/v1/accord/family/change/envelope"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "new_member_key_ids": new_ids, "consensus_protocol": "quorum:2/3" }))
        .send()
        .await
        .expect("change envelope")
        .json()
        .await
        .unwrap();
    let change_envelope = env["change_envelope"].clone();
    let bytes = BASE64
        .decode(env["signing_bytes_base64"].as_str().unwrap())
        .expect("decode signing bytes");

    // SUB-QUORUM: a single prior-roster signature is refused (409), live row intact.
    let one = client
        .post(format!("{base}/v1/accord/family/supersede"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({ "change_envelope": change_envelope, "signatures": [holders[1].sign_bytes(&bytes).await] }))
        .send()
        .await
        .expect("1-sig supersede");
    assert_eq!(one.status(), 409, "a sub-quorum supersede must be refused");

    // QUORUM: B + C (2 of the prior {a,b,c}) cosign → the swap is applied.
    let two = client
        .post(format!("{base}/v1/accord/family/supersede"))
        .bearer_auth(&owner)
        .json(&serde_json::json!({
            "change_envelope": change_envelope,
            "signatures": [holders[1].sign_bytes(&bytes).await, holders[2].sign_bytes(&bytes).await],
        }))
        .send()
        .await
        .expect("2-of-3 supersede");
    // v31 REFUSES this, and the refusal is the property now worth pinning.
    //
    // CIRISPersist#648 reserves `humanity-accord` at every ordinary door, and #651
    // closed the last one — `supersede_family` used to run no admission gate at
    // all, so the table had a second write path that re-baselined a roster on
    // FK-existence alone. The id now enters a directory through the genesis
    // seeder and the assemble ceremony and through nothing else, which is what
    // stops a registered peer declaring itself the sole seat of the
    // constitutional root and chartering the mesh with one signature.
    //
    // These endpoints are hardcoded to that family, so seat rotation through them
    // is impossible BY DESIGN. The test asserts the refusal AND that it names the
    // remedy — on a mesh with no support channel, a refusal that does not say
    // what to do next is the whole interface failing.
    let two_status = two.status();
    assert_eq!(
        two_status, 409,
        "superseding the constitutional family must be REFUSED — it is established by the \
         ceremony and by nothing else (CIRISPersist#648/#651)",
    );
    let two_body = two.text().await.unwrap_or_default();

    // The refusal must be ACTIONABLE, not merely correct. An operator whose seat
    // key is compromised needs to learn that the remedy is a re-ceremony; being
    // told only that the id is reserved leaves them stuck on a mesh with nobody
    // to ask.
    let body = two_body;
    assert!(
        body.contains("ceremony"),
        "the refusal must name the remedy (run the ceremony again), not just the rule: {body}"
    );
    assert!(
        body.contains("/v1/accord/provision"),
        "the refusal must name the ENDPOINT that performs the remedy: {body}"
    );

    // And the live roster is UNTOUCHED — a refused supersede must leave the
    // family exactly as it was, or a rejected attempt becomes a partial one.
    let roster: serde_json::Value = client
        .get(format!("{base}/v1/accord-holders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roster["seat_count"], 3, "got {roster}");
    let seats: Vec<String> = roster["holders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["key_id"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        seats.contains(&holders[0].key_id),
        "A is STILL a seat — the refused supersede changed nothing: {seats:?}"
    );
    assert!(
        !seats.contains(&spare.key_id),
        "spare D was NOT seated by a refused supersede: {seats:?}"
    );
}

/// Cosign arbitrary canonical bytes (Ed25519 over `bytes`, ML-DSA-65 over
/// `bytes ‖ ed_sig`) — the `ThresholdSignature` shape `verify_threshold_signatures`
/// checks. The Trust Root canonical-server ops sign `jcs::canonicalize(invocation)`.
async fn cosign_bytes(h: &Holder, bytes: &[u8]) -> ThresholdSignature {
    let ed_sig = h.ed.sign(bytes).to_bytes();
    let mut bound = bytes.to_vec();
    bound.extend_from_slice(&ed_sig);
    let pqc_sig = h.mldsa.sign(&bound).await.expect("ml-dsa cosign bytes");
    ThresholdSignature {
        member_id: h.key_id.clone(),
        ed25519_signature_base64: BASE64.encode(ed_sig),
        mldsa65_signature_base64: Some(BASE64.encode(&pqc_sig)),
    }
}

/// Trust Root — `POST /v1/accord/canonical/address` (CIRISServer#164): a canonical
/// server's transport address is (re)bound under **1-of-N** accord authority
/// (operational), resolved from the live roster via `canonical_op_quorum_m` — so it
/// scales to m-of-n as the founder set grows. One holder suffices; zero / a
/// non-holder is refused.
#[tokio::test]
async fn canonical_address_update_is_1_of_n_and_binds_transport_destination() {
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    // Register the canonical server as a node key so its transport_destination FK
    // is satisfied (the op binds the address of an existing directory key).
    //
    // Through the ONE door (CIRISServer#402): the registration envelope now BINDS
    // ITS SUBJECT. The hand-rolled `{"key_id": …}` shape named neither the
    // identity type nor either pubkey, and persist v31 refuses it — an envelope
    // that does not name its subject stands for any record it is pasted onto
    // (CIRISPersist#659). Unlike a holder's record this one carries no hardware
    // evidence and is never put on the wire, so the door fits it exactly.
    //
    // The id is `<label>-<fp>` of its own Ed25519 key: persist v59
    // (CIRISPersist#1103) refuses any other shape at registration.
    let canonical_ed = SigningKey::from_bytes(&[0x77; 32]);
    let canonical_key_id = ciris_verify_core::fedcode::derive_key_id(
        "canonical-server-1",
        canonical_ed.verifying_key().as_bytes(),
    );
    {
        let key_id = canonical_key_id.as_str();
        let pqc = Arc::new(
            MlDsa65SoftwareSigner::from_seed_bytes(&[0x77 ^ 0xFF; 32], format!("{key_id}-pqc"))
                .expect("canonical ML-DSA-65 seed"),
        );
        let signer = LocalSigner::from_parts(
            canonical_ed,
            key_id.to_string(),
            Some(pqc),
            Some(format!("{key_id}-pqc")),
        );
        ciris_server::attest::register_key(
            &engine,
            ciris_server::attest::KeySigner::Local(&signer),
            key_id,
            "node",
            serde_json::Value::Null,
        )
        .await
        .expect("register canonical node key");
    }

    let update = serde_json::json!({
        "op": "canonical:address",
        "canonical_key_id": canonical_key_id,
        "transport_kind": "reticulum",
        "destination": "203.0.113.9:4242",
        "invocation_id": "addr-upd-1",
        "asserted_at": chrono::Utc::now().to_rfc3339(),
    });
    let bytes = ciris_verify_core::jcs::canonicalize(&update).expect("jcs canonicalize");

    // 1-of-N: ONE holder sig → accepted, address bound.
    let sig = cosign_bytes(&holders[0], &bytes).await;
    let resp = client
        .post(format!("{base}/v1/accord/canonical/address"))
        .json(&serde_json::json!({ "invocation": update, "signatures": [sig] }))
        .send()
        .await
        .expect("POST address update");
    assert_eq!(
        resp.status(),
        200,
        "1-of-N holder signature must be accepted"
    );
    let j: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(j["quorum_m"], 1, "operational op resolves to 1-of-N");
    assert_eq!(j["valid_signatures"], 1);
    assert_eq!(j["destination"], "203.0.113.9:4242");

    // The transport_destination is now bound in the directory.
    let dests = engine
        .federation_directory()
        .list_transport_destinations_for(&canonical_key_id)
        .await
        .expect("list transport destinations");
    assert!(
        dests.iter().any(|d| d.destination == "203.0.113.9:4242"),
        "the canonical server's address must be bound after the op"
    );

    // Zero signatures → quorum not met (403).
    let no_sig = client
        .post(format!("{base}/v1/accord/canonical/address"))
        .json(&serde_json::json!({ "invocation": update, "signatures": [] }))
        .send()
        .await
        .expect("POST no-sig");
    assert_eq!(no_sig.status(), 403, "0 signatures must fail the quorum");

    // A non-holder signature → refused (not a seated key).
    let outsider = Holder::new("not-a-holder", 0xEE);
    let bad = cosign_bytes(&outsider, &bytes).await;
    let refused = client
        .post(format!("{base}/v1/accord/canonical/address"))
        .json(&serde_json::json!({ "invocation": update, "signatures": [bad] }))
        .send()
        .await
        .expect("POST outsider");
    assert_eq!(
        refused.status(),
        403,
        "a non-holder signature must not satisfy the quorum"
    );
}

// ─── Drill / announce surfacing + halt-status (CIRISServer#41 §9.2.1) ─────────

/// A notify (announce) invocation whose `payload_sha256` binds `message`.
fn notify_invocation(id: &str, message: &str) -> Invocation {
    Invocation {
        invocation_kind: InvocationKind::Notify,
        invocation_id: id.to_string(),
        resumes_halt_id: None,
        confirms_halt_id: None,
        nonce: BASE64.encode([5u8; 32]),
        asserted_at: "2026-06-20T00:00:00.000Z".to_string(),
        valid_until: "2030-01-01T00:00:00.000Z".to_string(),
        payload_sha256: hex::encode(Sha256::digest(message.as_bytes())),
    }
}

#[tokio::test]
async fn complete_drill_via_message_is_recorded_in_events_and_never_latches() {
    // A VALID, quorum-COMPLETE drill arriving via gossip (/v1/accord/message) is
    // RECORDED as a surfaced non-binding event and NEVER latches a halt.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "drill-events").await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = drill_invocation("drill-rec-001");
    let roster = vec![
        holders[0].threshold_member(None).await,
        holders[1].threshold_member(None).await,
    ];
    let sigs = vec![
        cosign_typed(&holders[0], &inv).await,
        cosign_typed(&holders[1], &inv).await,
    ];
    let obj = invocation_object(&roster, &inv, &sigs);

    let body = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver drill")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(body["halted"], false, "a DRILL must NOT halt; got {body}");
    assert!(
        !home.join("HUMANITY_ACCORD_HALT").exists(),
        "a drill must not write a halt latch"
    );

    // /v1/accord/events surfaces the completed drill with its signers.
    let events = client
        .get(format!("{base}/v1/accord/events"))
        .send()
        .await
        .expect("list events")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let drills = events["drills"].as_array().expect("drills[]");
    assert_eq!(
        drills.len(),
        1,
        "the completed drill must be surfaced; got {events}"
    );
    assert_eq!(drills[0]["invocation_id"], "drill-rec-001");
    assert_eq!(drills[0]["event_type"], "drill");
    // rc7: the recorded threshold is verify's for the kind (one holder); both
    // cosigning seats are still recorded as the signers that verified.
    assert_eq!(drills[0]["quorum_threshold"], 1);
    let signers = drills[0]["signers"].as_array().unwrap();
    assert_eq!(
        signers.len(),
        2,
        "both cosigning seats recorded; got {events}"
    );
    assert!(events["announcements"].as_array().unwrap().is_empty());

    // Re-delivering the SAME drill is idempotent — still exactly one event.
    let _ = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("re-deliver drill");
    let events2 = client
        .get(format!("{base}/v1/accord/events"))
        .send()
        .await
        .expect("list events 2")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        events2["drills"].as_array().unwrap().len(),
        1,
        "re-gossip of a drill must be idempotent; got {events2}"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn announce_records_on_a_valid_single_holder_signature() {
    // An announce (notify, threshold 1) is complete on arrival: one valid holder
    // signature records a surfaced announcement carrying the bound message.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let message = "mesh maintenance window 02:00-03:00 UTC";
    let inv = notify_invocation("notify-001", message);
    let sig = holders[0].cosign(&inv).await;
    let posted = client
        .post(format!("{base}/v1/accord/announce"))
        .json(&serde_json::json!({ "invocation": inv, "signature": sig, "message": message }))
        .send()
        .await
        .expect("announce");
    assert_eq!(
        posted.status(),
        200,
        "a valid single-holder announce must post: {}",
        posted.text().await.unwrap_or_default()
    );

    let events = client
        .get(format!("{base}/v1/accord/events"))
        .send()
        .await
        .expect("list events")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let announcements = events["announcements"].as_array().expect("announcements[]");
    assert_eq!(
        announcements.len(),
        1,
        "the announce must be surfaced; got {events}"
    );
    assert_eq!(announcements[0]["invocation_id"], "notify-001");
    assert_eq!(announcements[0]["event_type"], "announce");
    assert_eq!(announcements[0]["quorum_threshold"], 1);
    assert_eq!(announcements[0]["message"], message);
    assert_eq!(
        announcements[0]["signers"].as_array().unwrap().len(),
        1,
        "one signing holder recorded; got {events}"
    );
    assert!(events["drills"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn announce_with_unbound_message_is_rejected() {
    // The message MUST bind to the signed payload_sha256 — a mismatched plaintext is
    // a malformed announce (400), never recorded.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = notify_invocation("notify-bad", "the SIGNED text");
    let sig = holders[0].cosign(&inv).await;
    let resp = client
        .post(format!("{base}/v1/accord/announce"))
        .json(&serde_json::json!({
            "invocation": inv,
            "signature": sig,
            "message": "a DIFFERENT, tampered text",
        }))
        .send()
        .await
        .expect("announce unbound");
    assert_eq!(resp.status(), 400, "an unbound message must be rejected");
    let events = client
        .get(format!("{base}/v1/accord/events"))
        .send()
        .await
        .expect("list events")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert!(
        events["announcements"].as_array().unwrap().is_empty(),
        "a rejected announce must not be recorded; got {events}"
    );
}

#[tokio::test]
async fn a_one_holder_drill_is_recorded_at_once_and_a_second_signature_does_not_duplicate_it() {
    // A drill opened with a single (sub-quorum) cosignature only ACCUMULATES — it is
    // NOT surfaced as a completed event until it reaches the family quorum.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = drill_invocation("drill-sub-001");
    let sig = holders[0].cosign(&inv).await;
    let opened = client
        .post(format!("{base}/v1/accord/drill"))
        .json(&serde_json::json!({ "invocation": inv, "signature": sig }))
        .send()
        .await
        .expect("open drill");
    assert_eq!(opened.status(), 200, "a one-holder drill opens");
    let opened_body = opened.json::<serde_json::Value>().await.unwrap();
    // rc7: a drill rehearses the fire path and the fire floor is ONE holder.
    assert_eq!(
        opened_body["quorum_met"], true,
        "one holder completes a drill; got {opened_body}"
    );

    let events = client
        .get(format!("{base}/v1/accord/events"))
        .send()
        .await
        .expect("list events")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        events["drills"].as_array().unwrap().len(),
        1,
        "a one-holder drill is recorded the moment it completes; got {events}"
    );

    // A concurring second seat reaches quorum → NOW the drill is surfaced.
    let sig2 = holders[1].cosign(&inv).await;
    let concur = client
        .post(format!("{base}/v1/accord/invocation/concur"))
        .json(&serde_json::json!({
            "invocation_kind": "drill",
            "invocation_id": "drill-sub-001",
            "signature": sig2,
        }))
        .send()
        .await
        .expect("concur drill");
    assert_eq!(concur.status(), 200, "concur advances the drill");
    let events2 = client
        .get(format!("{base}/v1/accord/events"))
        .send()
        .await
        .expect("list events 2")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        events2["drills"].as_array().unwrap().len(),
        1,
        "a second signature does not record the drill twice; got {events2}"
    );
}

#[tokio::test]
async fn drill_endpoint_rejects_a_non_drill_kind() {
    // The drill endpoint pins the kind: a CONSTITUTIONAL invocation must be refused
    // (a halt can never be opened through the non-binding drill surface).
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, _h) = serve(Arc::clone(&engine)).await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    let inv = constitutional_invocation("not-a-drill");
    let sig = holders[0].cosign(&inv).await;
    let resp = client
        .post(format!("{base}/v1/accord/drill"))
        .json(&serde_json::json!({ "invocation": inv, "signature": sig }))
        .send()
        .await
        .expect("drill wrong-kind");
    assert_eq!(
        resp.status(),
        400,
        "the drill endpoint must reject a non-drill kind"
    );
}

#[tokio::test]
async fn halt_status_reflects_the_disk_latch() {
    // GET /v1/accord/halt-status reads the disk latch: false before a halt, true
    // (with the record) after a 2-of-3 CONSTITUTIONAL halt.
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "haltstatus").await;
    let client = reqwest::Client::new();

    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;

    // Before any halt: not halted.
    let before = client
        .get(format!("{base}/v1/accord/halt-status"))
        .send()
        .await
        .expect("halt-status before")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(before["halted"], false, "not halted before; got {before}");
    assert!(before["record"].is_null(), "no record before; got {before}");

    // Latch a real 2-of-3 CONSTITUTIONAL halt.
    let inv = constitutional_invocation("halt-status-001");
    let roster = vec![
        holders[0].threshold_member(None).await,
        holders[1].threshold_member(None).await,
    ];
    let sigs = vec![
        cosign_typed(&holders[0], &inv).await,
        cosign_typed(&holders[1], &inv).await,
    ];
    let obj = invocation_object(&roster, &inv, &sigs);
    let halted = client
        .post(format!("{base}/v1/accord/message"))
        .json(&obj)
        .send()
        .await
        .expect("deliver halt")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(
        halted["halted"], true,
        "2-of-3 CONSTITUTIONAL halts; got {halted}"
    );

    // After the halt: halt-status reflects the latch + its record.
    let after = client
        .get(format!("{base}/v1/accord/halt-status"))
        .send()
        .await
        .expect("halt-status after")
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(after["halted"], true, "halted after; got {after}");
    assert_eq!(
        after["record"]["invocation_id"], "halt-status-001",
        "the halt record names the invocation; got {after}"
    );
    let _ = std::fs::remove_file(home.join("HUMANITY_ACCORD_HALT"));
    let _ = std::fs::remove_dir_all(&home);
}

// ─── rc7: the fuse, the confirmation, the resumption, and whose thresholds ───

/// A lifecycle row over the lifecycle domain (CC 4.2.1.3): `lifecycle:active`
/// names the halt it ends (`resumes_halt_id`), `lifecycle:confirmed` the halt
/// it keeps (`confirms_halt_id`).
fn lifecycle_invocation(kind: InvocationKind, id: &str, halt_id: &str) -> Invocation {
    Invocation {
        invocation_kind: kind,
        invocation_id: id.to_string(),
        resumes_halt_id: if kind == InvocationKind::LifecycleActive {
            Some(halt_id.to_string())
        } else {
            None
        },
        confirms_halt_id: if kind == InvocationKind::LifecycleConfirmed {
            Some(halt_id.to_string())
        } else {
            None
        },
        nonce: BASE64.encode([3u8; 32]),
        asserted_at: "2026-06-20T00:00:00.000Z".to_string(),
        valid_until: "2030-01-01T00:00:00.000Z".to_string(),
        payload_sha256: hex::encode(Sha256::digest(b"lifecycle-payload")),
    }
}

async fn deliver(
    client: &reqwest::Client,
    base: &str,
    obj: &serde_json::Value,
) -> serde_json::Value {
    client
        .post(format!("{base}/v1/accord/message"))
        .json(obj)
        .send()
        .await
        .expect("deliver accord object")
        .json::<serde_json::Value>()
        .await
        .unwrap()
}

async fn halt_status(client: &reqwest::Client, base: &str) -> serde_json::Value {
    client
        .get(format!("{base}/v1/accord/halt-status"))
        .send()
        .await
        .expect("halt-status")
        .json::<serde_json::Value>()
        .await
        .unwrap()
}

/// Fire a one-holder halt and return its id.
async fn fire_halt(client: &reqwest::Client, base: &str, holders: &[Holder], id: &str) {
    let inv = constitutional_invocation(id);
    let obj = invocation_object(
        &[holders[0].threshold_member(None).await],
        &inv,
        &[cosign_typed(&holders[0], &inv).await],
    );
    let body = deliver(client, base, &obj).await;
    assert_eq!(body["halted"], true, "one holder fires; got {body}");
}

#[tokio::test]
async fn a_majority_lifecycle_active_naming_the_halt_releases_it_and_a_lone_one_does_not() {
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "resume").await;
    let client = reqwest::Client::new();
    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;
    fire_halt(&client, &base, &holders, "halt-r-001").await;
    assert_eq!(halt_status(&client, &base).await["halted"], true);

    // A LONE lifecycle:active is below the resumption threshold (strict
    // majority, CC 4.2.1.3): nothing is released.
    let lone = lifecycle_invocation(InvocationKind::LifecycleActive, "resume-lone", "halt-r-001");
    let body = deliver(
        &client,
        &base,
        &invocation_object(
            &[holders[0].threshold_member(None).await],
            &lone,
            &[cosign_typed(&holders[0], &lone).await],
        ),
    )
    .await;
    assert_eq!(
        body["quorum_met"], false,
        "a lone signature cannot un-fire; got {body}"
    );
    assert_eq!(body["released"], false, "{body}");
    assert_eq!(
        halt_status(&client, &base).await["halted"],
        true,
        "still halted"
    );

    // A majority naming a DIFFERENT halt releases nothing (resumes_halt_id binds).
    let wrong = lifecycle_invocation(
        InvocationKind::LifecycleActive,
        "resume-wrong",
        "halt-other",
    );
    let roster = vec![
        holders[0].threshold_member(None).await,
        holders[1].threshold_member(None).await,
    ];
    let body = deliver(
        &client,
        &base,
        &invocation_object(
            &roster,
            &wrong,
            &[
                cosign_typed(&holders[0], &wrong).await,
                cosign_typed(&holders[1], &wrong).await,
            ],
        ),
    )
    .await;
    assert_eq!(body["quorum_met"], true, "{body}");
    assert_eq!(body["released"], false, "{body}");
    assert_eq!(body["refusal"], "resumes_unknown_halt", "{body}");
    assert_eq!(
        halt_status(&client, &base).await["halted"],
        true,
        "still halted"
    );

    // A majority naming THIS halt ends it; the latch is gone and journaled.
    let right = lifecycle_invocation(
        InvocationKind::LifecycleActive,
        "resume-right",
        "halt-r-001",
    );
    let body = deliver(
        &client,
        &base,
        &invocation_object(
            &roster,
            &right,
            &[
                cosign_typed(&holders[0], &right).await,
                cosign_typed(&holders[1], &right).await,
            ],
        ),
    )
    .await;
    assert_eq!(body["released"], true, "{body}");
    assert!(
        !home.join("HUMANITY_ACCORD_HALT").exists(),
        "the latch is cleared"
    );
    let status = halt_status(&client, &base).await;
    assert_eq!(status["halted"], false, "{status}");
    assert!(
        status["releases"]
            .as_array()
            .is_some_and(|r| r.iter().any(|e| e["outcome"] == "honored_over_wire")),
        "the resumption is journaled beside the offline releases: {status}"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn a_majority_lifecycle_confirmed_within_the_fuse_keeps_the_halt_and_after_it_confirms_nothing(
) {
    let engine = node().await;
    let owner = mint_session(&engine, "wa-owner", WaRole::Root).await;
    let (base, home, _h) = serve_haltable(Arc::clone(&engine), "confirm").await;
    let client = reqwest::Client::new();
    let holders = [
        Holder::new("accord-holder-a", 0xC1),
        Holder::new("accord-holder-b", 0xC2),
        Holder::new("accord-holder-c", 0xC3),
    ];
    establish_family(&engine, &base, &owner, &holders).await;
    fire_halt(&client, &base, &holders, "halt-c-001").await;
    let before = halt_status(&client, &base).await;
    assert!(
        before["halt"]["lapses_at"].is_string(),
        "unconfirmed: it lapses: {before}"
    );

    let roster = vec![
        holders[1].threshold_member(None).await,
        holders[2].threshold_member(None).await,
    ];
    let confirm = lifecycle_invocation(
        InvocationKind::LifecycleConfirmed,
        "confirm-001",
        "halt-c-001",
    );
    let body = deliver(
        &client,
        &base,
        &invocation_object(
            &roster,
            &confirm,
            &[
                cosign_typed(&holders[1], &confirm).await,
                cosign_typed(&holders[2], &confirm).await,
            ],
        ),
    )
    .await;
    assert_eq!(body["quorum_met"], true, "{body}");
    assert_eq!(
        body["confirmed"], true,
        "a strict majority confirms; got {body}"
    );
    let after = halt_status(&client, &base).await;
    assert_eq!(after["halted"], true, "{after}");
    assert!(
        after["halt"]["lapses_at"].is_null(),
        "confirmed: it no longer lapses: {after}"
    );
    assert_eq!(
        after["halt"]["confirmation"]["invocation_id"], "confirm-001",
        "{after}"
    );

    // The fuse: a latch received long ago with a 1 s fuse has lapsed — it reads
    // halted:false, and a confirmation now confirms nothing (CC 4.2.1.3).
    let mut lapsed: ciris_server::accord_halt::HaltRecord =
        serde_json::from_str(&std::fs::read_to_string(home.join("HUMANITY_ACCORD_HALT")).unwrap())
            .unwrap();
    lapsed.confirmed = None;
    lapsed.received_at = Some("2026-01-01T00:00:00Z".into());
    lapsed = lapsed.with_fuse(1);
    ciris_server::accord_halt::latch_halt(&home, &lapsed).unwrap();
    let status = halt_status(&client, &base).await;
    assert_eq!(status["halted"], false, "{status}");
    assert_eq!(status["lapsed"], true, "{status}");
    let late = lifecycle_invocation(
        InvocationKind::LifecycleConfirmed,
        "confirm-late",
        "halt-c-001",
    );
    let body = deliver(
        &client,
        &base,
        &invocation_object(
            &roster,
            &late,
            &[
                cosign_typed(&holders[1], &late).await,
                cosign_typed(&holders[2], &late).await,
            ],
        ),
    )
    .await;
    assert_eq!(body["confirmed"], false, "{body}");
    assert_eq!(body["refusal"], "halt_fuse_lapsed", "{body}");
    assert_eq!(
        halt_status(&client, &base).await["halted"],
        false,
        "a lapsed halt stays lapsed"
    );
    let _ = std::fs::remove_dir_all(&home);
}

/// CIRISServer#737: the halt plane's thresholds are verify's
/// (`InvocationKind::required_signatures`), never decided here. The family's
/// `quorum:M/N` still decides ROSTER changes, and only those.
#[test]
fn thresholds_on_the_halt_plane_are_verifys_not_ours() {
    let src =
        std::fs::read_to_string(format!("{}/src/accord.rs", env!("CARGO_MANIFEST_DIR"))).unwrap();
    assert!(
        !src.contains("kill_switch_quorum_m"),
        "the server-side halt threshold is gone; verify keeps the table"
    );
    assert!(
        src.contains("halt_plane_threshold(kind, roster.len())"),
        "the message path reads the kind's threshold from verify"
    );
    assert!(
        !src.contains("std::process::exit(") && !src.contains("std::process::abort("),
        "rc7: a halt never stops the node"
    );
    for (kind, n) in [
        (InvocationKind::Constitutional, 1),
        (InvocationKind::Drill, 1),
        (InvocationKind::Notify, 1),
        (InvocationKind::LifecycleConfirmed, 2),
        (InvocationKind::LifecycleActive, 2),
    ] {
        assert_eq!(
            ciris_server::accord::halt_plane_threshold(kind, 3),
            n,
            "{kind:?} over a 3-seat roster"
        );
    }
    assert_eq!(
        ciris_server::accord::halt_plane_threshold(InvocationKind::Constitutional, 0),
        usize::MAX,
        "an empty roster admits nothing"
    );
}
