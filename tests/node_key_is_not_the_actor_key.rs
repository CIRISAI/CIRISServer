//! # A node's identity is its own key — CC 3.4.7.3 Clause A, against a live substrate
//!
//! The unit tests beside `node_key` prove the classifier. These prove the thing
//! that actually failed in production: what happens when a real directory already
//! holds an actor-typed row under the key_id the node was told to be.
//!
//! Observed, before this change:
//!
//! ```text
//! key_id         ciris-agent-bootstrap-mplbdbzbed
//! identity_type  agent
//! self_key_id=ciris-agent-bootstrap-mplbdbzbed          ← the node, on the brain's key
//! ```
//!
//! `register_self_key` had tried to register that id as `node` and could not.
//! persist REFUSES it correctly — `Conflict: already exists with different
//! content` — and the swallow is on OUR side: `compose::register_self_key` maps
//! that Conflict to `Ok(())` at debug level, under a comment that accurately
//! says "a differing row already holds this key_id" and then calls it benign.
//!
//! Benign is right for the case it was written for (re-registering an identical
//! trust-root row). It is exactly wrong for this one, where the differing row is
//! an ACTOR row and the node proceeds believing it registered as `node`.
//!
//! **The first test here reproduces that**, because a fix whose failure mode was
//! never demonstrated is a fix nobody can check.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::federation::types::{algorithm, identity_type, KeyRecord};
use ciris_persist::federation::SignedKeyRecord;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::node_key::{classify, node_alias, IdentityVerdict};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn seed(label: &str, n: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    let h = Sha256::digest(format!("{label}:{n}").as_bytes());
    s.copy_from_slice(&h[..32]);
    s
}

/// The registered id for `alias`: `<alias>-<fp>` of the key [`signer_for`] holds —
/// persist v59 (CIRISPersist#1103) refuses any other key_id shape at registration.
fn id_for(alias: &str) -> String {
    let ed = SigningKey::from_bytes(&seed(alias, 1));
    ciris_persist::federation::key_id::derive_key_id(alias, ed.verifying_key().as_bytes())
}

/// The key for `alias`, named by its alias (the engine-signer shape: the engine
/// derives its own id from it).
fn signer_for(alias: &str) -> LocalSigner {
    signer_as(alias, alias)
}

/// The key for `alias`, named by its REGISTERED id — for a party whose
/// `key_id()` is read back as the author of what it signs.
fn id_signer(alias: &str) -> LocalSigner {
    signer_as(alias, &id_for(alias))
}

fn signer_as(alias: &str, key_id: &str) -> LocalSigner {
    let ed = SigningKey::from_bytes(&seed(alias, 1));
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&seed(alias, 2), format!("{key_id}-pqc"))
            .expect("ML-DSA-65 seed"),
    );
    LocalSigner::from_parts(
        ed,
        key_id.to_string(),
        Some(pqc),
        Some(format!("{key_id}-pqc")),
    )
}

/// Register through the canonical gate with a subject-binding envelope (#659).
async fn register(engine: &Engine, signer: &LocalSigner, key_id: &str, ident: &str) {
    let mut envelope = serde_json::json!({ "key_id": key_id });
    let probe = signer.sign_hybrid(b"probe").await.expect("probe sign");
    let ed_pub = B64.encode(&probe.classical.public_key);
    let pqc_pub = B64.encode(&probe.pqc.public_key);
    ciris_persist::federation::admission::bind_subject_into_envelope(
        &mut envelope,
        key_id,
        ident,
        &ed_pub,
        Some(&pqc_pub),
        None,
    )
    .expect("bind subject (#659)");
    let canonical = ciris_persist::verify::canonical::ceg_produce_canonicalize(&envelope)
        .expect("canonicalize");
    let sig = signer.sign_hybrid(&canonical).await.expect("sign");
    let now = chrono::Utc::now();
    let record = KeyRecord {
        key_id: key_id.to_string(),
        pubkey_ed25519_base64: ed_pub,
        pubkey_ml_dsa_65_base64: Some(pqc_pub),
        algorithm: algorithm::HYBRID.into(),
        identity_type: ident.to_string(),
        identity_ref: key_id.to_string(),
        valid_from: now,
        valid_until: None,
        registration_envelope: envelope,
        original_content_hash: hex::encode(Sha256::digest(&canonical)),
        scrub_signature_classical: B64.encode(&sig.classical.signature),
        scrub_signature_pqc: Some(B64.encode(&sig.pqc.signature)),
        scrub_key_id: key_id.to_string(),
        scrub_timestamp: now,
        pqc_completed_at: Some(now),
        persist_row_hash: String::new(),
        capability_roles: Vec::new(),
        attestation_evidence: None,
        consent_role: None,
        additional_scrubs: Vec::new(),
    };
    engine
        .register_federation_key(SignedKeyRecord { record })
        .await
        .unwrap_or_else(|e| panic!("register {key_id}: {e}"));
}

/// `register`, but hands back the substrate's verdict instead of panicking.
async fn try_register(
    engine: &Engine,
    signer: &LocalSigner,
    key_id: &str,
    ident: &str,
) -> Result<(), ciris_persist::federation::Error> {
    let mut envelope = serde_json::json!({ "key_id": key_id });
    let probe = signer.sign_hybrid(b"probe").await.expect("probe sign");
    let ed_pub = B64.encode(&probe.classical.public_key);
    let pqc_pub = B64.encode(&probe.pqc.public_key);
    ciris_persist::federation::admission::bind_subject_into_envelope(
        &mut envelope,
        key_id,
        ident,
        &ed_pub,
        Some(&pqc_pub),
        None,
    )
    .expect("bind subject (#659)");
    let canonical = ciris_persist::verify::canonical::ceg_produce_canonicalize(&envelope)
        .expect("canonicalize");
    let sig = signer.sign_hybrid(&canonical).await.expect("sign");
    let now = chrono::Utc::now();
    let record = KeyRecord {
        key_id: key_id.to_string(),
        pubkey_ed25519_base64: ed_pub,
        pubkey_ml_dsa_65_base64: Some(pqc_pub),
        algorithm: algorithm::HYBRID.into(),
        identity_type: ident.to_string(),
        identity_ref: key_id.to_string(),
        valid_from: now,
        valid_until: None,
        registration_envelope: envelope,
        original_content_hash: hex::encode(Sha256::digest(&canonical)),
        scrub_signature_classical: B64.encode(&sig.classical.signature),
        scrub_signature_pqc: Some(B64.encode(&sig.pqc.signature)),
        scrub_key_id: key_id.to_string(),
        scrub_timestamp: now,
        pqc_completed_at: Some(now),
        persist_row_hash: String::new(),
        capability_roles: Vec::new(),
        attestation_evidence: None,
        consent_role: None,
        additional_scrubs: Vec::new(),
    };
    engine
        .register_federation_key(SignedKeyRecord { record })
        .await
}

async fn engine_for(key_id: &str) -> Arc<Engine> {
    Arc::new(
        Engine::with_signer(Arc::new(signer_for(key_id)), "sqlite::memory:")
            .await
            .expect("Engine::with_signer(sqlite::memory:)"),
    )
}

/// The actor's alias; its registered id is [`id_for`] of it.
const AGENT_KEY: &str = "ciris-agent-bootstrap-mplbdbzbed";

/// **The production defect, reproduced.** persist refuses the re-registration
/// with a typed `Conflict`; the row stays `agent`. What made this invisible is
/// that `compose::register_self_key` maps that Conflict to `Ok(())` — so the
/// node proceeded on a key that never said `node`.
///
/// This test pins BOTH halves: persist must refuse, and the refusal must name a
/// differing row rather than reporting success.
#[tokio::test]
async fn re_registering_an_actor_key_as_node_is_refused_and_changes_nothing() {
    let agent = id_for(AGENT_KEY);
    let engine = engine_for(AGENT_KEY).await;
    let signer = signer_for(AGENT_KEY);
    register(&engine, &signer, &agent, identity_type::AGENT).await;

    // Exactly what `register_self_key` does: same id, asserting `node`.
    let outcome = try_register(&engine, &signer, &agent, identity_type::NODE).await;
    let err = outcome.expect_err(
        "persist must REFUSE a differing row for an occupied key_id — if this ever \
         succeeds, re-registration became destructive and the actor key's history \
         is at risk",
    );
    assert!(
        matches!(err, ciris_persist::federation::Error::Conflict(_)),
        "expected a typed Conflict, got {err:?} — consumers key on the variant, and \
         `register_self_key` branches on exactly this one"
    );

    let dir = engine.federation_directory();
    let row = dir
        .lookup_public_key(&agent)
        .await
        .expect("directory read")
        .expect("row present");
    assert_eq!(
        row.identity_type,
        identity_type::AGENT,
        "the second registration returned Ok and the row is STILL `agent` — this is \
         ON CONFLICT DO NOTHING, and it is why a node could operate for months on a \
         key that never said `node`. If this ever fails, persist changed the \
         re-registration semantics and `resolve_node_identity` should be revisited."
    );
    assert_eq!(
        classify(dir.as_ref(), &agent).await.expect("classify"),
        IdentityVerdict::Actor {
            roles: vec![identity_type::AGENT.to_string()]
        },
        "and the classifier must call it what it is"
    );
}

/// A `node`-only key classifies as usable — the standalone CIRISServer path,
/// which must not change.
#[tokio::test]
async fn a_node_only_key_is_usable_as_the_node_identity() {
    const NODE_KEY: &str = "ciris-server-node-only";
    let node = id_for(NODE_KEY);
    let engine = engine_for(NODE_KEY).await;
    register(&engine, &signer_for(NODE_KEY), &node, identity_type::NODE).await;
    let v = classify(engine.federation_directory().as_ref(), &node)
        .await
        .expect("classify");
    assert_eq!(v, IdentityVerdict::SubstrateOnly);
    assert!(v.usable_as_node());
}

/// **The loophole, closed at the substrate.** Through persist v49 a
/// `{node,agent}` key registered happily — the composition that makes the
/// agency gate stop constraining the key — and this test pinned that the
/// server's classifier still called it `Fused` and never usable. Since persist
/// v50 the registration door refuses it by name (CC 3.4.7.3 Clause A), so the
/// row cannot be written here any more. The classifier keeps its `Fused` arm
/// for rows a pre-v50 directory already holds.
#[tokio::test]
async fn a_fused_node_agent_key_is_refused_at_registration() {
    const FUSED: &str = "fused-node-agent";
    // A well-formed id (persist v59 #1103), so the only defect left is the fusion.
    let fused = id_for(FUSED);
    let engine = engine_for(FUSED).await;
    let refused = try_register(&engine, &signer_for(FUSED), &fused, "node,agent").await;
    let err = refused.expect_err(
        "persist admitted a `{node,agent}` key — the Clause A door is gone, and the \
         server's classifier is again the only thing refusing it",
    );
    assert!(
        err.to_string().contains("Clause A"),
        "refused, but not by the Clause A rule: {err}"
    );
    let v = classify(engine.federation_directory().as_ref(), &fused)
        .await
        .expect("classify");
    assert_eq!(v, IdentityVerdict::Unregistered, "nothing was written");
    assert!(!v.usable_as_node());
}

/// An unregistered key is not an actor and not substrate — it is unknown, and
/// unknown must be its own value. (Distinct-zeroes: "no row" and "a row saying
/// node" are different facts and a boot path branches differently on each.)
#[tokio::test]
async fn an_unregistered_key_is_its_own_verdict() {
    let engine = engine_for("nobody").await;
    let v = classify(engine.federation_directory().as_ref(), "never-registered")
        .await
        .expect("classify");
    assert_eq!(v, IdentityVerdict::Unregistered);
    assert!(!v.usable_as_node());
}

/// The node alias is derived, stable, and never collides with the actor's.
#[test]
fn the_node_alias_is_distinct_from_the_actor_alias() {
    let actor = "ciris-agent-bootstrap";
    let node = node_alias(actor);

    // Distinct: the node never shares the actor's sealed blob.
    assert_ne!(node, actor);

    // And it is the BASE alias every node has, not something derived from the
    // host's name. `ciris-node` is always the base; an agent-carrying node ADDS an
    // agent ID beside it. Deriving the node alias from the host let a deployment
    // label leak into an identity — `ciris-agent-bootstrap-node` on an agent,
    // `ciris-server-node` on a server — when all three are equally nodes.
    assert_eq!(node, "ciris-node-bootstrap");
    for foreign in ["agent", "server", "status"] {
        assert!(
            !node.split('-').any(|seg| seg == foreign),
            "the node alias must not say {foreign:?}: {node}"
        );
    }

    // The ACTOR's alias is untouched — renaming it mints a fresh key every boot,
    // the defect that left 61 orphaned seed blobs.
    assert_eq!(actor, "ciris-agent-bootstrap");
}

// ═══════════════════════════════════════════════════════════════════════════
//  The owner-binding follows the node key, unattended
// ═══════════════════════════════════════════════════════════════════════════

/// An unclaimed node has no binding to move, and that is not an error — an
/// unclaimed node is an ordinary state, not a failure.
#[tokio::test]
async fn nothing_to_move_when_the_actor_key_is_unowned() {
    let agent = id_for(AGENT_KEY);
    let engine = engine_for(AGENT_KEY).await;
    let signer = signer_for(AGENT_KEY);
    register(&engine, &signer, &agent, identity_type::AGENT).await;

    let moved = ciris_server::node_key::move_owner_binding_to_node_key(
        &engine,
        &signer,
        &agent,
        "some-node-key",
    )
    .await
    .expect("an unowned actor key is not an error");
    assert!(moved.is_none(), "no binding exists, so nothing moves");
}

/// **The refusal that matters.** If the node holds a signer for someone OTHER
/// than the actor key's owner, moving the binding would mean authoring an
/// ownership claim as a party whose key we do not have. That must fail loudly
/// rather than write a binding signed by the wrong person.
#[tokio::test]
async fn refuses_to_move_a_binding_it_cannot_legitimately_author() {
    const OWNER: &str = "the-real-owner";
    const IMPOSTOR: &str = "some-other-user";
    let agent = id_for(AGENT_KEY);
    let engine = engine_for(AGENT_KEY).await;

    register(
        &engine,
        &signer_for(AGENT_KEY),
        &agent,
        identity_type::AGENT,
    )
    .await;
    register(
        &engine,
        &id_signer(OWNER),
        &id_for(OWNER),
        identity_type::USER,
    )
    .await;
    register(
        &engine,
        &id_signer(IMPOSTOR),
        &id_for(IMPOSTOR),
        identity_type::USER,
    )
    .await;

    // The real owner claims the actor key.
    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let cohort = ciris_persist::federation::types::cohort_scope::SELF;
    let binding = ciris_server::auth::ownership::build_signed_owner_binding(
        &id_signer(OWNER),
        &agent,
        &scopes,
        cohort,
    )
    .await
    .expect("build the original owner-binding");
    ciris_server::auth::ownership::apply_signed_owner_binding(
        &engine,
        &agent,
        cohort,
        ciris_persist::prelude::HybridPolicy::Strict,
        &binding,
    )
    .await
    .expect("apply the original owner-binding");

    // Now attempt the move holding the WRONG signer.
    let err = ciris_server::node_key::move_owner_binding_to_node_key(
        &engine,
        &id_signer(IMPOSTOR),
        &agent,
        "node-key-for-this-node",
    )
    .await
    .expect_err(
        "a node holding a signer for someone other than the owner must NOT author an \
         ownership claim — the whole point of moving the binding is that it stays the \
         SAME owner's claim",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("refusing to move the owner-binding"),
        "the refusal must name itself, got: {msg}"
    );
}

// ═══════════════════════════════════════════════════════════════════════════
//  Provisioning is a readiness gate — edge must not start on a half state
// ═══════════════════════════════════════════════════════════════════════════

/// A plain node provisions with no actor, and the node key reads back `node`-only.
///
/// The read-back is the point: `register_federation_key` treats a benign Conflict
/// as `Ok`, which is exactly how a node once ran for months on a key that never
/// said `node` — the write reported success and the row said otherwise.
#[tokio::test]
async fn provisioning_verifies_by_reading_the_directory_back() {
    let tmp = std::env::temp_dir().join(format!("ciris-prov-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let engine = engine_for("plain-node").await;

    let key_id = ciris_server::node_key::provision_node_identity(&engine, "prov-plain", &tmp, None)
        .await
        .expect("a plain node provisions with no actor");

    assert_eq!(
        classify(engine.federation_directory().as_ref(), &key_id)
            .await
            .expect("classify"),
        IdentityVerdict::SubstrateOnly,
        "the provisioned key must read back as pure substrate"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// **The kind of a key is READ from the directory, never inferred from its name.**
///
/// CIRISServer#507: a consumer given only `key_id` guesses the kind from the NAME,
/// and the name is the sealed-keystore alias the host chose — which defaults to an
/// agent-shaped string on this build for a key registered `node`. The fact exists
/// inside the node; it just was not on the wire.
#[tokio::test]
async fn a_keys_kind_comes_from_the_directory_not_from_its_name() {
    let engine = engine_for("kindcheck").await;

    // Deliberately agent-SHAPED name, registered as a node. A name-based guess
    // gets this exactly backwards, which is the footgun.
    const AGENT_SHAPED_NAME: &str = "ciris-agent-bootstrap-abc123";
    let key = id_for(AGENT_SHAPED_NAME);
    register(
        &engine,
        &signer_for(AGENT_SHAPED_NAME),
        &key,
        identity_type::NODE,
    )
    .await;

    assert_eq!(
        ciris_server::node_key::identity_type_of(&engine, &key).await,
        Some(identity_type::NODE.to_string()),
        "the registered kind governs, not the alias the host happened to pick"
    );

    // And an unregistered key is UNKNOWN, not defaulted to anything. "not in the
    // directory" and "is a node" are different facts.
    assert_eq!(
        ciris_server::node_key::identity_type_of(&engine, "never-registered").await,
        None,
        "an absent key must not read as some default kind"
    );
}

/// **An actor key this node cannot speak for is refused.**
///
/// The remaining honest boundary after auto-registration. We can self-register the
/// key this node's engine HOLDS; we cannot manufacture a proof of possession for
/// somebody else's, and an agent is hard-bound to its node precisely so that this
/// question has a local answer.
#[tokio::test]
async fn an_actor_key_this_node_cannot_speak_for_is_refused() {
    let tmp = std::env::temp_dir().join(format!("ciris-prov-noactor-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let engine = engine_for("carrier").await;

    let err = ciris_server::node_key::provision_node_identity(
        &engine,
        "prov-carrier",
        &tmp,
        Some("an-actor-nobody-registered"),
    )
    .await
    .expect_err("a key this node holds no possession proof for must refuse provisioning");
    let msg = err.to_string();
    assert!(
        msg.contains("no proof of possession"),
        "the refusal must name the possession gap, got: {msg}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// **The cure: an unregistered actor key that IS this engine's own is REGISTERED,
/// not refused.**
///
/// The production state this closes — 1,943 refusals in one 30-minute window
/// reading `attesting_key_id … does not exist in federation_keys`, from four keys,
/// retried with no backoff. The old behaviour bailed here, which moved the failure
/// from "a silent storm in a peer's log" to "your node will not boot" without ever
/// giving the caller a way to satisfy the precondition: no surface to register an
/// actor key existed at all (`attest::register_key` had ten test call sites and
/// zero production ones).
///
/// `resolve_node_identity` already treats this same `Unregistered` verdict as a
/// routine first boot for the NODE key. This asserts the actor key gets the same
/// treatment.
#[tokio::test]
async fn an_unregistered_actor_that_is_this_engines_own_is_registered_not_refused() {
    let tmp = std::env::temp_dir().join(format!("ciris-prov-selfactor-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let engine = engine_for("selfcarrier").await;

    let derived = ciris_server::attest::KeySigner::Engine(&engine)
        .key_id()
        .await
        .expect("derive this engine's actor key_id");

    // Precondition: it really is absent, so the test proves a registration rather
    // than observing one that already happened.
    assert_eq!(
        classify(engine.federation_directory().as_ref(), &derived)
            .await
            .expect("classify"),
        IdentityVerdict::Unregistered,
        "precondition: the actor key must start unregistered"
    );

    ciris_server::node_key::provision_node_identity(&engine, "prov-self", &tmp, Some(&derived))
        .await
        .expect("an agent-carrying node registers its own actor key instead of refusing to start");

    match classify(engine.federation_directory().as_ref(), &derived)
        .await
        .expect("classify")
    {
        IdentityVerdict::Actor { .. } => {}
        other => panic!("the registered actor key must read back as an actor, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// **Occurrences are INDEPENDENT by default — the 99% case.**
///
/// Production holds nine `echo-core` keys, nine `datum`, eight `echo-speculative`,
/// every one deliberately unlinked: an agent is hard-bound to the node hosting it,
/// so separate occurrences are separate selves. All 200 occurrence rows on the
/// canonical are self-referential, and this pins that we reproduce it rather than
/// quietly joining agents that must stay apart.
#[tokio::test]
async fn an_agent_occurrence_is_its_own_self_by_default() {
    let engine = engine_for("indep").await;
    let derived = ciris_server::attest::KeySigner::Engine(&engine)
        .key_id()
        .await
        .expect("derive");

    ciris_server::node_key::register_actor_occurrence(&engine, &derived, None)
        .await
        .expect("register an independent agent occurrence");

    // It acts for itself and for nothing else.
    assert!(ciris_server::auth::verify::signer_acts_for(&engine, &derived, &derived).await);
    let other = "some-unrelated-agent-key";
    assert!(
        !ciris_server::auth::verify::signer_acts_for(&engine, &derived, other).await,
        "an independent occurrence must NOT act for another agent"
    );
}

/// **The scout case: several occurrences of ONE self.**
///
/// Scout is the only multi-occurrence agent, and this path has never run in
/// production — the canonical holds zero non-self-referential occurrence rows — so
/// it is proven by test rather than trusted. `signer_acts_for` is the consumer that
/// lights up, and it has no production exercise behind it either.
#[tokio::test]
async fn a_multi_occurrence_agent_acts_for_its_shared_root() {
    let engine = engine_for("scoutcarrier").await;
    const ROOT: &str = "scout-root-identity";
    let root = id_for(ROOT);
    register(&engine, &signer_for(ROOT), &root, "agent").await;

    let derived = ciris_server::attest::KeySigner::Engine(&engine)
        .key_id()
        .await
        .expect("derive");

    ciris_server::node_key::register_actor_occurrence(&engine, &derived, Some(&root))
        .await
        .expect("bind this occurrence under the shared root");

    assert!(
        ciris_server::auth::verify::signer_acts_for(&engine, &derived, &root).await,
        "an occurrence bound under a root must act for that root — this is the whole \
         point of the multi-occurrence path"
    );
}

/// An agent-carrying node whose "actor" is itself `node`-typed is refused — that
/// is the fusion this split removes, arriving from the other direction.
#[tokio::test]
async fn an_actor_that_is_not_an_actor_is_refused() {
    let tmp = std::env::temp_dir().join(format!("ciris-prov-fused-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    const NOT_AN_ACTOR: &str = "claims-to-be-the-brain-but-is-a-node";
    let not_an_actor = id_for(NOT_AN_ACTOR);
    let engine = engine_for("carrier2").await;
    register(
        &engine,
        &signer_for(NOT_AN_ACTOR),
        &not_an_actor,
        identity_type::NODE,
    )
    .await;

    let err = ciris_server::node_key::provision_node_identity(
        &engine,
        "prov-carrier2",
        &tmp,
        Some(&not_an_actor),
    )
    .await
    .expect_err("a node-typed 'actor' must refuse");
    assert!(
        err.to_string().contains("needs a key that IS an actor"),
        "got: {err}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// **Ownership is deliberately NOT gated**, and this pins the decision.
///
/// A fresh node has no owner until someone completes OAuth and claims it — that
/// is what first-run is for. Requiring a human here would mean a node cannot
/// start its transport until it is claimed, and the claim path reaches edge only
/// through a fire-and-forget `pull_owner_testimony` whose own comment says the
/// response "must not wait on a peer being reachable".
///
/// The defect still closes: the lightnet door is walked by a `node`-typed key
/// from the first packet, claimed or not.
#[tokio::test]
async fn provisioning_does_not_require_an_owner() {
    let tmp = std::env::temp_dir().join(format!("ciris-prov-unowned-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let engine = engine_for("unowned").await;

    let key_id =
        ciris_server::node_key::provision_node_identity(&engine, "prov-unowned", &tmp, None)
            .await
            .expect(
                "an UNCLAIMED node must still provision — first-run is what produces the owner",
            );

    assert!(
        ciris_persist::federation::admission::owner_of(
            engine.federation_directory().as_ref(),
            &key_id
        )
        .await
        .expect("owner_of")
        .is_none(),
        "premise: this node is genuinely unowned, and provisioning succeeded anyway"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Idempotent: provisioning twice yields the same key and does not fail.
#[tokio::test]
async fn provisioning_twice_is_the_same_identity() {
    let tmp = std::env::temp_dir().join(format!("ciris-prov-idem-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let engine = engine_for("idem").await;
    let a = ciris_server::node_key::provision_node_identity(&engine, "prov-idem", &tmp, None)
        .await
        .expect("first");
    let b = ciris_server::node_key::provision_node_identity(&engine, "prov-idem", &tmp, None)
        .await
        .expect("second — every boot after the first is a no-op");
    assert_eq!(a, b, "the identity must be stable across boots");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// **The wire identity is what transport-plane callers must read.**
///
/// CIRISEdge#541's review found three defects from one root cause: a binding
/// serving several jobs that coincided only while the transport identity and the
/// actor were the same key. The same shape existed here — the signed route and
/// the de-admission self both reached for "the node's key" and got the actor's.
///
/// Provisioning records it, so the EMBEDDED path (which arms de-admission from
/// `federation_delivery` and never runs `serve_with_adapter`) sees it too.
#[tokio::test]
async fn provisioning_records_the_wire_identity() {
    let tmp = std::env::temp_dir().join(format!("ciris-wire-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let engine = engine_for("wire").await;

    let key_id = ciris_server::node_key::provision_node_identity(&engine, "prov-wire", &tmp, None)
        .await
        .expect("provision");

    // `WIRE_IDENTITY` is a process-global `OnceLock` — correct for production (one
    // node per process) and shared across tests in this binary, so whichever test
    // provisions first wins the race. Asserting `== key_id` would pass or fail on
    // test ORDER, which is worse than not asserting.
    //
    // So assert the order-independent property that actually catches the defect:
    // the wire identity is set, and it is a NODE alias. An actor key carries no
    // `-node` suffix, so this fails exactly when the bug is present.
    let wire = ciris_server::node_key::wire_identity().expect(
        "provisioning must record the wire identity — the EMBEDDED path arms \
                 de-admission from `federation_delivery` and never runs \
                 `serve_with_adapter`, so a value set only in compose is unset there",
    );
    assert!(
        wire.contains("-node-") || wire.ends_with("-node"),
        "the wire identity must be a NODE key, got {wire:?}. A transport-plane caller \
         reading `cfg.key_id` or the engine's derived id gets the ACTOR on a split \
         node: it publishes a route naming a key that is not on the link (CIRISEdge#393 \
         item 2 fails, the route never roots) and arms a sanction against the wrong self"
    );
    assert!(
        key_id.contains("-node-") || key_id.ends_with("-node"),
        "sanity: this test's own provisioned key is a node alias ({key_id})"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// **A `witness` key is not an actor** (Codex P2 on #489).
///
/// `classify` used to return `Actor` for ANY registered key without `node` —
/// `substrate_persist`, `witness`, `canonical`, even an empty role set. The
/// readiness gate would then accept a `witness` key as the brain's actor
/// identity, passing while every downstream agency and authorship check operated
/// on a key that `is_actor_role` explicitly rejects.
#[tokio::test]
async fn a_non_actor_infrastructure_role_is_neither_actor_nor_substrate() {
    const W: &str = "a-witness-not-a-brain";
    let w = id_for(W);
    let engine = engine_for("witness-host").await;
    register(&engine, &signer_for(W), &w, "witness").await;

    let v = classify(engine.federation_directory().as_ref(), &w)
        .await
        .expect("classify");
    assert!(
        matches!(v, IdentityVerdict::OtherInfrastructure { .. }),
        "expected OtherInfrastructure, got {v:?} — folding this into `Actor` is what \
         let a witness key pass the readiness gate as a brain"
    );
    assert!(!v.usable_as_node(), "and it still may not BE the node");
}

/// …and the readiness gate refuses it as an agent-carrying node's actor.
#[tokio::test]
async fn provisioning_refuses_a_witness_as_the_brains_actor() {
    const W: &str = "witness-claiming-to-be-a-brain";
    let tmp = std::env::temp_dir().join(format!("ciris-witness-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let w = id_for(W);
    let engine = engine_for("witness-carrier").await;
    register(&engine, &signer_for(W), &w, "witness").await;

    let err =
        ciris_server::node_key::provision_node_identity(&engine, "prov-witness", &tmp, Some(&w))
            .await
            .expect_err("a witness key must not be accepted as the brain's actor identity");
    assert!(
        err.to_string().contains("needs a key that IS an actor"),
        "got: {err}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}
