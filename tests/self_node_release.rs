//! **The owner's own devices** (`FSD/ROSTER_AND_DRIVE_CRUD.md` §2), over the
//! real router: releasing a node, relabelling a device key, and the occurrence
//! list's `revoked` / `include_revoked`.
//!
//! A release is the OWNER's signed `withdraws` of their owner-binding, so the
//! witness is persist's own projection: `nodes_owned_by(owner)` lists the node
//! before and not after. The node you are talking to needs `force_self`, and
//! once released it answers its former owner's session as an unowned node.

#[path = "support/owned_node.rs"]
mod owned_node;

use ciris_server::attestation_reads::AllAttestations as _;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde_json::json;

use ciris_keyring::{MlDsa65SoftwareSigner, PqcSigner as _};
use ciris_persist::federation::admission::{nodes_owned_by, owner_of};
use ciris_persist::federation::types::{
    attestation_type, identity_type, IdentityOccurrence, IdentityOccurrenceRevocation,
};
use ciris_persist::prelude::LocalSigner;

use owned_node::{assert_refused, user_record, Person};

async fn owned(p: &Person) -> Vec<String> {
    nodes_owned_by(p.engine.federation_directory().as_ref(), p.key())
        .await
        .expect("nodes_owned_by")
}

/// A second machine the same person owns: a registered NODE key and the
/// owner-binding `delegates_to(owner → node)` signed with the owner's pen.
async fn second_node(p: &Person, tag: u8) -> String {
    // persist v59 (#1103, CC 2.6.8): the id is `<label>-<fp>` of its own key.
    let key_id = ciris_persist::federation::key_id::derive_key_id(
        &format!("second-node-{tag}"),
        SigningKey::from_bytes(&[tag; 32])
            .verifying_key()
            .as_bytes(),
    );
    let pqc =
        MlDsa65SoftwareSigner::from_seed_bytes(&[tag.wrapping_add(1); 32], format!("{key_id}-pqc"))
            .expect("ML-DSA seed");
    let signer = LocalSigner::from_parts(
        SigningKey::from_bytes(&[tag; 32]),
        key_id.clone(),
        Some(Arc::new(pqc) as Arc<dyn ciris_keyring::PqcSigner>),
        Some(format!("{key_id}-pqc")),
    );
    ciris_server::attest::register_key(
        &p.engine,
        ciris_server::attest::KeySigner::Local(&signer),
        &key_id,
        identity_type::NODE,
        serde_json::Value::Null,
    )
    .await
    .expect("register the second node");
    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    ciris_server::auth::ownership::emit_steward_binding(
        &p.engine,
        &p.owner.signer().await,
        &key_id,
        &scopes,
    )
    .await
    .expect("owner-bind the second node");
    key_id
}

#[tokio::test]
async fn the_owner_releases_another_of_their_nodes() {
    let alice = Person::new("rel-a").await;
    let n2 = second_node(&alice, 0xE0).await;
    let before = owned(&alice).await;
    assert!(before.contains(&n2), "precondition: {before:?}");
    assert!(before.contains(&alice.node_key_id), "{before:?}");

    let (st, v) = alice
        .as_owner("POST", &format!("/v1/self/nodes/{n2}/release"), None)
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(v["released"], true);
    assert_eq!(v["released_self"], false);
    let withdrawn = v["withdrawn"].as_array().expect("withdrawn");
    assert_eq!(withdrawn.len(), 1, "one owner-binding, one withdraws: {v}");

    // The witness is persist's, not the route's.
    let after = owned(&alice).await;
    assert!(!after.contains(&n2), "released node still owned: {after:?}");
    assert!(
        after.contains(&alice.node_key_id),
        "this node untouched: {after:?}"
    );
    assert_eq!(
        owner_of(alice.engine.federation_directory().as_ref(), &n2)
            .await
            .expect("owner_of"),
        None
    );
    // The withdraws is the OWNER's row, not the machine's.
    let wid = withdrawn[0]["withdraws"].as_str().expect("id");
    let row = alice
        .engine
        .federation_directory()
        .attestations_by_all(alice.key())
        .await
        .expect("rows")
        .into_iter()
        .find(|a| a.attestation_id == wid)
        .expect("the withdraws row");
    assert_eq!(row.attestation_type, attestation_type::WITHDRAWS);
    assert_eq!(row.attesting_key_id, alice.key());

    // Released is released: the same call again is not yours to make.
    let r = alice
        .as_owner("POST", &format!("/v1/self/nodes/{n2}/release"), None)
        .await;
    assert_refused(&r, 403, "self.not_your_node");
}

#[tokio::test]
async fn a_node_that_is_not_yours_is_refused_by_one_id() {
    let alice = Person::new("rel-b").await;
    let bob = Person::new("rel-c").await;
    // Bob's machine, even when Alice's node can see whose it is.
    let r = alice
        .as_owner(
            "POST",
            &format!("/v1/self/nodes/{}/release", bob.node_key_id),
            None,
        )
        .await;
    assert_refused(&r, 403, "self.not_your_node");
    // A key nobody has heard of.
    let r = alice
        .as_owner("POST", "/v1/self/nodes/no-such-node/release", None)
        .await;
    assert_refused(&r, 403, "self.not_your_node");
    // Bob's node never lost its owner.
    assert!(owned(&bob).await.contains(&bob.node_key_id));
}

#[tokio::test]
async fn releasing_the_node_you_are_talking_to_needs_force() {
    let alice = Person::new("rel-d").await;
    let path = format!("/v1/self/nodes/{}/release", alice.node_key_id);
    let r = alice.as_owner("POST", &path, None).await;
    assert_refused(&r, 409, "self.release_self_requires_force");
    let r = alice
        .as_owner("POST", &path, Some(json!({ "force_self": false })))
        .await;
    assert_refused(&r, 409, "self.release_self_requires_force");
    assert!(owned(&alice).await.contains(&alice.node_key_id));

    let (st, v) = alice
        .as_owner("POST", &path, Some(json!({ "force_self": true })))
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(v["released_self"], true);
    assert!(!owned(&alice).await.contains(&alice.node_key_id));
    // The node is unowned now: its former owner's session holds no authority
    // here (Clause D fail-closed).
    let r = alice.as_owner("GET", "/v1/families", None).await;
    assert_refused(&r, 403, "family.owner_session_required");
    let r = alice
        .as_owner("POST", &path, Some(json!({ "force_self": true })))
        .await;
    assert_refused(&r, 403, "self.owner_session_required");
}

#[tokio::test]
async fn only_the_owner_themself_may_release() {
    let alice = Person::new("rel-e").await;
    let n2 = second_node(&alice, 0xE4).await;
    let path = format!("/v1/self/nodes/{n2}/release");
    let r = alice.call("POST", &path, None, None).await;
    assert_refused(&r, 401, "self.owner_session_required");
    let guest = alice.stranger_session().await;
    let r = alice.call("POST", &path, Some(&guest), None).await;
    assert_refused(&r, 403, "self.owner_session_required");
    let delegated = alice.delegated_session().await;
    let r = alice.call("POST", &path, Some(&delegated), None).await;
    assert_refused(&r, 403, "self.delegate_may_not_author");
    assert!(owned(&alice).await.contains(&n2), "nothing was released");
}

// ─── Device labels and the occurrence list ──────────────────────────────────

/// Bind a registered device key to `p`'s self (the trusted-local door the
/// occurrence route's core uses).
async fn device(p: &Person, tag: u8) -> String {
    let key_id = format!("{}-phone-{tag}", p.owner.alias);
    let ed = SigningKey::from_bytes(&[tag; 32]);
    let pqc =
        MlDsa65SoftwareSigner::from_seed_bytes(&[tag.wrapping_add(1); 32], format!("{key_id}-pqc"))
            .expect("ML-DSA seed");
    let rec = user_record(
        &key_id,
        &BASE64.encode(ed.verifying_key().to_bytes()),
        &BASE64.encode(pqc.public_key().await.expect("pk")),
    );
    let dir = p.engine.federation_directory();
    dir.put_public_key(rec)
        .await
        .expect("register the device key");
    dir.put_identity_occurrence_local(IdentityOccurrence {
        identity_key_id: p.key().to_owned(),
        occurrence_key_id: key_id.clone(),
        device_class: "phone".to_owned(),
        hardware_attestation: None,
        asserted_at: chrono::Utc::now(),
        valid_until: None,
        encryption_pubkeys: None,
        transport_binding: None,
        persist_row_hash: String::new(),
    })
    .await
    .expect("bind the device");
    key_id
}

fn find<'a>(list: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    list["occurrences"]
        .as_array()?
        .iter()
        .find(|o| o["occurrence_key_id"] == key)
}

/// A node the owner owns but which is not one of their devices (a server, a
/// managed agent) is named the same way (CSD-132, "agents you own").
#[tokio::test]
async fn an_owned_node_is_named_like_a_device() {
    let alice = Person::new("lbl-node").await;
    let n2 = second_node(&alice, 0xD5).await;
    let (st, v) = alice
        .as_owner(
            "POST",
            "/v1/self/occurrence/label",
            Some(json!({ "occurrence_key_id": n2, "label": "echo-speculative" })),
        )
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(v["label"], "echo-speculative");
}

#[tokio::test]
async fn a_device_is_relabelled_and_only_its_owner_reads_the_label() {
    let alice = Person::new("lbl-a").await;
    let phone = device(&alice, 0xD0).await;

    let r = alice
        .as_owner(
            "POST",
            "/v1/self/occurrence/label",
            Some(json!({ "occurrence_key_id": phone, "label": "   " })),
        )
        .await;
    assert_refused(&r, 400, "self.label_empty");
    let r = alice
        .as_owner(
            "POST",
            "/v1/self/occurrence/label",
            Some(json!({ "occurrence_key_id": "not-my-phone", "label": "x" })),
        )
        .await;
    assert_refused(&r, 404, "self.not_your_device");
    let delegated = alice.delegated_session().await;
    let r = alice
        .call(
            "POST",
            "/v1/self/occurrence/label",
            Some(&delegated),
            Some(json!({ "occurrence_key_id": phone, "label": "x" })),
        )
        .await;
    assert_refused(&r, 403, "self.delegate_may_not_author");

    let (st, first) = alice
        .as_owner(
            "POST",
            "/v1/self/occurrence/label",
            Some(json!({ "occurrence_key_id": phone, "label": "Pixel" })),
        )
        .await;
    assert_eq!(st.as_u16(), 200, "{first}");
    assert!(
        first["supersedes"].is_null(),
        "the first label opens the leaf"
    );
    let (st, second) = alice
        .as_owner(
            "POST",
            "/v1/self/occurrence/label",
            Some(json!({ "occurrence_key_id": phone, "label": "Pixel 9" })),
        )
        .await;
    assert_eq!(st.as_u16(), 200, "{second}");
    assert_eq!(
        second["supersedes"], first["attestation_id"],
        "a relabel supersedes the previous head"
    );

    let list = format!("/v1/self/occurrences?identity_key_id={}", alice.key());
    let (st, v) = alice.as_owner("GET", &list, None).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let o = find(&v, &phone).expect("the phone is listed");
    assert_eq!(o["label"], "Pixel 9", "the newest label wins: {v}");
    assert_eq!(o["revoked"], false);
    // CIRISServer#871: whether persist counts the binding from the device's side.
    assert!(
        o["agreed"].is_boolean(),
        "every row says whether it is agreed: {v}"
    );
    // Unauthenticated: the phone is not an announced node, so it is not public
    // at all (CIRISServer#655).
    let (st, v) = alice.call("GET", &list, None, None).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert!(find(&v, &phone).is_none(), "{v}");
    // This (announced) node IS public — and its label is not: the name a person
    // gave a device is never public, whatever the device.
    let node = provision_node_occurrence(&alice).await;
    let (st, v) = alice
        .as_owner(
            "POST",
            "/v1/self/occurrence/label",
            Some(json!({ "occurrence_key_id": node, "label": "Home server" })),
        )
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let (_, v) = alice.as_owner("GET", &list, None).await;
    assert_eq!(find(&v, &node).expect("listed")["label"], "Home server");
    let (_, v) = alice.call("GET", &list, None, None).await;
    let o = find(&v, &node).expect("the announced node is public");
    assert!(
        o["label"].is_null(),
        "no label without the owner's session: {v}"
    );
}

#[tokio::test]
async fn the_occurrence_list_shows_revoked_devices_on_request() {
    let alice = Person::new("occ-a").await;
    let kept = device(&alice, 0xC0).await;
    let lost = device(&alice, 0xC4).await;
    // UNtruncated, as `POST /v1/self/occurrence/revoke` writes it: the fold
    // revokes only when `effective_at >= asserted_at`, and the device was bound
    // with a nanosecond `asserted_at` a moment ago — a millisecond-truncated
    // instant can land BEFORE it and revoke nothing.
    let now = chrono::Utc::now();
    alice
        .engine
        .federation_directory()
        .put_identity_occurrence_revocation_local(IdentityOccurrenceRevocation {
            identity_key_id: alice.key().to_owned(),
            occurrence_key_id: lost.clone(),
            revoked_at: now,
            effective_at: now,
            reason: Some("lost".into()),
            witness_set: vec![kept.clone()],
            persist_row_hash: String::new(),
        })
        .await
        .expect("revoke the lost phone");

    let base = format!("/v1/self/occurrences?identity_key_id={}", alice.key());
    let (_, v) = alice.as_owner("GET", &base, None).await;
    assert!(find(&v, &kept).is_some(), "{v}");
    assert!(
        find(&v, &lost).is_none(),
        "revoked devices are hidden by default: {v}"
    );

    let (_, v) = alice
        .as_owner("GET", &format!("{base}&include_revoked=true"), None)
        .await;
    assert_eq!(find(&v, &kept).expect("kept")["revoked"], false, "{v}");
    assert_eq!(find(&v, &lost).expect("lost")["revoked"], true, "{v}");
}

// ─── Who may read the roster (CIRISServer#655) ──────────────────────────────
//
// The maintainer's ruling (2026-09-25): the roster is public — people must be
// contactable — but not EXPOSED. Announce is PER NODE (each node's wizard asks),
// and the public roster is exactly the devices the person chose to announce,
// that people can contact them through. A stranger sees only occurrences that
// ARE announced nodes; an owner with none announced is indistinguishable from
// an identity nobody has heard of. The owner's own session sees everything.

/// Widen `p`'s owner-binding on THIS node to federation — what `POST
/// /v1/federation/announce` does, with the owner's own pen.
async fn announce(p: &Person) {
    ciris_server::auth::ownership::promote_owner_binding_to_federation(
        &p.engine,
        &p.owner.signer().await,
        &p.node_key_id,
    )
    .await
    .expect("promote the owner-binding to federation");
}

/// This node's own occurrence of `p`'s self (its content occurrence, which
/// edge provisions under the engine key). Returns the occurrence key — THIS
/// node's key.
async fn provision_node_occurrence(p: &Person) -> String {
    let (occ, _how) = ciris_server::backend::provision_engine_occurrence(&p.engine, p.key())
        .await
        .expect("provision the node's content occurrence");
    assert_eq!(
        occ, p.node_key_id,
        "precondition: the occurrence IS this node"
    );
    occ
}

/// A second machine `p` owns that `p` did NOT announce: a registered node key,
/// a SELF-scoped owner-binding, and an occurrence of `p`'s self under it.
async fn unannounced_second_node(p: &Person, tag: u8) -> String {
    // persist v59 (#1103, CC 2.6.8): the id is `<label>-<fp>` of its own key.
    let key_id = ciris_persist::federation::key_id::derive_key_id(
        &format!("quiet-node-{tag}"),
        SigningKey::from_bytes(&[tag; 32])
            .verifying_key()
            .as_bytes(),
    );
    let pqc =
        MlDsa65SoftwareSigner::from_seed_bytes(&[tag.wrapping_add(1); 32], format!("{key_id}-pqc"))
            .expect("ML-DSA seed");
    let signer = LocalSigner::from_parts(
        SigningKey::from_bytes(&[tag; 32]),
        key_id.clone(),
        Some(Arc::new(pqc) as Arc<dyn ciris_keyring::PqcSigner>),
        Some(format!("{key_id}-pqc")),
    );
    ciris_server::attest::register_key(
        &p.engine,
        ciris_server::attest::KeySigner::Local(&signer),
        &key_id,
        identity_type::NODE,
        serde_json::Value::Null,
    )
    .await
    .expect("register the quiet node");
    owned_node::bind_self_scoped(&p.engine, &p.owner.signer().await, &key_id).await;
    p.engine
        .federation_directory()
        .put_identity_occurrence_local(IdentityOccurrence {
            identity_key_id: p.key().to_owned(),
            occurrence_key_id: key_id.clone(),
            // A person's own device (persist v53 S1: a server is not in its
            // owner's self audience).
            device_class: "laptop".to_owned(),
            hardware_attestation: None,
            asserted_at: chrono::Utc::now(),
            valid_until: None,
            encryption_pubkeys: None,
            transport_binding: None,
            persist_row_hash: String::new(),
        })
        .await
        .expect("bind the quiet node as an occurrence");
    assert!(owned(p).await.contains(&key_id), "precondition: owned");
    key_id
}

fn listed(v: &serde_json::Value) -> Vec<String> {
    v["occurrences"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|o| o["occurrence_key_id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn an_unannounced_roster_is_the_owners_alone() {
    let alice = Person::new_unannounced("occ-priv").await;
    let phone = device(&alice, 0xA0).await;
    let node_occ = provision_node_occurrence(&alice).await;
    let path = format!("/v1/self/occurrences?identity_key_id={}", alice.key());

    // The owner sees everything, labelled as the owner's view.
    let (st, v) = alice.as_owner("GET", &path, None).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(v["audience"], "owner", "{v}");
    let mine = listed(&v);
    assert!(mine.contains(&phone) && mine.contains(&node_occ), "{v}");

    // No session, a stranger's session: nothing — not even this node, because
    // Alice did not announce it.
    let (st, anon) = alice.call("GET", &path, None, None).await;
    assert_eq!(st.as_u16(), 200, "{anon}");
    assert!(listed(&anon).is_empty(), "{anon}");
    let guest = alice.stranger_session().await;
    let (_, v) = alice.call("GET", &path, Some(&guest), None).await;
    assert!(listed(&v).is_empty(), "{v}");
    let (_, v) = alice
        .call("GET", &format!("{path}&include_revoked=true"), None, None)
        .await;
    assert!(listed(&v).is_empty(), "include_revoked widens nothing: {v}");

    // THE SAME ANSWER as for an identity nobody has heard of — the read does
    // not reveal that Alice exists.
    let (st, unknown) = alice
        .call(
            "GET",
            "/v1/self/occurrences?identity_key_id=nobody-v1-aaaaaaaaaa",
            None,
            None,
        )
        .await;
    assert_eq!(st.as_u16(), 200, "{unknown}");
    let strip = |mut v: serde_json::Value| {
        v.as_object_mut().expect("object").remove("identity_key_id");
        v
    };
    assert_eq!(strip(anon), strip(unknown));

    // Announcing THIS node makes exactly this node public.
    announce(&alice).await;
    let (_, v) = alice.call("GET", &path, None, None).await;
    assert_eq!(listed(&v), vec![node_occ], "{v}");
}

/// The mixed case: node A announced, node B not. A stranger sees A's
/// occurrence and never B's — nor the phone, which is no node at all.
#[tokio::test]
async fn only_the_announced_nodes_are_public() {
    let alice = Person::new("occ-mixed").await; // node A: announced
    let phone = device(&alice, 0xA4).await;
    let node_a = provision_node_occurrence(&alice).await;
    let node_b = unannounced_second_node(&alice, 0xB6).await;
    let path = format!("/v1/self/occurrences?identity_key_id={}", alice.key());

    let (st, v) = alice.call("GET", &path, None, None).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(v["audience"], "public", "{v}");
    assert_eq!(
        listed(&v),
        vec![node_a.clone()],
        "only the announced node: {v}"
    );
    let (_, v) = alice
        .call("GET", &format!("{path}&include_revoked=true"), None, None)
        .await;
    assert_eq!(listed(&v), vec![node_a.clone()], "{v}");

    // The owner still sees all three.
    let (_, v) = alice.as_owner("GET", &path, None).await;
    let mine = listed(&v);
    for k in [&phone, &node_a, &node_b] {
        assert!(mine.contains(k), "{k} missing from the owner's view: {v}");
    }
}

// ─── 0.5.218: release is an EVICTION (CSD-037) ──────────────────────────────

/// The content-KEM occurrence a claimed machine provisions for its owner,
/// under its node key, with real enc keys (so it is a wrap recipient).
///
/// SIGNED by the owner, the way `add_device` records one: since persist v59 an
/// eviction is the owner's `withdraws` of the occurrence's
/// `identity:occurrence:v1` row, and a trusted-local occurrence has no row to
/// withdraw.
async fn node_occurrence(p: &Person, node_key_id: &str, tag: u8) {
    let owner = p.owner.signer().await;
    let enc = ciris_server::identity::derive_self_enc_pubkeys(&[tag; 32]).expect("enc keys");
    let asserted_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        chrono::Utc::now().timestamp_millis(),
    )
    .expect("now, to the millisecond");
    let envelope = json!({
        "attesting_key_id": p.key(),
        "identity_key_id": p.key(),
        "occurrence_key_id": node_key_id,
        // A person's own device (persist v53 S1: a server is not in its
        // owner's self audience).
        "device_class": "laptop",
        "encryption_pubkeys": {
            "x25519_base64": enc.x25519_base64,
            "ml_kem_768_base64": enc.ml_kem_768_base64,
        },
        "asserted_at": asserted_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "valid_until": serde_json::Value::Null,
        "hardware_attestation": serde_json::Value::Null,
    });
    let (signed_envelope, signature) =
        ciris_verify_core::transport_binding::produce_signed_identity_occurrence(
            &ciris_persist::signing::LocalSelfSigner::new(&owner),
            envelope,
        )
        .await
        .expect("the owner signs the occurrence");
    p.engine
        .federation_directory()
        .put_identity_occurrence(ciris_persist::federation::SignedIdentityOccurrence {
            identity_occurrence: IdentityOccurrence {
                identity_key_id: p.key().to_owned(),
                occurrence_key_id: node_key_id.to_owned(),
                device_class: "laptop".to_owned(),
                hardware_attestation: None,
                asserted_at,
                valid_until: None,
                encryption_pubkeys: Some(enc),
                transport_binding: None,
                persist_row_hash: String::new(),
            },
            attesting_key_id: p.key().to_owned(),
            signed_envelope,
            signature,
        })
        .await
        .expect("the node's content occurrence");
}

async fn active_occurrences(p: &Person) -> Vec<String> {
    p.engine
        .federation_directory()
        .list_identity_occurrences_active(p.key())
        .await
        .expect("active occurrences")
        .into_iter()
        .map(|o| o.occurrence_key_id)
        .collect()
}

/// **(ii) A release revokes the released node's occurrence** — signed, on the
/// surface replication re-publishes — as well as withdrawing its binding.
/// Before 0.5.218 the binding went and the occurrence stayed, so the machine
/// kept being wrapped every new self file.
#[tokio::test]
async fn releasing_a_node_also_revokes_its_occurrence_signed() {
    let alice = Person::new("rel-occ").await;
    let n2 = second_node(&alice, 0xE8).await;
    node_occurrence(&alice, &n2, 0xE9).await;
    assert!(
        active_occurrences(&alice).await.contains(&n2),
        "precondition"
    );
    let dir = alice.engine.federation_directory();
    assert_eq!(
        ciris_server::device_release::released_by_keys(dir.as_ref(), std::slice::from_ref(&n2))
            .await
            .expect("released_by"),
        None,
        "an owned device with a live occurrence is not released"
    );

    let (st, v) = alice
        .as_owner("POST", &format!("/v1/self/nodes/{n2}/release"), None)
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(v["released"], true);
    // The device sees its own release from the rows: it wipes itself and
    // starts over unclaimed (steward, 2026-10-29).
    let released =
        ciris_server::device_release::released_by_keys(dir.as_ref(), std::slice::from_ref(&n2))
            .await
            .expect("released_by")
            .expect("the released device reads its release");
    assert_eq!(released.owner_key_id, alice.key());
    assert_eq!(released.occurrences, vec![n2.clone()]);
    assert_eq!(v["withdrawn"].as_array().map(Vec::len), Some(1), "{v}");
    let revoked = v["occurrences_revoked"]
        .as_array()
        .expect("occurrences_revoked");
    assert_eq!(revoked.len(), 1, "{v}");
    assert_eq!(revoked[0]["occurrence_key_id"], n2.as_str());
    assert_eq!(revoked[0]["attesting_key_id"], alice.key());
    assert!(v["failed"].as_array().is_some_and(Vec::is_empty), "{v}");
    assert!(
        v["history"]
            .as_str()
            .is_some_and(|h| h.contains("Already-shared history stays readable")),
        "{v}"
    );
    assert!(!active_occurrences(&alice).await.contains(&n2));
    // persist v59: the revocation is the owner's signed `withdraws` of the
    // occurrence's `identity:occurrence:v1` row — a row, so it replicates.
    let withdraws_id = revoked[0]["withdraws"].as_str().expect("withdraws id");
    let row = alice
        .engine
        .federation_directory()
        .get_attestation(withdraws_id)
        .await
        .expect("read the withdraws")
        .expect("the withdraws row is held");
    assert_eq!(row.attestation_type, "withdraws", "{row:?}");
    assert_eq!(
        row.attesting_key_id,
        alice.key(),
        "signed by the owner: {row:?}"
    );
    assert_eq!(
        row.attestation_envelope
            .get("references_attestation_id")
            .and_then(|w| w.as_str()),
        revoked[0]["row"].as_str(),
        "it withdraws the occurrence's own row: {row:?}"
    );
}

/// **A former owner's revocations cannot wipe a node someone else owns now**
/// (CC 3.2; census risk 4, the steward's ruling 2026-11-13). Alice releases
/// n2, and her occurrence for it is revoked. Then Bob owns n2. Before 0.5.247
/// the release check asked every owner that ever bound the node, read Alice's
/// revoked occurrence and erased Bob's node.
#[tokio::test]
async fn a_former_owners_release_does_not_wipe_the_current_owners_node() {
    let alice = Person::new("rel-former").await;
    let bob = Person::new("rel-current").await;
    let n2 = second_node(&alice, 0xEA).await;
    node_occurrence(&alice, &n2, 0xEB).await;
    let (st, v) = alice
        .as_owner("POST", &format!("/v1/self/nodes/{n2}/release"), None)
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let dir = alice.engine.federation_directory();
    let mine = std::slice::from_ref(&n2);
    assert_eq!(
        ciris_server::device_release::released_by_keys(dir.as_ref(), mine)
            .await
            .expect("released_by")
            .map(|r| r.owner_key_id),
        Some(alice.key().to_owned()),
        "precondition: Alice's release is read while nobody owns n2"
    );

    // Bob's key is known here, and Bob binds n2.
    dir.put_public_key(bob.owner.key_record())
        .await
        .expect("register Bob's fedID");
    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    ciris_server::auth::ownership::emit_steward_binding(
        &alice.engine,
        &bob.owner.signer().await,
        &n2,
        &scopes,
    )
    .await
    .expect("Bob owner-binds n2");
    assert_eq!(
        owner_of(dir.as_ref(), &n2).await.expect("owner_of"),
        Some(bob.key().to_owned()),
        "precondition: Bob owns n2"
    );

    assert_eq!(
        ciris_server::device_release::released_by_keys(dir.as_ref(), mine)
            .await
            .expect("released_by"),
        None,
        "Alice no longer owns n2; her revoked occurrence must not erase Bob's node"
    );
}

/// **(iii) After an eviction, a new self file carries no wrap to the evicted
/// device — and an OLD one still does** (the honesty half, CC 3.3.6.1: no DEK
/// rotation, no re-encryption of what was already shared).
#[tokio::test]
async fn after_eviction_new_self_files_are_not_wrapped_to_the_evicted_device() {
    let alice = Person::new("rel-wrap").await;
    let here = provision_node_occurrence(&alice).await;
    let n2 = second_node(&alice, 0xEC).await;
    node_occurrence(&alice, &n2, 0xED).await;

    let before = alice
        .engine
        .put_blob_scoped(
            "self",
            Some(alice.key()),
            b"before the theft",
            Some("text/plain"),
            None,
        )
        .await
        .expect("a self file before the eviction");
    assert!(
        before.granted.contains(&n2) && before.granted.contains(&here),
        "precondition: both devices are wrapped: {:?}",
        before.granted
    );

    let (st, v) = alice
        .as_owner("POST", &format!("/v1/self/nodes/{n2}/release"), None)
        .await;
    assert_eq!(st.as_u16(), 200, "{v}");

    let after = alice
        .engine
        .put_blob_scoped(
            "self",
            Some(alice.key()),
            b"after the theft",
            Some("text/plain"),
            None,
        )
        .await
        .expect("a self file after the eviction");
    assert!(
        !after.granted.contains(&n2) && !after.excluded.contains(&n2),
        "a NEW self file names no wrap to the evicted device: {:?} / {:?}",
        after.granted,
        after.excluded
    );
    assert!(
        after.granted.contains(&here),
        "the remaining device is: {:?}",
        after.granted
    );
    use ciris_persist::federation::blobs::BlobStorage as _;
    let backend = alice.engine.sqlite_backend().expect("sqlite");
    let new_recipients = backend
        .list_at_rest_grant_recipients(&after.at_rest_sha256)
        .await
        .expect("grant recipients");
    assert!(
        !new_recipients.contains(&n2),
        "no key_grant to the evicted occurrence on the new file: {new_recipients:?}"
    );
    // What eviction does NOT do, pinned so nobody claims otherwise: the grant
    // on the file shared BEFORE stays.
    let old_recipients = backend
        .list_at_rest_grant_recipients(&before.at_rest_sha256)
        .await
        .expect("grant recipients");
    assert!(
        old_recipients.contains(&n2),
        "already-shared history stays readable by the evicted device (no DEK rotation): \
         {old_recipients:?}"
    );
}
