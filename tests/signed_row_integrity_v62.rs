//! 0.6 rev 16 — the release gate `signed-row-integrity`, rebuilt on persist 62.
//!
//! Every row the server signs and puts, on its own paths, is read back from the
//! node's store and:
//!
//! 1. its signer's key is the one the held `key:record` of `iss` carries, and the
//!    statement reads **Valid** under Verify's edition-2 reader
//!    (`verify_row_statement`, the reader persist's statement door runs);
//! 2. **refused when tampered**: a payload member changed under the original
//!    signature, or one signature byte flipped, reads Invalid, and persist's
//!    statement door (`edition2::ingest::put_statement`) refuses it.
//!
//! The paths: the claim (the node's and the person's `key:record`, the owner
//! binding's two voices), a public room (its founding rows, a message, a reply,
//! a reaction, an inline file and a `file:v1` row), and the agent's deferral
//! rows (request, the owner's approved response, two amendment links).
//!
//! `cargo test --test signed_row_integrity_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use base64::Engine as _;
use ciris_crypto::composite::CompositePublicKey;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_server::agent_deferral as d;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, thumbprint, verify_row_statement, Verdict};
use serde_json::json;
use std::collections::BTreeMap;

/// The kid (protected header label 4) a statement names.
fn kid_of(st: &[u8]) -> [u8; 32] {
    ciris_persist::federation::edition2::ingest::statement_kid(st).expect("a statement names its kid")
}

/// `(protected, unprotected, payload, signature)` of a tag-18 `COSE_Sign1`.
fn parts(st: &[u8]) -> (Vec<u8>, Value, Vec<u8>, Vec<u8>) {
    let Value::Tag(18, inner) = cde::decode(st).expect("CDE") else {
        panic!("not a COSE_Sign1")
    };
    let Value::Array(a) = *inner else { panic!("COSE_Sign1 is not an array") };
    let b = |v: &Value| match v {
        Value::Bytes(b) => b.clone(),
        other => panic!("not bytes: {other:?}"),
    };
    (b(&a[0]), a[1].clone(), b(&a[2]), b(&a[3]))
}

fn reassemble(protected: Vec<u8>, unprotected: Value, payload: Vec<u8>, sig: Vec<u8>) -> Vec<u8> {
    cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            unprotected,
            Value::Bytes(payload),
            Value::Bytes(sig),
        ])),
    ))
}

/// The payload with `asserted_at` moved by one millisecond, re-encoded
/// deterministically: a well-formed statement whose signature no longer covers it.
fn tamper_payload(st: &[u8]) -> Vec<u8> {
    let (p, u, payload, sig) = parts(st);
    let Value::Map(mut m) = cde::decode(&payload).expect("payload CDE") else {
        panic!("payload is not a map")
    };
    let mut moved = false;
    for (k, v) in m.iter_mut() {
        if matches!(k, Value::Text(t) if t == "asserted_at") {
            if let Value::Uint(n) = v {
                *n += 1;
                moved = true;
            }
        }
    }
    assert!(moved, "every row payload carries asserted_at");
    reassemble(p, u, cde::encode(&Value::Map(m)), sig)
}

/// One byte of the composite signature flipped (the Ed25519 tail).
fn tamper_signature(st: &[u8]) -> Vec<u8> {
    let (p, u, payload, mut sig) = parts(st);
    let n = sig.len() - 1;
    sig[n] ^= 0x01;
    reassemble(p, u, payload, sig)
}

/// The composite key the held `key:record` of `key_id` carries.
async fn held_key(dir: &dyn FederationDirectory, key_id: &str) -> CompositePublicKey {
    let h = ciris_server::held_key::held(dir, key_id)
        .await
        .expect("read key:record")
        .unwrap_or_else(|| panic!("no key:record held for {key_id}"));
    CompositePublicKey::from_halves(&h.ml_dsa_65, &h.ed25519).expect("composite key")
}

/// Every statement of a row id (hex).
async fn voices(dir: &dyn FederationDirectory, hex_id: &str) -> Vec<Vec<u8>> {
    let raw: [u8; 32] = hex::decode(hex_id)
        .unwrap_or_else(|e| panic!("row id {hex_id}: {e}"))
        .try_into()
        .unwrap_or_else(|_| panic!("row id {hex_id} is not 32 bytes"));
    dir.edition2_voices(&RowId(raw)).await.expect("edition2_voices")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_row_the_server_signs_verifies_and_a_tampered_copy_is_refused() {
    let a = rooms_support::node("sri", 0x6a, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let dir = a.engine.federation_directory();
    let dir: &dyn FederationDirectory = dir.as_ref();

    // (path, statement) for every row the server signed on the way.
    let mut rows: Vec<(String, Vec<u8>)> = Vec::new();

    // The claim: both key records and the owner binding's voices.
    for (what, key) in [("node key:record", &a.node_key), ("person key:record", &a.person)] {
        let st = dir.edition2_statements_about("key:record", key).await.expect("key:record");
        assert!(!st.is_empty(), "{what} is held");
        rows.extend(st.into_iter().map(|s| (what.to_owned(), s)));
    }
    let family = ciris_verify_core::namespace_match::family_id(ciris_server::auth::ownership::OWNERSHIP_FAMILY);
    let owned = ciris_persist::ask::rows::rows_about_in_family(dir, &family, &a.node_key)
        .await
        .expect("ownership rows");
    assert!(!owned.is_empty(), "the owner binding is held");
    for id in owned {
        let vs = dir.edition2_voices(&id).await.expect("voices");
        assert_eq!(vs.len(), 2, "the owner binding has the owner's voice and the node's");
        rows.extend(vs.into_iter().map(|s| ("owner binding".to_owned(), s)));
    }

    // A public room: its founding, a message, a reply, a reaction, an inline
    // file in a message, a file:v1 row.
    let (st, room) = a.post("/v1/communities", json!({"name": "integrity", "private": false})).await;
    assert_eq!(st.as_u16(), 201, "found: {room}");
    let id = room["community_id"].as_str().expect("community_id").to_owned();
    if hex::decode(&id).is_ok_and(|b| b.len() == 32) {
        for s in voices(dir, &id).await {
            rows.push(("room founding".to_owned(), s));
        }
    }
    let msgs = format!("/v1/chat/{id}/messages");
    let (st, m1) = a.post(&msgs, json!({"body": "hello"})).await;
    assert_eq!(st.as_u16(), 200, "send: {m1}");
    let m1 = m1["attestation_id"].as_str().unwrap().to_owned();
    let mut room_rows = vec![("room message", m1.clone())];
    let (st, r) = a.post(&msgs, json!({"body": "a reply", "reply_to": m1})).await;
    assert_eq!(st.as_u16(), 200, "reply: {r}");
    room_rows.push(("room reply", r["attestation_id"].as_str().unwrap().to_owned()));
    let (st, r) = a.post(&msgs, json!({"reaction": "+1", "reply_to": m1})).await;
    assert_eq!(st.as_u16(), 200, "reaction: {r}");
    room_rows.push(("room reaction", r["attestation_id"].as_str().unwrap().to_owned()));
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"inline bytes");
    let (st, r) = a
        .post(&msgs, json!({"file": {"name": "a.txt", "mime": "text/plain", "data_base64": b64}}))
        .await;
    assert_eq!(st.as_u16(), 200, "inline file: {r}");
    room_rows.push(("room inline file", r["attestation_id"].as_str().unwrap().to_owned()));
    let (st, r) = a
        .post(
            &format!("/v1/chat/{id}/files"),
            json!({"name": "notes.txt", "format": "text/plain", "data_base64": b64}),
        )
        .await;
    assert_eq!(st.as_u16(), 201, "file:v1: {r}");
    room_rows.push(("room file:v1", r["attestation_id"].as_str().unwrap().to_owned()));
    for (what, hex_id) in room_rows {
        let vs = voices(dir, &hex_id).await;
        assert!(!vs.is_empty(), "{what} {hex_id} is held");
        rows.extend(vs.into_iter().map(|s| (what.to_owned(), s)));
    }

    // The agent's deferral rows: request, the owner's approved response, two
    // amendment links.
    let reason = "11".repeat(32);
    let amendment = "ab".repeat(32);
    let req = d::emit_deferral_request(&a.engine, "integrity-1", &reason, None).await.expect("request");
    let resp = d::sign_deferral_response(&a.engine, &a.pen, &req, true, Some(&amendment))
        .await
        .expect("approved response");
    let am1 = d::emit_identity_amendment(&a.engine, &amendment, &resp, None).await.expect("amendment 1");
    let am2 = d::emit_identity_amendment(&a.engine, &amendment, &resp, Some(&am1))
        .await
        .expect("amendment 2");
    for (what, hex_id) in [
        ("deferral request", &req),
        ("deferral response", &resp),
        ("identity amendment", &am1),
        ("identity amendment (prev)", &am2),
    ] {
        let vs = voices(dir, hex_id).await;
        assert!(!vs.is_empty(), "{what} {hex_id} is held");
        rows.extend(vs.into_iter().map(|s| (what.to_owned(), s)));
    }

    // 1. Valid under the signer's held key; 2. refused when tampered.
    let mut checked = 0usize;
    for (what, st) in &rows {
        let kid = kid_of(st);
        let iss = identity_ref(&kid);
        let key = held_key(dir, &iss).await;
        assert_eq!(thumbprint(&key), kid, "{what}: the held key of {iss} is the key its kid names");
        let mut keys = BTreeMap::new();
        keys.insert(kid, key);
        match verify_row_statement(st, &keys) {
            Verdict::Valid(v) => assert_eq!(v.iss, iss, "{what}: iss is the signer"),
            other => panic!("{what} ({iss}) must read Valid: {other:?}"),
        }
        for (how, bad) in [("payload", tamper_payload(st)), ("signature", tamper_signature(st))] {
            assert!(
                matches!(verify_row_statement(&bad, &keys), Verdict::Invalid(_)),
                "{what}: a tampered {how} must read Invalid"
            );
            let put = ciris_persist::federation::edition2::ingest::put_statement(dir, &bad, None, "local").await;
            match put {
                Err(e) => println!("{what}: tampered {how} refused by persist's door: {e}"),
                Ok(o) => panic!("{what}: persist's door admitted a tampered {how}: {o:?}"),
            }
        }
        checked += 1;
    }
    let mut kinds: Vec<&str> = rows.iter().map(|(w, _)| w.as_str()).collect();
    kinds.dedup();
    println!("{checked} statements verified and refused when tampered: {kinds:?}");
    for want in [
        "node key:record",
        "person key:record",
        "owner binding",
        "room message",
        "room reply",
        "room reaction",
        "room inline file",
        "room file:v1",
        "deferral request",
        "deferral response",
        "identity amendment",
        "identity amendment (prev)",
    ] {
        assert!(kinds.contains(&want), "{want} was not checked: {kinds:?}");
    }
    assert!(checked >= 13, "{checked} statements");
    let _ = std::fs::remove_dir_all(&a.home);
}
