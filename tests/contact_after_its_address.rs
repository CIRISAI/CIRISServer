//! 0.7.14 — **a contact is taken over on a person's other device, also where an
//! address of theirs came first** (found by the agent's test of a second device,
//! 2027-01-01). A device tells the others where a contact's are
//! (`src/rooms/addresses.rs`), and that address read like a contact taken over
//! long ago: nobody was told where the contact came from, and this device was
//! made known to them at the next timed pass only.
//!
//! `cargo test --test contact_after_its_address -- --nocapture`

mod rooms_support;

use ciris_persist::federation::edition2::contact::{ContactKind, DialHints};
use serde_json::{json, Value};

async fn source_of(a: &rooms_support::Node, contact: &str) -> Value {
    let (st, v) = a.get("/v1/contacts").await;
    assert_eq!(st, 200, "{v}");
    let one = v["contacts"].as_array().into_iter().flatten().find(|c| c["key_id"] == json!(contact)).cloned();
    one.unwrap_or_else(|| panic!("the contact is not listed: {v}"))["source"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_is_taken_over_though_its_address_was_here_first() {
    let a = rooms_support::node("ada", 71, None).await;
    let b = rooms_support::node("ben", 72, None).await;
    a.claimed.as_ref().expect("claimed");
    // The person's word on a contact, as it comes from another device of theirs,
    // and nothing else of it here.
    a.rooms.address_to_contact(&a.pen, &b.person, None).await.expect("the binding for the contact");
    let hint = DialHints {
        node: b.node_key.clone(),
        transport_identity: vec![7; 64],
        hints: Vec::new(),
        identity: Some(b.person.clone()),
        kind: Some(ContactKind::User),
        recorded_at_ms: chrono::Utc::now().timestamp_millis(),
    };
    let dir = a.engine.federation_directory();
    dir.put_dial_hints(&hint).await.expect("the address");
    assert!(source_of(&a, &b.person).await.is_null(), "an address alone is a contact from before, whose source nobody knows");

    // Told by another device: noted, and the contact is taken over as one.
    a.rooms.note_came_by_address(&a.person, &b.person).await;
    // Whose node it is has to be known here for a contact without a code.
    let from = b.engine.federation_directory();
    for id in from.edition2_statement_ids_since(None, 10_000).await.expect("b's statements") {
        let raw: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
        let st = from.edition2_statement(&raw).await.expect("read").expect("held");
        if a.engine.put_edition2_statement(&st, None).await.is_err() {
            let _ = a.engine.submit_voice(&st).await;
        }
    }
    let source = source_of(&a, &b.person).await;
    assert_eq!(source["how"], json!("other_device"), "{source}");
    // Once: it is a contact like the others from here on.
    let at = source["at"].clone();
    assert_eq!(source_of(&a, &b.person).await["at"], at);
}
