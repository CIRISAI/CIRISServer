//! **A block refuses the peer** (CIRISServer#1023, #1035 step 1).
//!
//! `PUT /v1/federation/peers/{key_id}/trust` with `{"trust": "blocked"}`, the
//! app's own call, is two acts (CC 3.4, "A node's refusal of a peer", and the
//! teams' answers on #1035):
//!
//! 1. one `config:refused_peer` row about this node naming the peer, made by
//!    persist's producer and read back by persist's `refused_list`;
//! 2. the person leaves every room of exactly two they share with the peer;
//!    a larger room is not left.
//!
//! Until `peer:block` is named the two acts run only when the request asks
//! (`"refuse": true`); the app's plain `{"trust": "blocked"}` saves the label
//! only, as in 0.7.6 (the lead's ruling, 2026-12-22). A second block writes nothing new; any other word withdraws the refusal and
//! rejoins nothing; a delegate may do neither; the answer says what a block
//! does not refuse yet, and the node does not name `peer:block` until it does.
//!
//! One node, no mesh: what crosses nodes is the harness scenario
//! (`harness/scenarios_077/block_scenarios.py`).

#[path = "support/owned_node.rs"]
mod owned_node;

use std::sync::Arc;

use serde_json::json;

use owned_node::{assert_refused, Person};

/// The chat surface over `p`'s node (the block route is on it: a block
/// leaves rooms with the person's pen). One router per test: the rooms host
/// keeps the pair rooms it opened.
fn chat_router(p: &Person) -> axum::Router {
    let data = std::env::temp_dir().join(format!(
        "peer-block-{}-{}-{}",
        p.name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&data).expect("rooms data dir");
    let rooms = ciris_server::rooms::RoomsHost::new(
        Arc::clone(&p.engine),
        data,
        None,
        ciris_server::rooms::Inbox::new(),
    );
    ciris_server::contacts_chat::router(
        Arc::clone(&p.engine),
        Arc::new(ciris_server::gone::edge::identity::LocalSigner),
        p.owner.seed_dir.clone(),
        rooms,
    )
}

/// The peers this node refuses, as persist reads them (`refused_list`):
/// per peer, the refusal rows that stand.
async fn refused(p: &Person) -> std::collections::BTreeMap<String, Vec<String>> {
    ciris_persist::ask::claims::refused_list(p.engine.federation_directory().as_ref(), &p.node_key_id)
        .await
        .expect("refused_list")
        .into_iter()
        .map(|(k, rows)| (k, rows.iter().map(|r| r.hex()).collect()))
        .collect()
}

/// `PUT …/trust`. A `blocked` here asks for the real block explicitly
/// (`"refuse": true`): until `peer:block` is named a plain `blocked` is the
/// label only ([`put_body`] sends one).
async fn put_trust(
    p: &Person,
    router: &axum::Router,
    peer: &str,
    trust: &str,
    bearer: &str,
) -> (axum::http::StatusCode, serde_json::Value) {
    let body = if trust == "blocked" {
        json!({ "trust": trust, "refuse": true })
    } else {
        json!({ "trust": trust })
    };
    put_body(p, router, peer, body, bearer).await
}

async fn put_body(
    p: &Person,
    router: &axum::Router,
    peer: &str,
    body: serde_json::Value,
    bearer: &str,
) -> (axum::http::StatusCode, serde_json::Value) {
    p.call_on(
        router.clone(),
        "PUT",
        &format!("/v1/federation/peers/{peer}/trust"),
        Some(bearer),
        Some(body),
    )
    .await
}

#[tokio::test]
async fn a_block_refuses_the_peer_and_leaves_the_room_of_two_only() {
    let alice = Person::new("block-alice").await;
    let bob = Person::new("block-bob").await;
    alice.knows(&bob).await;
    let chat = chat_router(&alice);

    // A chat of two with Bob (founded and held here; no mesh, so the
    // invitation may not leave), and a room that is not a room of two.
    let (st, pair) = alice
        .call_on(chat.clone(), "POST", "/v1/chat", Some(&alice.bearer), Some(json!({ "key_id": bob.key() })))
        .await;
    assert_eq!(st.as_u16(), 200, "open the chat of two: {pair}");
    let pair_room = pair["community_id"].as_str().expect("community_id").to_owned();
    let (st, other) = alice
        .call_on(chat.clone(), "POST", "/v1/communities", Some(&alice.bearer), Some(json!({ "name": "three" })))
        .await;
    assert_eq!(st.as_u16(), 201, "found a room: {other}");
    let other_room = other["community_id"].as_str().expect("community_id").to_owned();

    // Block.
    let (st, got) = put_trust(&alice, &chat, bob.key(), "blocked", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "block: {got}");
    assert_eq!(got["data"]["key_id"], json!(bob.key()), "{got}");
    assert_eq!(got["data"]["trust"], json!("blocked"), "{got}");
    assert_eq!(got["data"]["refused"], json!(true), "{got}");
    assert_eq!(got["block"]["refused"], json!(true), "{got}");
    assert_eq!(got["block"]["already_refused"], json!(false), "{got}");
    let not_yet: Vec<&str> = got["block"]["not_yet"]
        .as_array()
        .expect("not_yet")
        .iter()
        .filter_map(|g| g["what"].as_str())
        .collect();
    assert_eq!(
        not_yet,
        ["invitation", "contact_request", "direct_link"],
        "the answer says what a block does not refuse yet: {got}"
    );
    assert!(
        got["block"]["not_yet"][1]["why"].as_str().is_some_and(|w| w.contains("CC 3.4")),
        "the contact request's gap cites CC 3.4: {got}"
    );
    assert_eq!(got["block"]["held_invitations"], json!([]), "no invitation is held here: {got}");
    let rows = got["block"]["refusal_rows"].as_array().expect("refusal_rows").clone();
    assert_eq!(rows.len(), 1, "one refusal row: {got}");
    let left: Vec<String> = got["block"]["left_rooms"]
        .as_array()
        .expect("left_rooms")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    assert!(left.contains(&pair_room), "the chat of two is left: {got}");
    assert!(!left.contains(&other_room), "a room that is not of two is not left: {got}");

    // Persist reads one refusal of Bob, the row the route named.
    let held = refused(&alice).await;
    assert_eq!(held.get(bob.key()).map(Vec::len), Some(1), "persist's refused_list: {held:?}");
    assert_eq!(json!(held[bob.key()][0]), rows[0], "the row persist reads is the row written");

    // The room list no longer carries the chat of two; the other room stays.
    let (st, list) = alice.call_on(chat.clone(), "GET", "/v1/communities", Some(&alice.bearer), None).await;
    assert_eq!(st.as_u16(), 200, "{list}");
    let ids: Vec<&str> = list["communities"]
        .as_array()
        .expect("communities")
        .iter()
        .filter_map(|c| c["community_id"].as_str())
        .collect();
    assert!(!ids.contains(&pair_room.as_str()), "the chat of two is still listed: {list}");
    assert!(ids.contains(&other_room.as_str()), "the other room is gone: {list}");
}

/// The app's plain request, while `peer:block` is not named: the label only,
/// as in 0.7.6. No refusal, no room left; the state says the label is no
/// refusal (`refused: false`).
#[tokio::test]
async fn a_plain_block_is_the_label_only() {
    let alice = Person::new("block-plain-alice").await;
    let bob = Person::new("block-plain-bob").await;
    alice.knows(&bob).await;
    let chat = chat_router(&alice);
    let (st, pair) = alice
        .call_on(chat.clone(), "POST", "/v1/chat", Some(&alice.bearer), Some(json!({ "key_id": bob.key() })))
        .await;
    assert_eq!(st.as_u16(), 200, "open the chat of two: {pair}");
    let pair_room = pair["community_id"].as_str().expect("community_id").to_owned();

    let (st, got) = put_body(&alice, &chat, bob.key(), json!({ "trust": "blocked" }), &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "plain block: {got}");
    assert_eq!(got["data"]["refused"], json!(false), "{got}");
    assert_eq!(got["block"]["refused"], json!(false), "{got}");
    assert!(got["block"].get("left_rooms").is_none(), "a plain block left rooms: {got}");
    assert!(refused(&alice).await.is_empty(), "a plain block wrote a refusal");
    let (st, list) = alice.call_on(chat.clone(), "GET", "/v1/communities", Some(&alice.bearer), None).await;
    assert_eq!(st.as_u16(), 200, "{list}");
    assert!(
        list["communities"]
            .as_array()
            .expect("communities")
            .iter()
            .any(|c| c["community_id"] == json!(pair_room)),
        "a plain block left the chat of two: {list}"
    );

    // `"refuse": false` is the same plain label.
    let (st, got) = put_body(&alice, &chat, bob.key(), json!({ "trust": "blocked", "refuse": false }), &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "{got}");
    assert!(refused(&alice).await.is_empty(), "refuse:false wrote a refusal");
}

/// Unblocking withdraws a standing refusal whatever the body says; a plain
/// `blocked` over it leaves it standing.
#[tokio::test]
async fn a_plain_block_leaves_a_refusal_standing_and_an_unblock_lifts_it() {
    let alice = Person::new("block-mixed-alice").await;
    let bob = Person::new("block-mixed-bob").await;
    alice.knows(&bob).await;
    let chat = chat_router(&alice);
    let (st, _) = put_trust(&alice, &chat, bob.key(), "blocked", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200);
    let (st, got) = put_body(&alice, &chat, bob.key(), json!({ "trust": "blocked" }), &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "{got}");
    assert_eq!(got["data"]["refused"], json!(true), "{got}");
    assert_eq!(refused(&alice).await.get(bob.key()).map(Vec::len), Some(1), "a plain block lifted the refusal");
    let (st, got) = put_body(&alice, &chat, bob.key(), json!({ "trust": "untrusted", "refuse": true }), &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "{got}");
    assert!(refused(&alice).await.get(bob.key()).is_none(), "an unblock left the refusal standing");
}

#[tokio::test]
async fn a_second_block_writes_nothing_and_an_unblock_withdraws() {
    let alice = Person::new("block-twice-alice").await;
    let bob = Person::new("block-twice-bob").await;
    alice.knows(&bob).await;
    let chat = chat_router(&alice);

    let (st, first) = put_trust(&alice, &chat, bob.key(), "blocked", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "first block: {first}");
    let (st, second) = put_trust(&alice, &chat, bob.key(), "blocked", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "second block: {second}");
    assert_eq!(second["block"]["already_refused"], json!(true), "{second}");
    assert_eq!(second["block"]["refusal_rows"], first["block"]["refusal_rows"], "no second row");
    assert_eq!(refused(&alice).await.get(bob.key()).map(Vec::len), Some(1), "one refusal stands");

    // Unblock: any other word withdraws the refusal.
    let (st, un) = put_trust(&alice, &chat, bob.key(), "trusted", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "unblock: {un}");
    assert_eq!(un["block"]["refused"], json!(false), "{un}");
    assert_eq!(un["block"]["withdrawn_rows"], first["block"]["refusal_rows"], "{un}");
    assert_ne!(un["data"]["trust"], json!("blocked"), "{un}");
    assert!(refused(&alice).await.get(bob.key()).is_none(), "the refusal still stands after an unblock");

    // A second unblock has nothing to withdraw.
    let (st, again) = put_trust(&alice, &chat, bob.key(), "trusted", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200, "{again}");
    assert_eq!(again["block"]["withdrawn_rows"], json!([]), "{again}");
}

#[tokio::test]
async fn a_delegate_may_not_block() {
    let alice = Person::new("block-delegate-alice").await;
    let bob = Person::new("block-delegate-bob").await;
    alice.knows(&bob).await;
    let chat = chat_router(&alice);
    let delegate = alice.delegated_session().await;

    let got = put_trust(&alice, &chat, bob.key(), "blocked", &delegate).await;
    assert_refused(&got, 403, "peer.block_delegation_denied");
    assert!(refused(&alice).await.is_empty(), "a refused block wrote a refusal");

    // Nor lift the owner's block.
    let (st, _) = put_trust(&alice, &chat, bob.key(), "blocked", &alice.bearer).await;
    assert_eq!(st.as_u16(), 200);
    let got = put_trust(&alice, &chat, bob.key(), "trusted", &delegate).await;
    assert_refused(&got, 403, "peer.block_delegation_denied");
    assert_eq!(refused(&alice).await.get(bob.key()).map(Vec::len), Some(1), "a delegate lifted the block");
}

#[tokio::test]
async fn a_block_names_a_known_peer_and_not_oneself() {
    let alice = Person::new("block-gates-alice").await;
    let chat = chat_router(&alice);

    let (st, got) = put_trust(&alice, &chat, "no-such-peer", "blocked", &alice.bearer).await;
    assert_eq!(st.as_u16(), 404, "{got}");
    assert_eq!(got["error"], json!("PEER_NOT_FOUND"), "{got}");

    let got = put_trust(&alice, &chat, alice.key(), "blocked", &alice.bearer).await;
    assert_refused(&got, 400, "peer.block_self");

    let got = put_trust(&alice, &chat, alice.key(), "bestie", &alice.bearer).await;
    assert_refused(&got, 400, "peer.trust_malformed");
    assert!(refused(&alice).await.is_empty());
}

/// Not named while a block still lets an invitation, a contact request or a
/// direct link through (`peer_block::NOT_YET`): the app's text would promise
/// more than the node does (CIRISServer#1023).
#[tokio::test]
async fn the_node_does_not_name_peer_block_yet() {
    let alice = Person::new("block-word-alice").await;
    let declared = ciris_server::conformance::declared(&alice.engine).await;
    assert!(
        !declared.features.iter().any(|f| f == "peer:block"),
        "features: {:?}",
        declared.features
    );
}
