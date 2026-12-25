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
//! The two acts run only when the request asks (`"refuse": true`); a plain
//! `{"trust": "blocked"}`, which the apps up to 0.7.2 send, saves the label
//! only. A second block writes nothing new; any other word withdraws the
//! refusal and rejoins nothing; a delegate may do neither; the answer names
//! what a block does not refuse (nothing since Persist 63.4.0), and the node
//! names `peer:block`.
//!
//! On `rooms_support` (a claimed node with its owner session and the chat
//! router, where `peer_block::routes` is mounted), no mesh: what crosses
//! nodes is `peer_block_gate_v62` and the harness scenario
//! (CIRISHarness). The peer is a second node's
//! person, whose record is given to the first node as a contact's would be.
//!
//! The unblocks run persist's withdrawal door (about 1 MB of stack in a debug
//! build): run on a larger thread if libtest's 2 MiB overflows.

mod rooms_support;

#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use serde_json::{json, Value};

use rooms_support::Node;

/// One at a time: a node sets the process's `CIRIS_HOME` when it is made
/// (`rooms_support::node_inner`), and two tests making nodes at once would
/// cross them.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Assert a refusal's status AND its stable id.
#[track_caller]
fn assert_refused(got: &(axum::http::StatusCode, Value), status: u16, id: &str) {
    assert_eq!(
        (got.0.as_u16(), got.1["reason_id"].as_str()),
        (status, Some(id)),
        "expected {status} {id}, got {} {}",
        got.0,
        got.1
    );
}

/// Two claimed nodes, no mesh: `a` holds `b`'s person record (the trust route
/// answers 404 for a person the node does not hold).
async fn two(a_name: &'static str, a_seed: u8, b_name: &'static str, b_seed: u8) -> (Node, Node) {
    let a = rooms_support::node(a_name, a_seed, None).await;
    let b = rooms_support::node(b_name, b_seed, None).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    knows(&a, &b).await;
    (a, b)
}

/// Give `on` the person record of `of`, as a contact's node would hold it.
async fn knows(on: &Node, of: &Node) {
    let dir = on.engine.federation_directory();
    if dir.lookup_public_key(&of.person).await.expect("lookup").is_some() {
        return;
    }
    // Edition 2 takes a key as its signed statement through the row door
    // (`put_public_key` is retired, `Unsupported`); the admitted record is
    // what `lookup_public_key` then reads.
    let sts = of
        .engine
        .federation_directory()
        .edition2_statements_about("key:record", &of.person)
        .await
        .expect("read the person's key record");
    assert!(!sts.is_empty(), "{} holds no key record of its person", of.name);
    for st in &sts {
        on.engine
            .put_edition2_statement(st, None)
            .await
            .expect("admit the person's key record");
    }
    assert!(
        dir.lookup_public_key(&of.person).await.expect("lookup").is_some(),
        "{} still does not hold {}'s person after admitting its key record",
        on.name,
        of.name
    );
}

/// The peers this node refuses, as persist reads them (`refused_list`, with
/// the node's id as persist's door uses it): per peer, the refusal rows that
/// stand.
async fn refused(n: &Node) -> std::collections::BTreeMap<String, Vec<String>> {
    ciris_persist::ask::claims::refused_list(n.engine.federation_directory().as_ref(), &n.node_key)
        .await
        .expect("refused_list")
        .into_iter()
        .map(|(k, rows)| (k, rows.iter().map(|r| r.hex()).collect()))
        .collect()
}

/// `PUT …/trust`. A `blocked` here asks for the real block explicitly
/// (`"refuse": true`): a plain `blocked` is the
/// label only ([`put_body`] sends one).
async fn put_trust(n: &Node, peer: &str, trust: &str, bearer: &str) -> (axum::http::StatusCode, Value) {
    let body = if trust == "blocked" {
        json!({ "trust": trust, "refuse": true })
    } else {
        json!({ "trust": trust })
    };
    put_body(n, peer, body, bearer).await
}

async fn put_body(n: &Node, peer: &str, body: Value, bearer: &str) -> (axum::http::StatusCode, Value) {
    rooms_support::call(&n.chat, "PUT", &format!("/v1/federation/peers/{peer}/trust"), Some(bearer), Some(body)).await
}

/// A DELEGATED session (`dgrant:`) for `n`'s owner: the owner's role, an
/// actor set. Persist 63 reads no `delegates_to` row, so the node refuses
/// such a bearer at the session (`resolve_bearer`), before any route runs.
fn delegated_session(n: &Node) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    ciris_server::auth::session::register_delegated_grant(ciris_server::auth::session::DelegatedGrant {
        owner_wa_id: format!("wa-{}", n.name),
        owner_role: ciris_server::auth::roles::UserRole::SystemAdmin,
        owner_key_id: n.person.clone(),
        client_id: format!("{}-helper", n.name),
        scope: "owner:act-on-behalf".to_string(),
        expires_at: now + 600,
        issued_at: now,
        purpose: Some("a helper".to_string()),
        attestation_id: None,
        constraints: ciris_server::auth::session::DelegationConstraints::default(),
    })
}

fn ids(list: &Value) -> Vec<String> {
    list["communities"]
        .as_array()
        .expect("communities")
        .iter()
        .filter_map(|c| c["community_id"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_refuses_the_peer_and_leaves_the_room_of_two_only() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (alice, bob) = two("pb-alice", 0x41, "pb-bob", 0x42).await;

    // A chat of two with Bob (founded and held here; no mesh, so the
    // invitation may not leave), and a room that is not a room of two.
    let (st, pair) = alice.post("/v1/chat", json!({ "key_id": bob.person })).await;
    assert_eq!(st.as_u16(), 200, "open the chat of two: {pair}");
    let pair_room = pair["community_id"].as_str().expect("community_id").to_owned();
    let (st, other) = alice.post("/v1/communities", json!({ "name": "three" })).await;
    assert_eq!(st.as_u16(), 201, "found a room: {other}");
    let other_room = other["community_id"].as_str().expect("community_id").to_owned();

    // Block.
    let (st, got) = put_trust(&alice, &bob.person, "blocked", &alice.token).await;
    assert_eq!(st.as_u16(), 200, "block: {got}");
    assert_eq!(got["data"]["key_id"], json!(bob.person), "{got}");
    assert_eq!(got["data"]["trust"], json!("blocked"), "{got}");
    assert_eq!(got["data"]["refused"], json!(true), "{got}");
    assert_eq!(got["block"]["refused"], json!(true), "{got}");
    assert_eq!(got["block"]["already_refused"], json!(false), "{got}");
    assert_eq!(got["block"]["not_yet"], json!([]), "a block that asks refuses all of it: {got}");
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
    assert_eq!(got["block"]["still_together"], json!([]), "Bob is in no larger room of Alice's: {got}");

    // Persist reads one refusal of Bob, the row the route named.
    let held = refused(&alice).await;
    assert_eq!(held.get(&bob.person).map(Vec::len), Some(1), "persist's refused_list: {held:?}");
    assert_eq!(json!(held[&bob.person][0]), rows[0], "the row persist reads is the row written");

    // Bob is in the list of those blocked here, with when.
    let (st, list) = alice.get("/v1/self/blocked").await;
    assert_eq!(st.as_u16(), 200, "{list}");
    assert_eq!(list["total"], json!(1), "{list}");
    assert_eq!(list["blocked"][0]["key_id"], json!(bob.person), "{list}");
    assert_eq!(list["blocked"][0]["refusal_rows"][0], rows[0], "{list}");
    assert!(list["blocked"][0]["since"].as_str().is_some_and(|s| s.starts_with("20")), "{list}");
    let (st, _) = rooms_support::call(&alice.chat, "GET", "/v1/self/blocked", None, None).await;
    assert_eq!(st.as_u16(), 401, "the list is the owner's");

    // The room list no longer carries the chat of two; the other room stays.
    let (st, list) = alice.get("/v1/communities").await;
    assert_eq!(st.as_u16(), 200, "{list}");
    let listed = ids(&list);
    assert!(!listed.contains(&pair_room), "the chat of two is still listed: {list}");
    assert!(listed.contains(&other_room), "the other room is gone: {list}");
}

/// The plain request of the apps up to 0.7.2: the label only, as in 0.7.6. No refusal, no room left; the state says the label is no
/// refusal (`refused: false`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_block_is_the_label_only() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (alice, bob) = two("pb-plain-alice", 0x43, "pb-plain-bob", 0x44).await;
    let (st, pair) = alice.post("/v1/chat", json!({ "key_id": bob.person })).await;
    assert_eq!(st.as_u16(), 200, "open the chat of two: {pair}");
    let pair_room = pair["community_id"].as_str().expect("community_id").to_owned();

    let (st, got) = put_body(&alice, &bob.person, json!({ "trust": "blocked" }), &alice.token).await;
    assert_eq!(st.as_u16(), 200, "plain block: {got}");
    assert_eq!(got["data"]["refused"], json!(false), "{got}");
    assert_eq!(got["block"]["refused"], json!(false), "{got}");
    assert!(got["block"].get("left_rooms").is_none(), "a plain block left rooms: {got}");
    assert!(refused(&alice).await.is_empty(), "a plain block wrote a refusal");
    let (st, list) = alice.get("/v1/communities").await;
    assert_eq!(st.as_u16(), 200, "{list}");
    assert!(ids(&list).contains(&pair_room), "a plain block left the chat of two: {list}");

    // `"refuse": false` is the same plain label.
    let (st, got) = put_body(&alice, &bob.person, json!({ "trust": "blocked", "refuse": false }), &alice.token).await;
    assert_eq!(st.as_u16(), 200, "{got}");
    assert!(refused(&alice).await.is_empty(), "refuse:false wrote a refusal");
    let (_, list) = alice.get("/v1/self/blocked").await;
    assert_eq!(list["total"], json!(0), "a label refuses nobody: {list}");
}

/// Unblocking withdraws a standing refusal whatever the body says; a plain
/// `blocked` over it leaves it standing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_block_leaves_a_refusal_standing_and_an_unblock_lifts_it() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (alice, bob) = two("pb-mixed-alice", 0x45, "pb-mixed-bob", 0x46).await;
    let (st, _) = put_trust(&alice, &bob.person, "blocked", &alice.token).await;
    assert_eq!(st.as_u16(), 200);
    let (st, got) = put_body(&alice, &bob.person, json!({ "trust": "blocked" }), &alice.token).await;
    assert_eq!(st.as_u16(), 200, "{got}");
    assert_eq!(got["data"]["refused"], json!(true), "{got}");
    assert_eq!(refused(&alice).await.get(&bob.person).map(Vec::len), Some(1), "a plain block lifted the refusal");
    let (st, got) =
        put_body(&alice, &bob.person, json!({ "trust": "untrusted", "refuse": true }), &alice.token).await;
    assert_eq!(st.as_u16(), 200, "{got}");
    assert!(refused(&alice).await.get(&bob.person).is_none(), "an unblock left the refusal standing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_block_writes_nothing_and_an_unblock_withdraws() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (alice, bob) = two("pb-twice-alice", 0x47, "pb-twice-bob", 0x48).await;

    let (st, first) = put_trust(&alice, &bob.person, "blocked", &alice.token).await;
    assert_eq!(st.as_u16(), 200, "first block: {first}");
    let (st, second) = put_trust(&alice, &bob.person, "blocked", &alice.token).await;
    assert_eq!(st.as_u16(), 200, "second block: {second}");
    assert_eq!(second["block"]["already_refused"], json!(true), "{second}");
    assert_eq!(second["block"]["refusal_rows"], first["block"]["refusal_rows"], "no second row");
    assert_eq!(refused(&alice).await.get(&bob.person).map(Vec::len), Some(1), "one refusal stands");

    // Unblock: any other word withdraws the refusal.
    let (st, un) = put_trust(&alice, &bob.person, "trusted", &alice.token).await;
    assert_eq!(st.as_u16(), 200, "unblock: {un}");
    assert_eq!(un["block"]["refused"], json!(false), "{un}");
    assert_eq!(un["block"]["withdrawn_rows"], first["block"]["refusal_rows"], "{un}");
    assert_ne!(un["data"]["trust"], json!("blocked"), "{un}");
    assert!(refused(&alice).await.get(&bob.person).is_none(), "the refusal still stands after an unblock");

    // A second unblock has nothing to withdraw.
    let (st, again) = put_trust(&alice, &bob.person, "trusted", &alice.token).await;
    assert_eq!(st.as_u16(), 200, "{again}");
    assert_eq!(again["block"]["withdrawn_rows"], json!([]), "{again}");
}

/// A delegate may neither block nor lift a block. On persist 63 a delegated
/// bearer is refused at the session (no `delegates_to` row is read), so the
/// answer is the owner gate's 401; the route's own delegate refusal
/// (`peer.block_delegation_denied`, `ChatAuthor` is never delegatable) is
/// the second line and is not reached here. Either way nothing is written
/// and nothing is withdrawn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_may_not_block() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (alice, bob) = two("pb-delegate-alice", 0x49, "pb-delegate-bob", 0x4a).await;
    let delegate = delegated_session(&alice);

    let got = put_trust(&alice, &bob.person, "blocked", &delegate).await;
    assert_refused(&got, 401, "auth.owner_gate.invalid_session");
    assert!(refused(&alice).await.is_empty(), "a refused block wrote a refusal");

    // Nor lift the owner's block.
    let (st, _) = put_trust(&alice, &bob.person, "blocked", &alice.token).await;
    assert_eq!(st.as_u16(), 200);
    let got = put_trust(&alice, &bob.person, "trusted", &delegate).await;
    assert_refused(&got, 401, "auth.owner_gate.invalid_session");
    assert_eq!(refused(&alice).await.get(&bob.person).map(Vec::len), Some(1), "a delegate lifted the block");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_names_a_known_peer_and_not_oneself() {
    let _one = ONE_AT_A_TIME.lock().await;
    let alice = rooms_support::node("pb-gates-alice", 0x4b, None).await;
    if let Err(e) = &alice.claimed {
        panic!("claim of node {}: {e}", alice.name);
    }

    let (st, got) = put_trust(&alice, "no-such-peer", "blocked", &alice.token).await;
    assert_eq!(st.as_u16(), 404, "{got}");
    assert_eq!(got["error"], json!("PEER_NOT_FOUND"), "{got}");

    let got = put_trust(&alice, &alice.person, "blocked", &alice.token).await;
    assert_refused(&got, 400, "peer.block_self");

    let got = put_trust(&alice, &alice.person, "bestie", &alice.token).await;
    assert_refused(&got, 400, "peer.trust_malformed");
    assert!(refused(&alice).await.is_empty());
}

/// The node names `peer:block`, so that an app can ask for a block that
/// refuses and say what it stops (CIRISServer#1023).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_names_peer_block() {
    let _one = ONE_AT_A_TIME.lock().await;
    let alice = rooms_support::node("pb-word-alice", 0x4c, None).await;
    let declared = ciris_server::conformance::declared(&alice.engine).await;
    assert!(declared.features.iter().any(|f| f == "peer:block"), "features: {:?}", declared.features);
}
