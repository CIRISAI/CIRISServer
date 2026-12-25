//! **The room-key gate** (CIRISServer#1023, #1035 step 1; CC 3.4 rc24): "A
//! node returns no room key to a sealed invitation that claims a refused
//! peer", and "A claim is enough to refuse, proven or not."
//!
//! Across real nodes in this process over edge's mesh (as
//! `chat_pair_two_node_v62`):
//!
//! 1. A blocks B (`"refuse": true`); B opens a new chat of two with A: A's node
//!    holds no invitation from B and answers nothing (B's room stays B
//!    alone); A's rooms and inbox are unchanged. A unblocks; B invites again;
//!    it is held and accepted, and both read two members.
//! 2. A holds B's invitations from before the block; A blocks B: accept answers
//!    409 `block.inviter_refused` with the decline and unblock routes and B's
//!    room stays B alone; a decline of B's other invitation still works;
//!    after the unblock the accept works.
//! 3. A room of three: B (refused by A) invites A to a new room: not held.
//!    C (not refused) invites A to a room B is also in: held and accepted.
//! 4. The label-only block (`{"trust":"blocked"}`) changes none of this: B's
//!    chat is held and accepted.
//!
//! What an old sender's invitation with no claim does (taken) is the unit test
//! `rooms::invitation_claims_tests`.
//!
//! `timeout 2400 cargo test --test peer_block_gate_v62 -- --nocapture --test-threads 1`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use serde_json::{json, Value};

use rooms_support::Node;

/// One at a time: a node keeps process-wide state (see
/// `chat_pair_two_node_v62`'s note).
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long a node is watched for an invitation that must not be held, after
/// the gate has been seen refusing it (or after this long, without).
const QUIET_S: u64 = 30;

fn free_ports(n: usize) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    while out.len() < n {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        if (20000..60000).contains(&p) && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

fn addr(p: u16) -> SocketAddr {
    format!("127.0.0.1:{p}").parse().unwrap()
}

async fn linked(a: &Node, b: &Node) {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let ok = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(ok.is_some(), "no link between {} and {} within 120 s", a.name, b.name);
}

/// The trust route answers 404 for a person `on` does not hold: give `on`
/// the person record of `of` (a contact would hold it).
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

async fn trust(a: &Node, peer: &Node, body: Value) -> Value {
    let (st, got) = rooms_support::call(
        &a.chat,
        "PUT",
        &format!("/v1/federation/peers/{}/trust", peer.person),
        Some(a.token.as_str()),
        Some(body),
    )
    .await;
    assert_eq!(st.as_u16(), 200, "{} trust: {got}", a.name);
    got
}

async fn block(a: &Node, peer: &Node) {
    let got = trust(a, peer, json!({ "trust": "blocked", "refuse": true })).await;
    assert_eq!(got["block"]["refused"], json!(true), "{got}");
}

async fn unblock(a: &Node, peer: &Node) {
    let got = trust(a, peer, json!({ "trust": "trusted" })).await;
    assert_eq!(got["block"]["refused"], json!(false), "{got}");
}

async fn holds(n: &Node, room: &str) -> bool {
    let (_, v) = n.get("/v1/self/invites").await;
    v["invites"]
        .as_array()
        .is_some_and(|l| l.iter().any(|i| i["group_id"] == json!(room)))
}

async fn wait_held(n: &Node, room: &str) {
    let got = rooms_support::until(90, || async { holds(n, room).await.then_some(()) }).await;
    assert!(got.is_some(), "{} never held the invitation to {room}", n.name);
}

/// How often `n`'s mesh dropped the mail of a refused peer unread: from Edge
/// 47.9.0 on, where the store can tell whose node the mail came from (that node
/// is announced). Mail that came by way of another node, or from a node nobody
/// knows the owner of, still reaches the gate.
fn dropped_by_the_mesh(n: &Node) -> u64 {
    n.mesh.as_ref().and_then(|m| m.metrics_totals().get("mesh_mail_refused_peer").copied()).unwrap_or(0)
}

/// `n` never holds `room`: the gate refuses it, or the mesh before it (a
/// counter moves), and the inbox stays without it.
async fn never_held(n: &Node, room: &str, refused_before: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(QUIET_S.max(60));
    let mut seen_refused = false;
    while std::time::Instant::now() < deadline {
        assert!(!holds(n, room).await, "{} holds the invitation to {room} from a refused peer", n.name);
        let (gate, mesh) = (ciris_server::peer_block::invitations_refused() - refused_before, dropped_by_the_mesh(n));
        if gate + mesh > 0 {
            println!("{}: refused by the gate {gate}, dropped by the mesh {mesh}", n.name);
            seen_refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(seen_refused, "neither the gate nor the mesh refused an invitation to {room} (did it arrive?)");
    // A further quiet window: nothing is held later either.
    for _ in 0..(QUIET_S * 2) {
        assert!(!holds(n, room).await, "{} held the invitation to {room} later", n.name);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn members(n: &Node, room: &str) -> Option<u64> {
    let (st, row) = n.get(&format!("/v1/communities/{room}")).await;
    if st.as_u16() != 200 {
        return None;
    }
    let row = if row.get("community_id").is_some() { row } else { row["data"].clone() };
    row["member_count"].as_u64()
}

async fn rooms_of(n: &Node) -> Vec<String> {
    let (_, v) = n.get("/v1/communities").await;
    v["communities"]
        .as_array()
        .map(|l| l.iter().filter_map(|c| c["community_id"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

async fn open_chat(from: &Node, to: &Node) -> String {
    let (st, k) = to.get("/v1/self/device-rows").await;
    assert_eq!(st.as_u16(), 200, "{k}");
    let (st, opened) = from
        .post("/v1/chat", json!({ "key_id": to.person, "introduction": k["rows_hex"] }))
        .await;
    assert_eq!(st.as_u16(), 200, "{} opens a chat with {}: {opened}", from.name, to.name);
    // A NEW chat: the room is founded now (no chat of two existed: taking a
    // contact opens none), and its invitation left.
    assert_eq!(opened["freshly_created"], json!(true), "not a new chat: {opened}");
    assert!(!opened["invitation_id"].is_null(), "the invitation did not leave: {opened}");
    opened["community_id"].as_str().expect("community_id").to_owned()
}

async fn room_with_invite(from: &Node, to: &Node, name: &str) -> String {
    let (st, made) = from.post("/v1/communities", json!({ "name": name, "private": true })).await;
    assert!(st.is_success(), "{} founds {name}: {made}", from.name);
    let room = made["community_id"].as_str().expect("community_id").to_owned();
    invite(from, to, &room).await;
    room
}

async fn invite(from: &Node, to: &Node, room: &str) {
    let (st, k) = to.get("/v1/self/device-rows").await;
    assert_eq!(st.as_u16(), 200, "{k}");
    let (st, body) = from
        .post(
            &format!("/v1/communities/{room}/invites"),
            json!({ "key_id": to.person, "introduction": k["rows_hex"] }),
        )
        .await;
    assert!(st.is_success(), "{} invites {} to {room}: {body}", from.name, to.name);
}

async fn accept(n: &Node, room: &str) -> (u16, Value) {
    let (st, v) = n.post(&format!("/v1/self/invites/{room}/accept"), json!({})).await;
    (st.as_u16(), v)
}

/// `from` takes `to` as a contact, as `POST /v1/contacts` does after
/// recording a code (`rooms_private_two_node_v62` step 2). A room adds only
/// from the adder's contacts (CIRISServer#1072, `community.not_a_contact`);
/// a chat of two (`POST /v1/chat`) asks no contact, and none is opened by
/// this.
async fn contact(from: &Node, to: &Node) {
    from.rooms
        .address_to_contact(&from.pen, &to.person, None)
        .await
        .unwrap_or_else(|r| panic!("{} takes {} as a contact: {r}", from.name, to.name));
}

async fn pair() -> (Node, Node) {
    let p = free_ports(2);
    let a = rooms_support::node("gate-a", 0x7a, Some((addr(p[0]), Vec::new()))).await;
    let b = rooms_support::node("gate-b", 0x7b, Some((addr(p[1]), vec![addr(p[0])]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    linked(&a, &b).await;
    knows(&a, &b).await;
    // B invites A in these cases: A is one of B's contacts. A does not take
    // B as a contact, so A holds no chat of two with B before the test opens
    // one.
    contact(&b, &a).await;
    (a, b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_persons_new_chat_is_never_held_and_after_unblock_it_is() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (a, b) = pair().await;
    block(&a, &b).await;
    let rooms_before = rooms_of(&a).await;
    let refused_before = ciris_server::peer_block::invitations_refused();

    let room = open_chat(&b, &a).await;
    never_held(&a, &room, refused_before).await;
    assert_eq!(members(&b, &room).await, Some(1), "B's room seated someone: A returned a room key");
    assert_eq!(rooms_of(&a).await, rooms_before, "A's rooms changed");

    unblock(&a, &b).await;
    let again = room_with_invite(&b, &a, "after the unblock").await;
    wait_held(&a, &again).await;
    let (st, v) = accept(&a, &again).await;
    assert_eq!(st, 200, "accept after the unblock: {v}");
    let seated = rooms_support::until(120, || async {
        let _ = a.get("/v1/self/invites").await;
        let _ = b.get("/v1/self/invites").await;
        (members(&b, &again).await == Some(2)).then_some(())
    })
    .await;
    assert!(seated.is_some(), "after the unblock A was never seated in B's room");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_held_from_before_the_block_is_not_accepted_until_the_unblock() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (a, b) = pair().await;
    let chat = open_chat(&b, &a).await;
    let other = room_with_invite(&b, &a, "the other").await;
    wait_held(&a, &chat).await;
    wait_held(&a, &other).await;

    block(&a, &b).await;
    let (st, v) = accept(&a, &chat).await;
    assert_eq!(st, 409, "accept while blocked: {v}");
    assert_eq!(v["reason_id"], json!("block.inviter_refused"), "{v}");
    assert_eq!(
        v["routes"]["decline"]["path"],
        json!(format!("/v1/self/invites/{chat}/decline")),
        "{v}"
    );
    assert_eq!(
        v["routes"]["unblock"]["path"],
        json!(format!("/v1/federation/peers/{}/trust", b.person)),
        "{v}"
    );
    assert!(holds(&a, &chat).await, "the refused accept dropped the invitation");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(members(&b, &chat).await, Some(1), "a refused accept returned a room key");

    let (st, v) = a.post(&format!("/v1/self/invites/{other}/decline"), json!({})).await;
    assert!(st.is_success(), "a decline while blocked: {v}");
    assert!(!holds(&a, &other).await, "the declined invitation is still listed");

    unblock(&a, &b).await;
    let (st, v) = accept(&a, &chat).await;
    assert_eq!(st, 200, "accept after the unblock: {v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_a_room_of_three_only_the_refused_persons_claim_is_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    let p = free_ports(3);
    let a = rooms_support::node("gate3-a", 0x7c, Some((addr(p[0]), Vec::new()))).await;
    let b = rooms_support::node("gate3-b", 0x7d, Some((addr(p[1]), vec![addr(p[0])]))).await;
    let c = rooms_support::node("gate3-c", 0x7e, Some((addr(p[2]), vec![addr(p[0]), addr(p[1])]))).await;
    for n in [&a, &b, &c] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    linked(&a, &b).await;
    linked(&a, &c).await;
    linked(&b, &c).await;
    knows(&a, &b).await;
    // C invites B and A; B invites A.
    contact(&c, &b).await;
    contact(&c, &a).await;
    contact(&b, &a).await;
    // Their nodes are announced, as the first-run wizard does it: whose node a
    // member's room key is on is read from the owner's public row.
    for n in [&a, &b, &c] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .unwrap_or_else(|e| panic!("{} announces its node: {e}", n.name));
    }
    let read = rooms_support::until(90, || async {
        let owner = ciris_server::auth::ownership::owner_of(a.engine.federation_directory().as_ref(), &b.node_key).await.ok().flatten();
        (owner.as_deref() == Some(b.person.as_str())).then_some(())
    })
    .await;
    assert!(read.is_some(), "A never read whose node B's is");

    // C's room with B in it.
    let shared = room_with_invite(&c, &b, "c and b").await;
    wait_held(&b, &shared).await;
    let (st, v) = accept(&b, &shared).await;
    assert_eq!(st, 200, "B accepts C's room: {v}");
    let seated = rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        let _ = c.get("/v1/self/invites").await;
        (members(&c, &shared).await == Some(2)).then_some(())
    })
    .await;
    assert!(seated.is_some(), "B was never seated in C's room");

    block(&a, &b).await;
    let refused_before = ciris_server::peer_block::invitations_refused();
    let bs = room_with_invite(&b, &a, "b alone").await;
    never_held(&a, &bs, refused_before).await;

    // C's invitation to the room B is in: C's claim is not B's.
    invite(&c, &a, &shared).await;
    wait_held(&a, &shared).await;
    let (st, v) = accept(&a, &shared).await;
    assert_eq!(st, 200, "A accepts C's invitation to a room B is in: {v}");

    // Past the founder alone an admission waits for the members' voices: B says
    // yes to A. (A's block of B asks nothing of B.)
    let three = rooms_support::until(120, || async {
        for n in [&c, &b] {
            let _ = n.get("/v1/self/invites").await;
            let (_, v) = n.get(&format!("/v1/chat/{shared}/pending")).await;
            for p in v["pending"].as_array().into_iter().flatten().filter(|p| p["may_voice"] == json!(true)) {
                let Some(id) = ["attestation_id", "row", "id"].iter().find_map(|k| p[*k].as_str()) else { continue };
                let _ = n.post(&format!("/v1/chat/{shared}/pending/{id}/voice"), json!({})).await;
            }
        }
        let _ = a.get("/v1/self/invites").await;
        (members(&a, &shared).await == Some(3)).then_some(())
    })
    .await;
    assert!(three.is_some(), "A never came into the room of the person it refuses: {:?}", members(&a, &shared).await);

    // A block made inside the room names it: the app hides B's words there
    // (CIRISClient#736). A learns which member B is with the block standing: a
    // row of a room both are in is taken (CC 3.4), and nobody here has a name.
    let known = rooms_support::until(180, || async {
        for n in [&a, &b, &c] {
            let _ = n.get("/v1/self/invites").await;
        }
        let (_, v) = a.get("/v1/communities").await;
        let room = v["communities"].as_array()?.iter().find(|r| r["community_id"] == json!(shared))?.clone();
        room["members"].as_array()?.iter().any(|m| m["person"] == json!(b.person)).then_some(())
    })
    .await;
    assert!(known.is_some(), "A never learned which member B is; A's notes {:?}", a.rooms.notes());
    let got = trust(&a, &b, json!({ "trust": "blocked", "refuse": true })).await;
    assert!(got["block"]["still_together"].as_array().expect("still_together").contains(&json!(shared)), "the room is not named: {got}");
    assert!(!got["block"]["left_rooms"].as_array().expect("left_rooms").contains(&json!(shared)), "{got}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_label_only_block_changes_nothing() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (a, b) = pair().await;
    let got = trust(&a, &b, json!({ "trust": "blocked" })).await;
    assert_eq!(got["data"]["refused"], json!(false), "{got}");
    let room = open_chat(&b, &a).await;
    wait_held(&a, &room).await;
    let (st, v) = accept(&a, &room).await;
    assert_eq!(st, 200, "accept after a label-only block: {v}");
}

/// Whether `n`'s contact requests (`GET /v1/contacts/requests`, pending or
/// ignored) name `who`.
async fn requested_by(n: &Node, who: &Node) -> bool {
    let (_, v) = n.get("/v1/contacts/requests").await;
    ["requests", "ignored"].iter().any(|k| {
        v[*k]
            .as_array()
            .is_some_and(|l| l.iter().any(|r| r["requester_key_id"] == json!(who.person)))
    })
}

/// A blocked person's contact request is not shown (CIRISServer#1023: with
/// `"refuse": true` nothing from them is shown, whatever its kind). B takes A
/// as a contact BEFORE the block, so A holds B's addressed binding (a refusal
/// drops nothing held): A's list shows the request, the block hides it, and
/// the unblock shows it again. New requests are persist's door's (63.3.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_persons_contact_request_is_not_shown() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (a, b) = pair().await;
    // Both nodes are announced, as the first-run wizard does: B's node serves
    // the row addressed to A only to a node it reads as A's, from A's owner
    // binding at `federation`.
    for n in [&a, &b] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .unwrap_or_else(|e| panic!("{} announces its node: {e}", n.name));
    }
    let shown = rooms_support::until(120, || async {
        let _ = b.rooms.address_to_contact(&b.pen, &a.person, None).await;
        let _ = a.rooms.fetch_person_rows(&b.person).await;
        requested_by(&a, &b).await.then_some(())
    })
    .await;
    assert!(shown.is_some(), "B's contact request never reached A before the block (the precondition)");

    block(&a, &b).await;
    assert!(!requested_by(&a, &b).await, "A's list shows a blocked person's contact request");
    let (_, inbox) = a.get("/v1/self/invites").await;
    assert!(
        !inbox["contact_requests"]
            .as_array()
            .is_some_and(|l| l.iter().any(|r| r["requester_key_id"] == json!(b.person))),
        "A's inbox shows a blocked person's contact request: {inbox}"
    );

    unblock(&a, &b).await;
    assert!(requested_by(&a, &b).await, "after the unblock the held request is shown again");
}
