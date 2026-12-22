//! **A block lists, and keeps, the invitations already held from the peer**
//! (CIRISServer#1023, #1035 step 1; the Constitution session's answer of
//! 2026-12-22 on CC 3.4).
//!
//! A refusal takes nothing new, changes no count and is "never a verdict on
//! the peer": it drops nothing held, and a decline is the person's own signed
//! act. So when A blocks B (`"refuse": true`) while A holds B's invitation to
//! a chat of two, the answer lists that invitation with the decline route the
//! app may offer (`POST /v1/self/invites/{proposal_id}/decline`), and A's
//! inbox still holds it afterwards.
//!
//! Two nodes in this process over edge's mesh, as `chat_pair_two_node_v62`.
//!
//! `timeout 1500 cargo test --test peer_block_held_invitation_v62 -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};

#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use serde_json::json;

fn free_port() -> u16 {
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        if (20000..60000).contains(&p) {
            return p;
        }
    }
    panic!("no free port");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_lists_the_held_invitation_and_leaves_it_held() {
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a_listen.port() {
        pb = free_port();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("blk-a", 0x71, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("blk-b", 0x72, Some((b_listen, vec![a_listen]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "no attributed link between A and B within 120 s");

    // B opens a chat of two with A, introduced by A's device rows.
    let (st, k) = a.get("/v1/self/device-rows").await;
    assert_eq!(st.as_u16(), 200, "{k}");
    let (st, opened) = b
        .post("/v1/chat", json!({ "key_id": a.person, "introduction": k["rows_hex"] }))
        .await;
    assert_eq!(st.as_u16(), 200, "B opens the chat: {opened}");
    let room = opened["community_id"].as_str().expect("community_id").to_owned();
    assert!(!opened["invitation_id"].is_null(), "the invitation did not leave: {opened}");
    rooms_support::until(90, || async {
        let (_, v) = a.get("/v1/self/invites").await;
        v["invites"]
            .as_array()
            .and_then(|l| l.iter().find(|i| i["group_id"] == json!(room)).cloned())
    })
    .await
    .expect("A's inbox never held B's invitation");

    // The trust route answers 404 for a peer not in A's directory: make sure
    // A holds B's person record (a contact would).
    // Edition 2 takes a key as its signed statement through the row door
    // (`put_public_key` is retired, `Unsupported`).
    let dir_a = a.engine.federation_directory();
    if dir_a.lookup_public_key(&b.person).await.expect("lookup on A").is_none() {
        let sts = b
            .engine
            .federation_directory()
            .edition2_statements_about("key:record", &b.person)
            .await
            .expect("read B's person key record");
        assert!(!sts.is_empty(), "B holds no key record of its person");
        for st in &sts {
            a.engine.put_edition2_statement(st, None).await.expect("admit B's person on A");
        }
        assert!(
            dir_a.lookup_public_key(&b.person).await.expect("lookup on A").is_some(),
            "A still does not hold B's person after admitting its key record"
        );
    }

    // A blocks B.
    let (st, got) = rooms_support::call(
        &a.chat,
        "PUT",
        &format!("/v1/federation/peers/{}/trust", b.person),
        Some(a.token.as_str()),
        Some(json!({ "trust": "blocked", "refuse": true })),
    )
    .await;
    assert_eq!(st.as_u16(), 200, "block: {got}");
    let held = got["block"]["held_invitations"].as_array().expect("held_invitations").clone();
    let entry = held
        .iter()
        .find(|i| i["proposal_id"] == json!(room))
        .unwrap_or_else(|| panic!("the held invitation from B is not listed: {got}"));
    assert_eq!(entry["decline"]["method"], json!("POST"), "{got}");
    assert_eq!(
        entry["decline"]["path"],
        json!(format!("/v1/self/invites/{room}/decline")),
        "{got}"
    );

    // Nothing was declined: the invitation is still held.
    let (_, v) = a.get("/v1/self/invites").await;
    assert!(
        v["invites"]
            .as_array()
            .is_some_and(|l| l.iter().any(|i| i["group_id"] == json!(room))),
        "the block dropped the held invitation: {v}"
    );
}
