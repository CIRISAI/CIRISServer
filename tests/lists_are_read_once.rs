//! **The lists of a person's app cost one reading, and none while nothing
//! changed; and no list is ever older than the question** (0.7.7).
//!
//! A phone asked for its room list every ten seconds while the last answer was
//! still being worked out, up to 31 at once, and each of them read every room
//! for itself. Identical reads that are open together share one computation
//! now, and what persist reads from the held statements alone is kept until a
//! statement changes (`src/shared_read.rs`, whose own tests hold the rules).
//! Here the routes are asked, over one node on loopback.
//!
//! `cargo test --test lists_are_read_once -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

/// The counts read here are of the whole process, and so is this device's part
/// in it: one test at a time, however they are run.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().unwrap()
}

fn has_room(list: &Value, id: &str) -> bool {
    list["communities"].as_array().is_some_and(|a| a.iter().any(|r| r["community_id"] == id))
}

async fn found(n: &rooms_support::Node, name: &str) -> String {
    let (st, room) = n.post("/v1/communities", json!({ "name": name, "private": true })).await;
    assert_eq!(st.as_u16(), 201, "found {name}: {room}");
    room["community_id"].as_str().expect("community_id").to_owned()
}

/// An app that polls the list the whole time never makes another reader see a
/// room late: a room founded, named by its owner, or left is so in the very
/// next answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_shows_what_was_done_before_it_was_asked() {
    let _one = ONE_AT_A_TIME.lock().await;
    let n = Arc::new(rooms_support::node("lists", 0x77, Some((free_addr(), Vec::new()))).await);
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);
    let done = Arc::new(AtomicBool::new(false));
    let polls: Vec<_> = (0..6)
        .map(|_| {
            let (n, done) = (Arc::clone(&n), Arc::clone(&done));
            tokio::spawn(async move {
                let mut asked = 0usize;
                while !done.load(Ordering::SeqCst) {
                    let (st, v) = n.get("/v1/communities").await;
                    assert_eq!(st.as_u16(), 200, "a poll: {v}");
                    asked += 1;
                }
                asked
            })
        })
        .collect();

    for i in 0..4 {
        let id = found(&n, &format!("room {i}")).await;
        let (_, list) = n.get("/v1/communities").await;
        assert!(has_room(&list, &id), "room {i} was founded before the list was asked for: {list}");

        let path = format!("/v1/communities/{id}/name");
        let body = json!({ "display_name": format!("mine {i}") });
        let (st, named) = rooms_support::call(&n.chat, "PUT", &path, Some(&n.token), Some(body)).await;
        assert!(st.is_success(), "name it: {named}");
        let (_, list) = n.get("/v1/communities").await;
        let label = list["communities"]
            .as_array()
            .and_then(|a| a.iter().find(|r| r["community_id"] == id.as_str()))
            .map(|r| r["label"].clone());
        assert_eq!(label, Some(json!(format!("mine {i}"))), "a label is no statement of the store, and it shows at once");

        if i % 2 == 0 {
            let (st, left) = n.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
            assert!(st.is_success(), "leave: {left}");
            let (_, list) = n.get("/v1/communities").await;
            assert!(!has_room(&list, &id), "room {i} was left before the list was asked for: {list}");
        }
    }
    done.store(true, Ordering::SeqCst);
    for p in polls {
        assert!(p.await.expect("a poll") > 0);
    }
}

/// While nothing changes a list asks persist to gather nothing. (The node's own
/// loops gather too: one quiet read among several is what is asked for.) The
/// mail loop runs, as on a node that is served: without it each read opens the
/// owner's key and goes through the mail itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_read_again_gathers_nothing() {
    let _one = ONE_AT_A_TIME.lock().await;
    let n = rooms_support::node("again", 0x79, Some((free_addr(), Vec::new()))).await;
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);
    let id = found(&n, "a room").await;
    let (st, sent) = n.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "hello" })).await;
    assert!(st.is_success(), "send: {sent}");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mail = ciris_server::room_mail::spawn(
        n.rooms.clone(),
        ciris_server::room_mail::PenSource::OwnedNode { node_key: n.node_key.clone(), seed_dir: n.home.join("user_seeds") },
        stopped,
    );
    assert!(rooms_support::until(10, || async { ciris_server::room_mail::running().then_some(()) }).await.is_some());
    for path in ["/v1/communities", "/v1/contacts", "/v1/notes", &format!("/v1/chat/{id}/messages")] {
        let mut gathers = Vec::new();
        for _ in 0..12 {
            let before = ciris_persist::ask::counters().seat_gathers;
            let (st, v) = n.get(path).await;
            assert_eq!(st.as_u16(), 200, "{path}: {v}");
            gathers.push(ciris_persist::ask::counters().seat_gathers - before);
        }
        assert!(gathers.contains(&0), "{path}: read again with nothing changed, it gathered {gathers:?} times");
    }
    let _ = stop.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), mail).await;
}

/// `GET path`, saying which answer is held: the status, the answer's tag and
/// what it says.
async fn ask(n: &rooms_support::Node, path: &str, held: Option<&str>) -> (u16, String, Value) {
    let mut req = Request::builder().method("GET").uri(path).header("authorization", format!("Bearer {}", n.token));
    if let Some(tag) = held {
        req = req.header("if-none-match", tag);
    }
    let mut req = req.body(Body::empty()).expect("a request");
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = n.chat.clone().oneshot(req).await.expect("route");
    let (status, tag) = (resp.status().as_u16(), resp.headers().get("etag").map(|t| t.to_str().expect("text").to_owned()));
    let bytes = resp.into_body().collect().await.expect("a body").to_bytes();
    (status, tag.unwrap_or_default(), if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).expect("json") })
}

fn body_of<'a>(chat: &'a Value, row: &str) -> Option<&'a Value> {
    chat["messages"].as_array()?.iter().find(|m| m["attestation_id"] == row).map(|m| &m["body"])
}

/// An app with a chat open asks for it every few seconds: it is told that it
/// holds the answer, and never when anything in it changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_chat_is_sent_again_only_when_it_changed() {
    let _one = ONE_AT_A_TIME.lock().await;
    let n = rooms_support::node("openchat", 0x7d, Some((free_addr(), Vec::new()))).await;
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);
    let id = found(&n, "a room").await;
    let chat = format!("/v1/chat/{id}/messages");
    let mut rows = Vec::new();
    for words in ["one", "two"] {
        let (st, sent) = n.post(&chat, json!({ "body": words })).await;
        assert!(st.is_success(), "send: {sent}");
        let (_, _, all) = ask(&n, &chat, None).await;
        rows.push(all["messages"].as_array().and_then(|a| a.last()).expect("it is listed")["attestation_id"].as_str().expect("id").to_owned());
    }
    let (st, tag, all) = ask(&n, &chat, None).await;
    assert_eq!((st, body_of(&all, &rows[0]), body_of(&all, &rows[1])), (200, Some(&json!("one")), Some(&json!("two"))), "{all}");
    assert!(!tag.is_empty());
    assert_eq!(ask(&n, &chat, Some(&tag)).await, (304, tag.clone(), Value::Null), "nothing changed");

    // A new message.
    let (st, sent) = n.post(&chat, json!({ "body": "three" })).await;
    assert!(st.is_success(), "send: {sent}");
    let (st, after, all) = ask(&n, &chat, Some(&tag)).await;
    assert_eq!((st, all["total"].as_u64()), (200, Some(3)), "{all}");
    assert_ne!(after, tag);

    // The owner's name: no row of this room says it to its writer.
    let (st, named) = rooms_support::call(&n.chat, "PUT", "/v1/self/name", Some(&n.token), Some(json!({ "display_name": "Alice" }))).await;
    assert!(st.is_success(), "name: {named}");
    let (st, tag, all) = ask(&n, &chat, Some(&after)).await;
    assert_eq!((st, &all["messages"][0]["author_name"]), (200, &json!("Alice")), "{all}");

    // Words taken back are gone from the next answer, though they were read.
    let (st, back) = n.post(&format!("{chat}/{}/withdraw", rows[0]), json!({})).await;
    assert!(st.is_success(), "withdraw: {back}");
    let (st, tag2, all) = ask(&n, &chat, Some(&tag)).await;
    assert_eq!((st, body_of(&all, &rows[0]), body_of(&all, &rows[1])), (200, Some(&Value::Null), Some(&json!("two"))), "{all}");
    assert_eq!(ask(&n, &chat, Some(&tag2)).await.0, 304);

    let files = format!("/v1/chat/{id}/files");
    let (st, tag, _) = ask(&n, &files, None).await;
    assert_eq!(st, 200);
    assert_eq!(ask(&n, &files, Some(&tag)).await.0, 304);
}

/// The nodes of a room are the same found by who writes in it as by a walk
/// over every owner binding held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_nodes_of_a_room_are_found_by_its_voices() {
    let _one = ONE_AT_A_TIME.lock().await;
    let n = rooms_support::node("byvoice", 0x7b, Some((free_addr(), Vec::new()))).await;
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);
    let id = found(&n, "a room").await;
    // The founder's in-room binding is written with the first message at the
    // latest.
    let (st, sent) = n.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "hello" })).await;
    assert!(st.is_success(), "send: {sent}");
    let room = n.rooms.view(&id).await.expect("the room").expect("held");
    let voices = room.roster.iter().cloned().collect();
    let by = ciris_server::room_binding::nodes_in_room_by(&n.engine, &id, &voices).await;
    let all = ciris_server::room_binding::nodes_in_room(&n.engine, &id).await;
    assert_eq!(by, all);
    assert!(by.iter().any(|at| at.node == n.node_key), "this node is in it: {by:?}");
    // And the nodes a person signed for, by who signed.
    let signed = ciris_server::auth::ownership::owner_binding_candidates(n.engine.federation_directory().as_ref(), &n.person)
        .await
        .expect("the person's owner bindings");
    assert!(signed.contains(&n.node_key), "{signed:?}");
}
