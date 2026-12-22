//! 0.7.7: **connect requests outlive their caller, and either side's log tells
//! the story** (feature `contacts:connect-request`).
//!
//! A person's phone, December 2026: whenever the app gave up on "open a chat"
//! the node dropped the work with the call, nothing was ever sent, and no log
//! said so. Here, over real nodes in this process:
//!
//! - one node: the record is written before the work, a repeat joins it, it
//!   goes on after a restart, it is cancelled, taken up again and stopped by a
//!   removal and by a block; the header alone starts nothing; without the flag
//!   the answer is the old one;
//! - a founding dropped at every await, and a call dropped at any moment, leave
//!   no room without its pair;
//! - two nodes: the invitee's key arrives late and the invitation goes by
//!   itself; the caller goes away at once and the invitation still arrives; the
//!   receiver's log line carries the sender's id; a block at the receiver looks
//!   like `delivered` to the sender and is told to the receiver's owner only;
//! - three nodes: two people are asked at the same time.
//!
//! `timeout 2400 cargo test --test connect_requests_v077 -- --nocapture --test-threads 1`

mod rooms_support;

use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Once};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use base64::Engine as _;
use ciris_server::connect_requests::{HEADER, LOG_TARGET};
#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

use rooms_support::{until, Node};

/// One at a time: a node keeps process-wide state (see
/// `chat_pair_two_node_v62`'s note).
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ─── The log, as an operator would grep it ──────────────────────────────────

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Keep;
impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Keep {
    fn on_event(&self, e: &tracing::Event<'_>, _c: tracing_subscriber::layer::Context<'_, S>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "message" {
                    self.0 = format!("{v:?}");
                }
            }
        }
        if e.metadata().target() == LOG_TARGET {
            let mut m = Message(String::new());
            e.record(&mut m);
            LINES.lock().unwrap().push(m.0);
        }
    }
}

/// Keep every line of the connect requests' target: the work runs in tasks of
/// its own, so a capture around one call would miss it.
fn keep_the_log() {
    use tracing_subscriber::prelude::*;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::registry()
            .with(Keep.with_filter(tracing_subscriber::filter::LevelFilter::INFO))
            .try_init();
    });
}

fn lines_of(id: &str) -> Vec<String> {
    LINES.lock().unwrap().iter().filter(|l| l.contains(id)).cloned().collect()
}

#[track_caller]
fn assert_said(id: &str, what: &str) {
    let l = lines_of(id);
    assert!(l.iter().any(|l| l.contains(what)), "no line of {id} says {what:?}:\n{}", l.join("\n"));
}

// ─── Calls ──────────────────────────────────────────────────────────────────

async fn ask(router: &axum::Router, token: &str, method: &str, path: &str, id: Option<&str>, body: Option<Value>) -> (u16, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"));
    if let Some(i) = id {
        b = b.header(HEADER, i);
    }
    let mut req = b.body(Body::from(body.map(|v| v.to_string()).unwrap_or_default())).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let r = router.clone().oneshot(req).await.expect("route");
    let status = r.status().as_u16();
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, v)
}

/// The entries about `person` in `direction`.
async fn entries(router: &axum::Router, token: &str, person: &str, direction: &str) -> Vec<Value> {
    let (st, v) = ask(router, token, "GET", &format!("/v1/contacts/connect-requests?key_id={person}"), None, None).await;
    assert_eq!(st, 200, "the list: {v}");
    assert_eq!(v["total"].as_u64(), v["requests"].as_array().map(|a| a.len() as u64), "{v}");
    v["requests"].as_array().cloned().unwrap_or_default().into_iter().filter(|e| e["direction"] == json!(direction)).collect()
}

async fn out_entry(n: &Node, person: &str) -> Value {
    let e = entries(&n.chat, &n.token, person, "out").await;
    assert_eq!(e.len(), 1, "one request per person: {e:?}");
    e[0].clone()
}

/// The request of `n` to `person` has come to `stage`.
async fn comes_to(n: &Node, person: &str, stage: &str, secs: u64) -> Value {
    let got = until(secs, || async {
        // A read: with no mail loop in this process it is what reads the mail.
        let _ = n.get("/v1/self/invites").await;
        let e = out_entry(n, person).await;
        (e["stage"] == json!(stage)).then_some(e)
    })
    .await;
    match got {
        Some(e) => e,
        None => panic!("{}'s request never came to {stage}: {}; notes {:?}", n.name, out_entry(n, person).await, n.rooms.notes()),
    }
}

async fn invitation_from(n: &Node, person: &str) -> Option<Value> {
    let (_, v) = n.get("/v1/self/invites").await;
    v["invites"].as_array().and_then(|l| l.iter().find(|i| i["chat_with"] == json!(person)).cloned())
}

/// A person nobody is: an id that reads, whose rows no node holds.
fn nobody(i: usize) -> String {
    use sha2::Digest as _;
    format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(format!("nobody {i}").as_bytes()))
    )
}

fn short(id: &str) -> String {
    ciris_server::connect_requests::short(id)
}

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

fn claimed(n: &Node) {
    if let Err(e) = &n.claimed {
        panic!("claim of node {}: {e}", n.name);
    }
}

async fn linked(a: &Node, b: &Node) {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let ok = until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(ok.is_some(), "no link between {} and {} within 120 s", a.name, b.name);
}

async fn pair(names: [&'static str; 2], seed: u8) -> (Node, Node) {
    let p = free_ports(2);
    let a = rooms_support::node(names[0], seed, Some((addr(p[0]), Vec::new()))).await;
    let b = rooms_support::node(names[1], seed + 1, Some((addr(p[1]), vec![addr(p[0])]))).await;
    claimed(&a);
    claimed(&b);
    linked(&a, &b).await;
    (a, b)
}

/// `of`'s person record on `on`: the trust route answers 404 for a person the
/// node does not hold.
async fn knows(on: &Node, of: &Node) {
    let sts = of.engine.federation_directory().edition2_statements_about("key:record", &of.person).await.expect("the record");
    assert!(!sts.is_empty());
    for st in &sts {
        on.engine.put_edition2_statement(st, None).await.expect("admit the person's key record");
    }
}

async fn block(on: &Node, who: &Node) {
    let (st, v) = rooms_support::call(
        &on.chat,
        "PUT",
        &format!("/v1/federation/peers/{}/trust", who.person),
        Some(on.token.as_str()),
        Some(json!({ "trust": "blocked", "refuse": true })),
    )
    .await;
    assert_eq!(st.as_u16(), 200, "block: {v}");
    assert_eq!(v["block"]["refused"], json!(true), "{v}");
}

async fn introduction(of: &Node) -> Value {
    let (st, k) = of.get("/v1/self/device-rows").await;
    assert_eq!(st.as_u16(), 200, "{k}");
    k["rows_hex"].clone()
}

/// A node with a mesh of its own and nobody on it. (With none given, a node of
/// this process would use the mesh an earlier test left behind.)
async fn alone(name: &'static str, seed: u8) -> Node {
    let n = rooms_support::node(name, seed, Some((addr(free_ports(1)[0]), Vec::new()))).await;
    claimed(&n);
    n
}

// ─── One node ───────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_is_kept_joined_followed_and_stopped() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let n = alone("creq-one", 0xa1).await;
    let bob = nobody(1);

    // 1. The header names a call; it starts nothing.
    let (st, v) = ask(&n.chat, &n.token, "POST", "/v1/contacts", Some("head0001"), Some(json!({ "key_id": bob }))).await;
    assert_eq!(st, 404, "nobody by that id: {v}");
    assert!(entries(&n.chat, &n.token, &bob, "out").await.is_empty(), "the header alone started a request");

    // 2. With the flag: the room at once, and the request beside it.
    let (st, v) =
        ask(&n.chat, &n.token, "POST", "/v1/chat", Some("first001"), Some(json!({ "key_id": bob, "connect_request": true }))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], json!("invited"), "{v}");
    assert_eq!(v["freshly_created"], json!(true), "{v}");
    assert_eq!(v["member_key_ids"].as_array().map(Vec::len), Some(1), "only this person until the other joins: {v}");
    assert_eq!(v["request"]["request_id"], json!("first001"), "{v}");
    assert_eq!(v["request"]["direction"], json!("out"), "{v}");
    let room = v["community_id"].as_str().expect("community_id").to_owned();

    // 3. A repeat without the flag joins it: the same room, the old answer.
    let (st, v) = ask(&n.chat, &n.token, "POST", "/v1/chat", Some("second02"), Some(json!({ "key_id": bob }))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["community_id"], json!(room), "a repeat founded another room: {v}");
    assert_eq!(v["freshly_created"], json!(false), "{v}");
    assert!(v.get("request").is_none() && v.get("state").is_none(), "{v}");
    assert_eq!(v["invitation_refused"]["reason_id"], json!("membership.invitee_has_no_binding_key"), "{v}");
    let e = out_entry(&n, &bob).await;
    assert_eq!(e["request_id"], json!("first001"), "a repeat made its own request: {e}");
    assert_eq!(e["stage"], json!("finding_keys"), "{e}");
    assert_eq!(e["reason_id"], json!("connect.nobody_to_ask"), "{e}");
    assert!(e["tries"].as_u64().is_some_and(|t| t >= 1) && e["next_try_at"].is_string(), "{e}");
    assert_said("first001", &format!("connect request first001 to {}: preparing", short(&bob)));
    assert_said("first001", "finding_keys");
    assert_said("first001", "asked for again (call second02)");
    assert!(!lines_of("first001").iter().any(|l| l.contains(&bob)), "a line names a whole id");

    let listed = |v: Value| {
        v["communities"].as_array().and_then(|l| l.iter().find(|c| c["community_id"] == json!(room)).cloned()).expect("the room is listed")
    };
    let (_, v) = ask(&n.chat, &n.token, "GET", "/v1/communities", None, None).await;
    assert_eq!(listed(v)["unfinished_chat"], json!(false), "a request works on it");

    // 4. A restart: another host over the same home reads it and goes on.
    let host = ciris_server::rooms::RoomsHost::new(Arc::clone(&n.engine), n.home.join("data"), n.mesh.clone(), Arc::clone(&n.inbox));
    let again = ciris_server::contacts_chat::router(
        Arc::clone(&n.engine),
        Arc::new(ciris_server::gone::edge::identity::LocalSigner),
        n.home.join("user_seeds"),
        host.clone(),
    );
    let e = entries(&again, &n.token, &bob, "out").await;
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!((&e[0]["request_id"], &e[0]["community_id"]), (&json!("first001"), &json!(room)), "{e:?}");
    let before = e[0]["tries"].as_u64().unwrap();
    let went_on = until(30, || async {
        let e = entries(&again, &n.token, &bob, "out").await;
        e[0]["tries"].as_u64().is_some_and(|t| t > before).then_some(())
    })
    .await;
    assert!(went_on.is_some(), "nothing tried the kept request after the restart: {:?}", lines_of("first001"));
    assert_said("first001", "it goes on after a restart");

    // 5. Cancelled, it stops; its room is said to be unfinished, and stays.
    let path = "/v1/contacts/connect-requests/first001";
    let (st, v) = ask(&again, &n.token, "DELETE", path, None, None).await;
    assert_eq!((st, v["stage"].as_str(), v["reason_id"].as_str()), (200, Some("stopped"), Some("connect.cancelled")), "{v}");
    assert!(v["next_try_at"].is_null(), "{v}");
    let (_, v) = ask(&again, &n.token, "GET", "/v1/communities", None, None).await;
    assert_eq!(listed(v)["unfinished_chat"], json!(true));
    let (st, v) = ask(&again, &n.token, "DELETE", "/v1/contacts/connect-requests/nosuch00", None, None).await;
    assert_eq!((st, v["reason_id"].as_str()), (404, Some("connect.not_found")), "{v}");
    // With a message in it, it is a chat like any other.
    let (st, v) = ask(&again, &n.token, "POST", &format!("/v1/chat/{room}/messages"), None, Some(json!({ "body": "hello?" }))).await;
    assert_eq!(st, 200, "{v}");
    let with_words = until(40, || async {
        let (_, v) = ask(&again, &n.token, "GET", "/v1/communities", None, None).await;
        (listed(v)["unfinished_chat"] == json!(false)).then_some(())
    })
    .await;
    assert!(with_words.is_some(), "a room with a message in it is called unfinished");

    // 6. The person presses try: taken up again, the same request and room.
    let (st, v) = ask(&again, &n.token, "POST", &format!("{path}/try"), None, None).await;
    assert_eq!((st, v["stage"].as_str(), v["request_id"].as_str()), (200, Some("finding_keys"), Some("first001")), "{v}");

    // 7. The contact is removed: it stops, and says so.
    host.set_contacts_removed(&n.person, std::slice::from_ref(&bob), true).await.expect("removed");
    let e = entries(&again, &n.token, &bob, "out").await;
    assert_eq!((e[0]["stage"].as_str(), e[0]["reason_id"].as_str()), (Some("stopped"), Some("connect.contact_removed")), "{e:?}");

    // 8. Asked for after that: a new request, in the room there is.
    let (st, v) =
        ask(&again, &n.token, "POST", "/v1/chat", Some("third003"), Some(json!({ "key_id": bob, "connect_request": true }))).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["request"]["request_id"].as_str(), v["community_id"].as_str()), (Some("third003"), Some(room.as_str())), "{v}");
    assert_eq!(v["freshly_created"], json!(false), "{v}");

    // 9. No session, no list.
    let (st, _) = rooms_support::call(&again, "GET", "/v1/contacts/connect-requests", None, None).await;
    assert_eq!(st.as_u16(), 401);
    let _ = std::fs::remove_dir_all(&n.home);
}

/// Polls a future at most `left` times and then drops it: a caller who goes
/// away, or a process that ends, at that very await.
struct AtMost<F> {
    f: Option<Pin<Box<F>>>,
    left: usize,
}

impl<F: Future> Future for AtMost<F> {
    type Output = Option<F::Output>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.left == 0 {
            self.f = None;
            return Poll::Ready(None);
        }
        self.left -= 1;
        match self.f.as_mut().expect("polled after it was dropped").as_mut().poll(cx) {
            Poll::Ready(v) => Poll::Ready(Some(v)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn work_dropped_at_any_moment_leaves_no_room_without_its_pair() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let n = alone("creq-drop", 0xa2).await;

    // The founding itself, dropped after one poll, after two, and so on until
    // it gets through.
    let mut through = None;
    for polls in 1..2_000 {
        let other = nobody(10_000 + polls);
        let f = AtMost { f: Some(Box::pin(n.rooms.found_for_pair(&n.pen, &other))), left: polls };
        if let Some(r) = f.await {
            r.expect("founded");
            through = Some(polls);
            break;
        }
    }
    println!("the founding takes {through:?} polls");
    assert!(through.is_some_and(|p| p > 1), "the founding was never dropped half way: {through:?}");

    // The call, given up at several moments.
    for (i, ms) in [0u64, 5, 20, 60, 150, 400].into_iter().enumerate() {
        let body = json!({ "key_id": nobody(20_000 + i), "connect_request": i % 2 == 0 });
        let _ = tokio::time::timeout(Duration::from_millis(ms), ask(&n.chat, &n.token, "POST", "/v1/chat", None, Some(body))).await;
    }
    // Whatever was begun is finished by the node.
    let quiet = until(60, || async {
        let (_, v) = ask(&n.chat, &n.token, "GET", "/v1/contacts/connect-requests", None, None).await;
        v["requests"].as_array().is_some_and(|l| l.iter().all(|e| e["stage"] != json!("preparing"))).then_some(())
    })
    .await;
    assert!(quiet.is_some(), "a request begun by a call that went away never got its room");
    tokio::time::sleep(Duration::from_secs(1)).await;

    let rooms = n.rooms.rooms_of(&n.person).await.expect("the rooms");
    assert!(!rooms.is_empty());
    for r in &rooms {
        assert!(n.rooms.pair_with(&r.group).await.is_some(), "a room nobody knows of: {} ({:?})", r.group, r.name);
    }
    println!("{} rooms, each with its pair", rooms.len());
    let _ = std::fs::remove_dir_all(&n.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_stops_the_request_and_the_next_one_is_refused() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let a = alone("creq-blk-a", 0xa3).await;
    let b = alone("creq-blk-b", 0xa4).await;
    knows(&a, &b).await;
    let chat = |id: &'static str| ask(&a.chat, &a.token, "POST", "/v1/chat", Some(id), Some(json!({ "key_id": b.person, "connect_request": true })));
    let (st, v) = chat("block001").await;
    assert_eq!((st, v["request"]["stage"].is_string()), (200, true), "{v}");
    block(&a, &b).await;
    let e = out_entry(&a, &b.person).await;
    assert_eq!((e["stage"].as_str(), e["reason_id"].as_str()), (Some("stopped"), Some("connect.blocked")), "{e}");
    assert_said("block001", "stopped");
    // Asked for while the block stands: no room is made, and it says why.
    let (st, v) = chat("block002").await;
    assert_eq!((st, v["reason_id"].as_str()), (409, Some("connect.blocked")), "{v}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

// ─── Two nodes ──────────────────────────────────────────────────────────────

/// The field case: at the moment of asking, no key of the other person's is
/// here. It lands later, and nobody presses anything again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_key_arrives_late_and_the_invitation_goes_by_itself() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let (a, b) = pair(["creq-late-a", "creq-late-b"], 0xa5).await;
    let (st, v) =
        ask(&a.chat, &a.token, "POST", "/v1/chat", Some("late0001"), Some(json!({ "key_id": b.person, "connect_request": true }))).await;
    assert_eq!(st, 200, "{v}");
    let room = v["community_id"].as_str().expect("community_id").to_owned();
    let tried = until(60, || async {
        let e = out_entry(&a, &b.person).await;
        (e["tries"].as_u64().unwrap_or(0) >= 1).then_some(e)
    })
    .await
    .expect("it was never tried");
    assert_eq!(tried["stage"], json!("finding_keys"), "no key of B's is here: {tried}");
    assert_said("late0001", "invite key NO");

    // B's rows reach A's store (here by hand, through the store's own door;
    // twice, since a row may wait on one behind it).
    let rows = b.rooms.device_rows(&b.pen).await.expect("B's rows");
    for _ in 0..2 {
        for st in &rows {
            let _ = a.engine.put_edition2_statement(st, None).await;
        }
    }
    let got = until(150, || async { invitation_from(&b, &a.person).await }).await;
    let got = got.unwrap_or_else(|| panic!("the invitation never went by itself:\n{}\nA's notes {:?}", lines_of("late0001").join("\n"), a.rooms.notes()));
    assert_eq!(got["group_id"], json!(room), "{got}");

    // Both sides name the same request; each side's log tells its half.
    let there = entries(&b.chat, &b.token, &a.person, "in").await;
    assert_eq!(there.len(), 1, "{there:?}");
    assert_eq!((there[0]["request_id"].as_str(), there[0]["stage"].as_str()), (Some("late0001"), Some("arrived")), "{there:?}");
    assert_eq!(there[0]["community_id"], json!(room), "{there:?}");
    let e = comes_to(&a, &b.person, "delivered", 60).await;
    assert!(e["next_try_at"].is_null() && e["reason_id"].is_null(), "{e}");
    assert_said("late0001", &format!("connect request late0001 to {}: sending", short(&b.person)));
    assert_said("late0001", &format!("connect request late0001 to {}: delivered", short(&b.person)));
    assert_said("late0001", &format!("connect request late0001 from {}: an invitation arrived", short(&a.person)));
    assert_said("late0001", &format!("connect request late0001 from {}: it is shown", short(&a.person)));

    // B says yes: the request is accepted, and the entry at B is over.
    let (st, v) = b.post(&format!("/v1/self/invites/{room}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    comes_to(&a, &b.person, "accepted", 120).await;
    assert!(entries(&b.chat, &b.token, &a.person, "in").await.is_empty(), "an answered invitation is still listed as arrived");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The app closes the screen a moment after the press. The old call (no flag,
/// the one the released app makes) is dropped as soon as the request exists;
/// the invitation still arrives, and a second press joins what was begun.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caller_goes_away_at_once_and_the_invitation_still_arrives() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let (a, b) = pair(["creq-gone-a", "creq-gone-b"], 0xa7).await;
    let body = json!({ "key_id": b.person, "introduction": introduction(&b).await });
    let (chat, token) = (a.chat.clone(), a.token.clone());
    let call = {
        let body = body.clone();
        tokio::spawn(async move { ask(&chat, &token, "POST", "/v1/chat", Some("gone0001"), Some(body)).await })
    };
    let begun = until(30, || async { entries(&a.chat, &a.token, &b.person, "out").await.into_iter().next() }).await;
    assert!(begun.is_some(), "the request was never begun");
    call.abort();
    let _ = call.await;

    let got = until(120, || async { invitation_from(&b, &a.person).await }).await;
    let got = got.unwrap_or_else(|| panic!("nothing arrived:\n{}", lines_of("gone0001").join("\n")));
    let there = entries(&b.chat, &b.token, &a.person, "in").await;
    assert_eq!(there[0]["request_id"], json!("gone0001"), "the receiver knows the sender's id: {there:?}");

    let (st, v) = ask(&a.chat, &a.token, "POST", "/v1/chat", Some("gone0002"), Some(body)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["community_id"], got["group_id"], "a second press founded another room: {v}");
    assert!(v["invitation_id"].is_string(), "{v}");
    assert_eq!(out_entry(&a, &b.person).await["request_id"], json!("gone0001"));
    let rooms = a.rooms.rooms_of(&a.person).await.expect("A's rooms");
    assert_eq!(rooms.len(), 1, "one room for the two: {rooms:?}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The receiver blocked the sender: to the sender it looks delivered; the
/// receiver's owner reads that it came and why it is not shown; the sender's
/// node is told nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_there_looks_delivered_here_and_never_leaves_that_node() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let (a, b) = pair(["creq-hid-a", "creq-hid-b"], 0xa9).await;
    knows(&b, &a).await;
    block(&b, &a).await;
    let intro = introduction(&b).await;
    let (st, v) = ask(
        &a.chat,
        &a.token,
        "POST",
        "/v1/chat",
        Some("hidden01"),
        Some(json!({ "key_id": b.person, "introduction": intro, "connect_request": true })),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    comes_to(&a, &b.person, "delivered", 120).await;
    let there = until(60, || async {
        let _ = b.get("/v1/self/invites").await;
        entries(&b.chat, &b.token, &a.person, "in").await.into_iter().next()
    })
    .await
    .expect("B's owner is never told that it came");
    assert_eq!(
        (there["request_id"].as_str(), there["stage"].as_str(), there["reason_id"].as_str()),
        (Some("hidden01"), Some("not_shown"), Some("connect.in_blocked")),
        "{there}"
    );
    assert!(invitation_from(&b, &a.person).await.is_none(), "a blocked person's invitation is listed");
    assert_said("hidden01", &format!("connect request hidden01 from {}: it is NOT shown", short(&a.person)));
    // A minute on, A's node still knows no more than "delivered".
    tokio::time::sleep(Duration::from_secs(20)).await;
    let e = out_entry(&a, &b.person).await;
    assert_eq!((e["stage"].as_str(), e["reason_id"].is_null()), (Some("delivered"), true), "{e}");
    assert!(entries(&a.chat, &a.token, &b.person, "in").await.is_empty());
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

// ─── Three nodes ────────────────────────────────────────────────────────────

/// One person asks two others at the same moment: two requests, two rooms, and
/// both arrive under their own ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_are_asked_at_the_same_time() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let p = free_ports(3);
    let a = rooms_support::node("creq-tri-a", 0xab, Some((addr(p[0]), Vec::new()))).await;
    let b = rooms_support::node("creq-tri-b", 0xac, Some((addr(p[1]), vec![addr(p[0])]))).await;
    let c = rooms_support::node("creq-tri-c", 0xad, Some((addr(p[2]), vec![addr(p[0])]))).await;
    for n in [&a, &b, &c] {
        claimed(n);
    }
    linked(&a, &b).await;
    linked(&a, &c).await;
    let (ib, ic) = (introduction(&b).await, introduction(&c).await);
    let to = |who: &Node, id: &'static str, intro: Value| {
        let body = json!({ "key_id": who.person, "introduction": intro, "connect_request": true });
        ask(&a.chat, &a.token, "POST", "/v1/chat", Some(id), Some(body))
    };
    let (rb, rc) = tokio::join!(to(&b, "tria000b", ib), to(&c, "tria000c", ic));
    assert_eq!((rb.0, rc.0), (200, 200), "{} {}", rb.1, rc.1);
    assert_ne!(rb.1["community_id"], rc.1["community_id"], "one room for two people");
    for (n, id, room) in [(&b, "tria000b", &rb.1["community_id"]), (&c, "tria000c", &rc.1["community_id"])] {
        let got = until(120, || async { invitation_from(n, &a.person).await }).await;
        let got = got.unwrap_or_else(|| panic!("{} got nothing:\n{}", n.name, lines_of(id).join("\n")));
        assert_eq!(&got["group_id"], room, "{got}");
        assert_eq!(entries(&n.chat, &n.token, &a.person, "in").await[0]["request_id"], json!(id));
    }
    for n in [&a, &b, &c] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
