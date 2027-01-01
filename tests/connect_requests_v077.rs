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
//!   itself; the same where a node offered the rows and they land a minute
//!   later; the caller goes away at once and the invitation still arrives; the
//!   receiver's log line carries the sender's id; a block at the receiver looks
//!   like `delivered` to the sender and is told to the receiver's owner only;
//!   an add without the flag sends this person's rows and lists no request;
//! - a room an earlier try left half made is finished and used;
//! - an open request accepts the other's own invitation, from an older sender
//!   too; the claim is proven first;
//! - three nodes: two people are asked at the same time; somebody blocked after
//!   they were invited says yes and is not let in.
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
        // Why an invitation is not accepted: every field, for a failing run.
        if e.metadata().target() == "ciris_server::rooms::pair" {
            struct All(String);
            impl tracing::field::Visit for All {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    self.0 += &format!(" {}={v:?}", f.name());
                }
            }
            let mut m = All("one chat:".to_owned());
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
            .with(Keep.with_filter(
                tracing_subscriber::filter::Targets::new()
                    .with_default(tracing_subscriber::filter::LevelFilter::INFO)
                    .with_target("ciris_server::rooms::pair", tracing_subscriber::filter::LevelFilter::DEBUG),
            ))
            .try_init();
    });
}

/// A line that says both `a` and `b`.
fn a_line_with(a: &str, b: &str) -> Option<String> {
    LINES.lock().unwrap().iter().find(|l| l.contains(a) && l.contains(b)).cloned()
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
        None => panic!(
            "{}'s request never came to {stage}: {}; notes {:?}\n{}",
            n.name,
            out_entry(n, person).await,
            n.rooms.notes(),
            {
                let l = lines_of("one chat");
                l[l.len().saturating_sub(12)..].join("\n")
            }
        ),
    }
}

/// [`comes_to`] while `other` reads its mail too. A node in this process has no
/// mail loop: it tells the mesh whose mail it takes only when its mail is read,
/// and until then nothing addressed to its person has anywhere to go.
async fn comes_to_with(n: &Node, other: &Node, stage: &str, secs: u64) -> Value {
    let got = until(secs, || async {
        let _ = (n.get("/v1/self/invites").await, other.get("/v1/self/invites").await);
        let e = out_entry(n, &other.person).await;
        (e["stage"] == json!(stage)).then_some(e)
    })
    .await;
    match got {
        Some(e) => e,
        None => panic!("{}'s request never came to {stage}: {}; notes {:?}", n.name, out_entry(n, &other.person).await, n.rooms.notes()),
    }
}

async fn invitation_from(n: &Node, person: &str) -> Option<Value> {
    let (_, v) = n.get("/v1/self/invites").await;
    v["invites"].as_array().and_then(|l| l.iter().find(|i| i["claims_to_be"] == json!(person)).cloned())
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

async fn unblock(on: &Node, who: &Node) {
    let path = format!("/v1/federation/peers/{}/trust", who.person);
    let (st, v) = rooms_support::call(&on.chat, "PUT", &path, Some(on.token.as_str()), Some(json!({ "trust": "trusted" }))).await;
    assert_eq!(st.as_u16(), 200, "unblock: {v}");
}

/// `of`'s device rows go through `to`'s door by hand (twice, since a row may
/// wait on one behind it).
async fn hand_over(of: &Node, to: &Node) {
    let rows = of.rooms.device_rows(&of.pen).await.expect("the device rows");
    for _ in 0..2 {
        for st in &rows {
            let _ = to.engine.put_edition2_statement(st, None).await;
        }
    }
}

/// How many are in `room`, as `n` reads it.
async fn members(n: &Node, room: &str) -> Option<u64> {
    let (st, row) = n.get(&format!("/v1/communities/{room}")).await;
    if st.as_u16() != 200 {
        return None;
    }
    let row = if row.get("community_id").is_some() { row } else { row["data"].clone() };
    row["member_count"].as_u64()
}

/// `who` announce their nodes, as the first-run wizard does, and each of `all`
/// comes to read whose they are.
async fn announced(who: &[&Node], all: &[&Node]) {
    for n in who {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .unwrap_or_else(|e| panic!("{} announces its node: {e}", n.name));
    }
    for n in who {
        for at in all {
            let known = until(90, || async {
                let dir = at.engine.federation_directory();
                let owner = ciris_server::auth::ownership::owner_of(dir.as_ref(), &n.node_key).await.ok().flatten();
                (owner.as_deref() == Some(n.person.as_str())).then_some(())
            })
            .await;
            assert!(known.is_some(), "{} never read whose node {}'s is", at.name, n.name);
        }
    }
}

/// The invitation into `room` in `n`'s list.
async fn invited_into(n: &Node, room: &str) -> Option<Value> {
    let (_, v) = n.get("/v1/self/invites").await;
    v["invites"].as_array().and_then(|l| l.iter().find(|i| i["group_id"] == json!(room)).cloned())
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
    // Every poll at first, then in growing steps: each try founds a room of its
    // own, and every one of some hundred points took over 25 minutes.
    let mut points = Vec::new();
    let mut at = 1usize;
    while at < 4_000 {
        points.push(at);
        at += 1 + at / 6;
    }
    for polls in points {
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

/// A room an earlier try left half made (founded, and this node never placed in
/// it) is remembered for the two: the next request finishes it and uses it. No
/// further room, and it is not called unfinished while the request is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_half_made_room_is_finished_and_used() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let n = alone("creq-half", 0xaf).await;
    // A founding dropped after one poll, two, and so on, until one was dropped
    // between the room and this node's binding in it. On a busy machine one can get
    // through whole before that moment was hit: then it begins at one poll again.
    let (mut half, mut polls, mut whole) = (None, 0, 0);
    for n_th in 1..2_000 {
        polls += 1;
        let other = nobody(30_000 + n_th);
        let through = AtMost { f: Some(Box::pin(n.rooms.found_for_pair(&n.pen, &other))), left: polls }.await.is_some();
        // A write that was under way when it was dropped still ends.
        tokio::time::sleep(Duration::from_millis(20)).await;
        if let Ok(Some(r)) = n.rooms.pair_room(&n.person, &other).await {
            if ciris_server::room_binding::nodes_in_room(&n.engine, &r.group).await.is_empty() {
                half = Some((other, r.group));
                break;
            }
        }
        if through {
            (polls, whole) = (0, whole + 1);
            assert!(whole < 8, "eight foundings got through and none was dropped half way");
        }
    }
    let (other, room) = half.expect("no founding was dropped between the room and the binding");
    let flag = |v: Value| {
        v["communities"].as_array().and_then(|l| l.iter().find(|c| c["community_id"] == json!(room)).cloned()).expect("the room is listed")
            ["unfinished_chat"]
            .clone()
    };
    let (_, v) = ask(&n.chat, &n.token, "GET", "/v1/communities", None, None).await;
    assert_eq!(flag(v), json!(true), "nothing works on it yet");

    let (st, v) =
        ask(&n.chat, &n.token, "POST", "/v1/chat", Some("finish01"), Some(json!({ "key_id": other, "connect_request": true }))).await;
    assert_eq!((st, v["community_id"].as_str()), (200, Some(room.as_str())), "another room was founded: {v}");
    assert_eq!(v["freshly_created"], json!(false), "{v}");
    assert!(!ciris_server::room_binding::nodes_in_room(&n.engine, &room).await.is_empty(), "the room is still half made");
    assert_said("finish01", "is finished now and used");
    let (_, v) = ask(&n.chat, &n.token, "GET", "/v1/communities", None, None).await;
    assert_eq!(flag(v), json!(false), "a request works on it");
    let mut theirs = 0;
    for r in n.rooms.rooms_of(&n.person).await.expect("the rooms") {
        theirs += usize::from(n.rooms.pair_with(&r.group).await.as_deref() == Some(other.as_str()));
    }
    assert_eq!(theirs, 1, "one room for the two");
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
    // What the node that was asked answered is in the line.
    assert!(
        lines_of("late0001").iter().any(|l| l.contains("linked node") || l.contains("their device")),
        "{:?}",
        lines_of("late0001")
    );

    // B's rows reach A's store.
    hand_over(&b, &a).await;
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
    // Both sides read their mail: A's node asks B's device to prove the key.
    let yes = until(120, || async {
        let _ = (a.get("/v1/self/invites").await, b.get("/v1/self/invites").await);
        (out_entry(&a, &b.person).await["stage"] == json!("accepted")).then_some(())
    })
    .await;
    assert!(yes.is_some(), "B's yes never counted: {}; A's notes {:?}", out_entry(&a, &b.person).await, a.rooms.notes());
    assert!(entries(&b.chat, &b.token, &a.person, "in").await.is_empty(), "an answered invitation is still listed as arrived");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The field case itself (a person's phone, December 2026): the other's node
/// OFFERS their rows, and the store does not take them for a minute. "Offered"
/// is not "here": the request stays open, says so, and goes by itself once they
/// land. The store is kept from taking them by a second writer that holds the
/// database; reads go on meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rows_are_offered_and_land_a_minute_later() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let (a, b) = pair(["creq-held-a", "creq-held-b"], 0xb1).await;
    // Both announced: each node reads the other as its person's, so B's node
    // may name to A's the rows B addresses to A.
    announced(&[&a, &b], &[&a, &b]).await;

    let body = json!({ "key_id": b.person, "connect_request": true });
    let (st, v) = ask(&a.chat, &a.token, "POST", "/v1/chat", Some("heldup01"), Some(body)).await;
    assert_eq!(st, 200, "{v}");
    let room = v["community_id"].as_str().expect("community_id").to_owned();
    let tried = until(60, || async { (out_entry(&a, &b.person).await["tries"].as_u64() >= Some(1)).then_some(()) }).await;
    assert!(tried.is_some(), "it was never tried");

    // From here A's store takes nothing. A's routes are left alone meanwhile
    // (a session may be written to); the log tells.
    let writer = rusqlite::Connection::open(a.home.join("ciris.db")).expect("a second connection");
    writer.busy_timeout(Duration::from_secs(30)).expect("busy_timeout");
    writer.execute_batch("BEGIN IMMEDIATE").expect("hold the database");
    b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("B addresses its rows to A");
    let offered = until(180, || async {
        (a_line_with("heldup01: rows of", "landed 0, an invite key reads: NO; meanwhile").is_some()
            && a_line_with("heldup01", "connect.rows_not_kept").is_some())
        .then_some(())
    })
    .await;
    writer.execute_batch("ROLLBACK").expect("let go");
    drop(writer);
    assert!(offered.is_some(), "B's rows were never offered, or the log does not say what became of them:\n{}", lines_of("heldup01").join("\n"));
    assert_said("heldup01", "rows not kept (not_landed_yet)");
    assert_said("heldup01", "mesh_want_ids_sent +");
    assert!(a_line_with("heldup01", ": sending").is_none(), "an invitation went with no key here");

    // The rows land, and nobody presses anything.
    let got = until(180, || async { invitation_from(&b, &a.person).await }).await;
    let got = got.unwrap_or_else(|| panic!("the invitation never went by itself:\n{}", lines_of("heldup01").join("\n")));
    assert_eq!(got["group_id"], json!(room), "{got}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The claim is proven first: an invitation from a sender before 0.7.7 waits
/// until that person's node is known here, and the open request then accepts it
/// by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_senders_invitation_is_accepted_once_it_is_proven() {
    use ciris_verify_core::cde;
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let (a, b) = pair(["creq-old-a", "creq-old-b"], 0xb9).await;
    hand_over(&a, &b).await;
    let theirs = b.rooms.found_for_pair(&b.pen, &a.person).await.expect("B's room");
    b.rooms.invite_with(&theirs, &b.pen, &a.person, &[], true).await.expect("B invites A");
    assert!(until(90, || async { invited_into(&a, &theirs.group).await }).await.is_some(), "B's invitation never arrived");
    // As the older sender writes it: the same signed rows, fewer words.
    let text = a.rooms.invitation_part(&theirs.group, 0, usize::MAX).await.expect("the store").expect("the kept text");
    let cde::Value::Map(mut words) = cde::decode(&text).expect("decodes") else { panic!("not a map") };
    words.retain(|(k, _)| !matches!(k.as_text(), Some("inviter_person" | "request_id")));
    assert!(words.iter().any(|(k, _)| k.as_text() == Some("inviter_binding")), "the proof is in it");
    assert!(a.rooms.take_passed_invitation(&a.person, &cde::encode(&cde::Value::Map(words))).await.expect("held"));

    let listed = invited_into(&a, &theirs.group).await.expect("listed");
    assert!(listed["inviter_proven"].is_null() && listed.get("inviter_proven").is_some(), "B's node is not known here: {listed}");
    assert_eq!(listed["claims_to_be"], json!(b.person), "{listed}");
    assert!(listed["chat_with"].is_null(), "an app that knows no inviter_proven must not draw it as B's: {listed}");
    assert!(a_line_with(&format!("from {}", short(&b.person)), "is NOT proven").is_some(), "the log does not say it is unproven");

    let (st, v) =
        ask(&a.chat, &a.token, "POST", "/v1/chat", Some("older001"), Some(json!({ "key_id": b.person, "connect_request": true }))).await;
    assert_eq!(st, 200, "{v}");
    assert_ne!(v["community_id"], json!(theirs.group), "accepted before it was proven: {v}");
    let e = out_entry(&a, &b.person).await;
    assert!(!["accepted", "stopped", "declined"].contains(&e["stage"].as_str().unwrap_or("")), "{e}");

    announced(&[&b], &[&a]).await;
    let e = comes_to(&a, &b.person, "accepted", 150).await;
    assert_eq!(e["community_id"], json!(theirs.group), "the two share B's room: {e}");
    assert_eq!(a.rooms.pair_with(&theirs.group).await.as_deref(), Some(b.person.as_str()));
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The claim is proven first, with an open request: one that is not proven is
/// listed as that and moves nothing; the person's own is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_claim_is_proven_first() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let p = free_ports(3);
    let a = rooms_support::node("creq-say-a", 0xbb, Some((addr(p[0]), Vec::new()))).await;
    let b = rooms_support::node("creq-say-b", 0xbc, Some((addr(p[1]), vec![addr(p[0])]))).await;
    let eve = rooms_support::node("creq-say-e", 0xbd, Some((addr(p[2]), vec![addr(p[0])]))).await;
    for n in [&a, &b, &eve] {
        claimed(n);
    }
    linked(&a, &b).await;
    linked(&a, &eve).await;
    announced(&[&b, &eve], &[&a]).await;
    let (st, v) =
        ask(&a.chat, &a.token, "POST", "/v1/chat", Some("claims01"), Some(json!({ "key_id": b.person, "connect_request": true }))).await;
    assert_eq!(st, 200, "{v}");
    let mine = v["community_id"].as_str().expect("community_id").to_owned();
    let before = out_entry(&a, &b.person).await;

    hand_over(&a, &eve).await;
    let mut as_bob = eve.pen.clone();
    as_bob.pen.iss = b.person.clone();
    let hers = eve.rooms.found_for_pair(&as_bob, &a.person).await.expect("Eve's room");
    eve.rooms.invite_with(&hers, &as_bob, &a.person, &[], true).await.expect("Eve's invitation");
    let listed = until(90, || async { invited_into(&a, &hers.group).await }).await.expect("it is not hidden");
    assert_eq!(listed["inviter_proven"], json!(false), "{listed}");
    assert_eq!(listed["superseded"], json!(false), "an app would hide it: {listed}");
    let there = entries(&a.chat, &a.token, &b.person, "in").await;
    assert!(there.iter().any(|e| e["community_id"] == json!(hers.group) && e["inviter_proven"] == json!(false)), "{there:?}");
    assert!(a_line_with(&format!("from {}", short(&b.person)), "is somebody else's").is_some(), "the log does not say why");

    let (st, _) = ask(&a.chat, &a.token, "POST", "/v1/contacts/connect-requests/claims01/try", None, None).await;
    assert_eq!(st, 200);
    for _ in 0..15 {
        let _ = a.get("/v1/self/invites").await;
        let e = out_entry(&a, &b.person).await;
        assert_eq!((&e["request_id"], &e["community_id"]), (&json!("claims01"), &json!(mine)), "{e}");
        assert_eq!(e["stage"], before["stage"], "her request was moved by it: {e}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(invited_into(&a, &hers.group).await.is_some(), "it was answered by itself");

    // Accepted by hand it is a room like any other.
    let (st, v) = a.post(&format!("/v1/self/invites/{}/accept", hers.group), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!(a.rooms.pair_with(&hers.group).await, None, "it is listed as the chat with Bob");
    let e = out_entry(&a, &b.person).await;
    assert_eq!((e["stage"].clone(), e["community_id"].clone()), (before["stage"].clone(), json!(mine)), "{e}");

    // Bob asks for himself.
    let body = json!({ "key_id": a.person, "introduction": introduction(&a).await });
    let (st, v) = b.post("/v1/chat", body).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let bobs = v["community_id"].as_str().expect("community_id").to_owned();
    let e = comes_to(&a, &b.person, "accepted", 180).await;
    assert_eq!(e["community_id"], json!(bobs), "{e}");
    assert_eq!(a.rooms.pair_with(&bobs).await.as_deref(), Some(b.person.as_str()));
    for n in [&a, &b, &eve] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// `POST /v1/contacts` without the flag: the node sends this person's rows to
/// the contact by itself and says so in the log; the owner's list names no
/// request. An add again sends them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_without_the_flag_sends_the_rows_and_lists_nothing() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let (a, b) = pair(["creq-add-a", "creq-add-b"], 0xb3).await;
    // B asked first: A holds B's binding addressed to A, and can add B by ID. (Not
    // by B's sealed rows: they name the node by this PROCESS's wire identity, and
    // two nodes in one process have none. The harness covers them.)
    announced(&[&a, &b], &[&a, &b]).await;
    b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("B addresses its rows to A");
    let asked = until(120, || async {
        let _ = a.rooms.fetch_person_rows(&b.person).await;
        let held = a.rooms.inbound_contact_bindings(&a.person).await.unwrap_or_default();
        held.iter().any(|(who, ..)| *who == b.person).then_some(())
    })
    .await;
    assert!(asked.is_some(), "A never held B's binding addressed to A; A's notes {:?}", a.rooms.notes());

    for id in ["addrow01", "addrow02"] {
        let (st, v) = ask(&a.chat, &a.token, "POST", "/v1/contacts", Some(id), Some(json!({ "key_id": b.person }))).await;
        assert_eq!(st, 200, "{v}");
        assert!(v.get("request").is_none(), "a request nobody asked for: {v}");
        let went = until(90, || async { a_line_with(&format!("contact rows {id}"), ": done").map(|_| ()) }).await;
        assert!(went.is_some(), "the rows never went:\n{}", lines_of(id).join("\n"));
        assert_said(id, &format!("this person's rows went to {} sealed", short(&b.person)));
        assert!(entries(&a.chat, &a.token, &b.person, "out").await.is_empty(), "the rows are listed as a request");
    }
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
    // B's node takes no mail yet, and there is no mail node: the entry says so and
    // names no time, since the invitation leaves when there is a way.
    let waits = until(30, || async {
        let e = out_entry(&a, &b.person).await;
        (e["stage"] == json!("sending") && e["reason_id"] == json!("connect.no_route_yet")).then_some(e)
    })
    .await;
    let waits = waits.unwrap_or_else(|| panic!("a request nobody takes must say so: {:?}", lines_of("hidden01")));
    assert!(waits["next_try_at"].is_null(), "{waits}");
    let began = std::time::Instant::now();
    comes_to_with(&a, &b, "delivered", 120).await;
    println!("it left {:.1} s after B's node took mail", began.elapsed().as_secs_f32());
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

/// Alice invites Bob into a room she shares with Carol, then blocks him. His yes
/// comes after that: he is not let in, nobody else's seat moves, he is told
/// nothing, and an unblock alone changes nothing. A new invitation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn somebody_blocked_who_says_yes_is_not_let_in() {
    let _one = ONE_AT_A_TIME.lock().await;
    keep_the_log();
    let p = free_ports(3);
    let a = rooms_support::node("creq-yes-a", 0xb5, Some((addr(p[0]), Vec::new()))).await;
    let b = rooms_support::node("creq-yes-b", 0xb6, Some((addr(p[1]), vec![addr(p[0])]))).await;
    let c = rooms_support::node("creq-yes-c", 0xb7, Some((addr(p[2]), vec![addr(p[0])]))).await;
    for n in [&a, &b, &c] {
        claimed(n);
    }
    linked(&a, &b).await;
    linked(&a, &c).await;
    knows(&a, &b).await;
    // A room takes in the adder's contacts only.
    for who in [&b, &c] {
        a.rooms.address_to_contact(&a.pen, &who.person, None).await.unwrap_or_else(|r| panic!("a contact: {r}"));
    }
    let (st, made) = a.post("/v1/communities", json!({ "name": "the walkers", "private": true })).await;
    assert!(st.is_success(), "{made}");
    let room = made["community_id"].as_str().expect("community_id").to_owned();
    let invite = |who: &Node, intro: Value| {
        let (path, body) = (format!("/v1/communities/{room}/invites"), json!({ "key_id": who.person, "introduction": intro }));
        let a = &a;
        async move {
            let (st, v) = a.post(&path, body).await;
            assert!(st.is_success(), "the invitation: {v}");
        }
    };
    invite(&c, introduction(&c).await).await;
    waits_there(&c, &room).await;
    accept(&c, &room).await;
    comes_to_count(&a, &[&a, &c], &room, 2).await;

    invite(&b, introduction(&b).await).await;
    waits_there(&b, &room).await;
    block(&a, &b).await;
    // To Bob it is a yes like any other.
    accept(&b, &room).await;
    let said = until(120, || async {
        let _ = (a.get("/v1/self/invites").await, b.get("/v1/self/invites").await);
        a_line_with("they said yes to the invitation", &short(&b.person))
    })
    .await;
    let said = said.unwrap_or_else(|| panic!("Alice's log does not say that Bob's yes came; her notes {:?}", a.rooms.notes()));
    assert!(said.starts_with("connect request ") && said.contains("they are not let in"), "{said}");
    nobody_comes(&a, &[&a, &b, &c], &room, 2).await;

    unblock(&a, &b).await;
    nobody_comes(&a, &[&a, &b, &c], &room, 2).await;
    assert_eq!(members(&c, &room).await, Some(2), "Carol's room changed");

    // Invited anew, his yes counts. Two are in the room, so it takes both: Alice's
    // node writes him in, and Carol agrees.
    invite(&b, introduction(&b).await).await;
    let agreed = until(180, || async {
        for n in [&a, &b, &c] {
            let _ = n.get("/v1/self/invites").await;
        }
        for row in written_in(&c, &room).await {
            let _ = c.post(&format!("/v1/chat/{room}/pending/{row}/voice"), json!({})).await;
        }
        (members(&a, &room).await == Some(3)).then_some(())
    })
    .await;
    assert!(agreed.is_some(), "Bob was never let in after a new invitation; Alice's notes {:?}", a.rooms.notes());
    for n in [&a, &b, &c] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// `n` holds the invitation into `room`.
async fn waits_there(n: &Node, room: &str) {
    let got = until(120, || async {
        let (_, v) = n.get("/v1/self/invites").await;
        v["invites"].as_array().is_some_and(|l| l.iter().any(|i| i["group_id"] == json!(room))).then_some(())
    })
    .await;
    assert!(got.is_some(), "{} never held the invitation into {room}", n.name);
}

async fn accept(n: &Node, room: &str) {
    let (st, v) = n.post(&format!("/v1/self/invites/{room}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{} says yes: {v}", n.name);
}

/// `at` comes to read `count` people in `room` while the mail of `all` is read.
async fn comes_to_count(at: &Node, all: &[&Node], room: &str, count: u64) {
    let got = until(180, || async {
        for n in all {
            let _ = n.get("/v1/self/invites").await;
        }
        (members(at, room).await == Some(count)).then_some(())
    })
    .await;
    assert!(got.is_some(), "{} reads {:?} people, not {count}; notes {:?}", at.name, members(at, room).await, at.rooms.notes());
}

/// The rows that would let somebody into `room` and wait for `n`'s voice or
/// another's. In a room of two a wrong one would sit here, and the count of people
/// would not show it.
async fn written_in(n: &Node, room: &str) -> Vec<String> {
    let (_, v) = n.get(&format!("/v1/chat/{room}/pending")).await;
    v["pending"]
        .as_array()
        .map(|l| l.iter().filter(|p| p["leaf"] == json!("widening")).filter_map(|p| p["row"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

/// For twenty seconds `at` reads `count` people in `room` and no more, and nobody
/// is about to be let in.
async fn nobody_comes(at: &Node, all: &[&Node], room: &str, count: u64) {
    for _ in 0..20 {
        for n in all {
            let _ = n.get("/v1/self/invites").await;
        }
        assert_eq!(members(at, room).await, Some(count), "somebody was let in; notes {:?}", at.rooms.notes());
        assert!(written_in(at, room).await.is_empty(), "{} wrote somebody in; notes {:?}", at.name, at.rooms.notes());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
