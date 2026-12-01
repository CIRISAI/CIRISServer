//! 0.6 rev 19: ADD A DEVICE on two real nodes (edge v47.0.0, persist 62.0.2),
//! through the routes (`crate::add_device::router`) a client calls.
//!
//! A is the owner's node: its person opens "add a device" and gets their
//! contact code. B is the new device: `POST /v1/setup/add-device {code}`. Edge
//! holds B's join on A until the owner matches the two screens.
//!
//! | test | what it proves |
//! |---|---|
//! | `online_join_shows_one_code_and_a_confirm_seats_the_device` | same digits and words on both screens; nothing written while held; confirm → the device key's record (issued by the person) and the `DeviceUnderPerson` occurrence with both voices; persist's `devices_of(person)` lists the device live on A and on B |
//! | `a_deny_writes_nothing` | deny → B answers `add_device.denied`; neither node holds a row about the device key |
//! | `the_contact_code_path` | `via: contact_code` → `MeshHandle::dial_contact_code` first; what edge v47.0.0's persist adapter answers is reported by name |
//! | `a_second_pending_join_is_refused_by_name` | a second `POST` while one is held → `add_device.join_in_flight`; a second join on the wire from the same key → A's door counts `mesh_request_key_pending` and never shows it to the owner |
//!
//! `timeout 900 cargo test --test add_device_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use rooms_support::{call, until, Node};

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

struct Pair {
    a: Node,
    b: Node,
    ra: axum::Router,
    rb: axum::Router,
    code: String,
}

async fn pair(seed: u8) -> Pair {
    let al: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == al.port() {
        pb = free_port();
    }
    let bl: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("ada", seed, Some((al, Vec::new()))).await;
    let b = rooms_support::node("adb", seed + 1, Some((bl, vec![al]))).await;
    let host = |n: &Node| {
        let rooms = n.rooms.clone();
        let mesh = n.mesh.clone().expect("mesh");
        async move { ciris_server::add_device::AddDevice::install(rooms, mesh).await.expect("install") }
    };
    let (ha, hb) = (host(&a).await, host(&b).await);
    // Let the two nodes' links settle (a duplicate link is closed early on;
    // a join sent on the one that closes is lost and only times out).
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let settled = until(90, || async { (ma.knows_peer(&b.node_key) && mb.knows_peer(&a.node_key)).then_some(()) }).await;
    println!("links settled: {}", settled.is_some());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let ra = ciris_server::add_device::router(Arc::clone(&a.engine), a.home.join("user_seeds"), a.rooms.clone(), Some(ha));
    let rb = ciris_server::add_device::router(Arc::clone(&b.engine), b.home.join("user_seeds"), b.rooms.clone(), Some(hb));

    // A opens "add a device": the person's contact code naming A.
    let (st, opened) = call(&ra, "POST", "/v1/self/add-device", Some(&a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "open: {opened}");
    assert_eq!(opened["person"], a.person.as_str());
    assert_eq!(opened["node_key_id"], a.node_key.as_str());
    let code = opened["code"].as_str().expect("code").to_owned();
    let t = ciris_server::add_device::target_of(&code).expect("the code reads");
    assert_eq!(t.person, a.person);
    assert_eq!(t.node, a.node_key);
    assert_eq!(
        t.destination,
        a.mesh.as_ref().unwrap().destination(),
        "the code's transport identity derives A's own destination"
    );
    Pair { a, b, ra, rb, code }
}

async fn b_status(p: &Pair) -> Value {
    call(&p.rb, "GET", "/v1/setup/add-device", None, None).await.1
}

/// The held request on A once its code shows, and B's code at the same time.
async fn both_codes(p: &Pair) -> (Value, Value) {
    let held = until(90, || async {
        let (_, l) = call(&p.ra, "GET", "/v1/self/add-device", Some(&p.a.token), None).await;
        l["requests"]
            .as_array()
            .and_then(|r| r.iter().find(|x| x["state"] == "held").cloned())
    })
    .await;
    let Some(held) = held else {
        let b = b_status(p).await;
        let ra = {
            let g = p.a.mesh.as_ref().unwrap().handle().await;
            format!("{:?} {:?}", g.as_ref().map(|h| h.refusal_totals()), g.as_ref().map(|h| h.metrics_totals()))
        };
        let rb = {
            let g = p.b.mesh.as_ref().unwrap().handle().await;
            format!("{:?} {:?}", g.as_ref().map(|h| h.refusal_totals()), g.as_ref().map(|h| h.metrics_totals()))
        };
        panic!("no join was held on A; B says {b}; A refusals {ra}; B refusals {rb}");
    };
    let at_b = until(30, || async {
        let s = call(&p.rb, "GET", "/v1/setup/add-device", None, None).await.1;
        s.get("digits").is_some().then_some(s)
    })
    .await
    .expect("B shows a code");
    (held, at_b)
}


async fn b_ends(p: &Pair, secs: u64) -> Value {
    until(secs, || async {
        let s = b_status(p).await;
        let st = s["state"].as_str().unwrap_or("").to_owned();
        (!matches!(st.as_str(), "dialling" | "waiting_for_owner" | "seating")).then_some(s)
    })
    .await
    .unwrap_or_else(|| panic!("B's join never ended"))
}

async fn stop(p: Pair) {
    p.a.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    p.b.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_join_shows_one_code_and_a_confirm_seats_the_device() {
    let p = pair(0x91).await;
    let (st, started) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "label": "test laptop", "device_class": "laptop" }))).await;
    assert_eq!(st, 202, "join: {started}");
    let (held, at_b) = both_codes(&p).await;
    println!("A shows {held}\nB shows {at_b}");
    assert_eq!(held["digits"], at_b["digits"], "one code on both screens");
    assert_eq!(held["words"], at_b["words"]);
    let device = at_b["device_key_id"].as_str().expect("B names its device key").to_owned();
    assert_eq!(p.a.rooms.rows_about_key(&device).await.unwrap(), 0, "nothing is written while the join is held");

    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 120).await;
    println!("B ends {end}");
    assert_eq!(end["state"], "seated", "{end}");
    assert_eq!(end["seated_at_owner"], true, "{end}");
    assert!(p.a.rooms.device_seated(&p.a.person, &device).await.unwrap(), "persist on A reads the device as the person's");
    assert!(p.b.rooms.device_seated(&p.a.person, &device).await.unwrap(), "persist on B reads the device as the person's");
    let (_, l) = call(&p.ra, "GET", "/v1/self/add-device", Some(&p.a.token), None).await;
    let row = l["requests"].as_array().unwrap().iter().find(|r| r["link"] == link).cloned().unwrap();
    assert_eq!(row["state"], "seated", "{row}");
    assert_eq!(row["device_key_id"], device.as_str());
    stop(p).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deny_writes_nothing() {
    let p = pair(0xa1).await;
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (held, at_b) = both_codes(&p).await;
    assert_eq!(held["digits"], at_b["digits"]);
    let device = at_b["device_key_id"].as_str().unwrap().to_owned();
    let link = held["link"].as_u64().unwrap();
    let (st, d) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/deny"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "deny: {d}");
    let end = b_ends(&p, 60).await;
    println!("B ends {end}");
    assert_eq!(end["state"], "denied", "{end}");
    assert_eq!(end["reason_id"], "add_device.denied");
    assert!(end["error"].as_str().is_some_and(|e| e.contains(' ')), "English beside the id");
    assert_eq!(p.a.rooms.rows_about_key(&device).await.unwrap(), 0, "A wrote nothing about the device");
    assert_eq!(p.b.rooms.rows_about_key(&device).await.unwrap(), 0, "B wrote nothing about the device");
    assert!(!p.a.rooms.device_seated(&p.a.person, &device).await.unwrap());
    // A second decision on a decided code is refused by name.
    let (st, again) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 409, "{again}");
    assert_eq!(again["reason_id"], "add_device.not_waiting");
    stop(p).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_contact_code_path() {
    let p = pair(0xb1).await;
    let (st, s) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "via": "contact_code" }))).await;
    assert_eq!(st, 202, "{s}");
    assert_eq!(s["via"], "contact_code");
    // Either the dial keys and the join is held on A, or edge names its wait.
    let out = until(60, || async {
        let s = b_status(&p).await;
        if s.get("digits").is_some() || s["state"] == "failed" {
            return Some(s);
        }
        None
    })
    .await
    .expect("the contact-code join neither showed a code nor ended");
    println!("contact-code path: B says {out}");
    if out.get("digits").is_some() {
        let (held, at_b) = both_codes(&p).await;
        assert_eq!(held["digits"], at_b["digits"]);
        let link = held["link"].as_u64().unwrap();
        let (st, _) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
        assert_eq!(st, 200);
        let end = b_ends(&p, 120).await;
        assert_eq!(end["state"], "seated", "{end}");
    } else {
        // Edge v47.0.0's persist adapter answers `record_dial_hints`
        // `Unavailable`: `dial_contact_code` is a named wait for ever.
        assert_eq!(out["reason_id"], "add_device.contact_dial_waiting", "{out}");
        assert_eq!(out["detail"], "mesh_code_dial_waiting_hints", "{out}");
        let (_, l) = call(&p.ra, "GET", "/v1/self/add-device", Some(&p.a.token), None).await;
        assert!(l["requests"].as_array().unwrap().is_empty(), "nothing reached A: {l}");
    }
    stop(p).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_pending_join_is_refused_by_name() {
    let p = pair(0xc1).await;
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (held, _at_b) = both_codes(&p).await;
    // The same device asks again over HTTP: refused by name, nothing sent.
    let (st, again) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 409, "{again}");
    assert_eq!(again["reason_id"], "add_device.join_in_flight");
    // The same node key sends a second join on the wire while the first is
    // held: A's request door refuses it (one pending request per verified
    // sender key) before the owner ever sees it.
    let t = ciris_server::add_device::target_of(&p.code).unwrap();
    let mb = p.b.mesh.clone().unwrap();
    let ma = p.a.mesh.clone().unwrap();
    let key_pending = |m: Arc<ciris_server::mesh_runtime::MeshRuntime>| async move {
        let g = m.handle().await;
        let h = g.as_ref().unwrap();
        let tok = ciris_edge::mesh::request::TOKEN_KEY_PENDING;
        h.refusal_totals().get(tok).copied().unwrap_or(0).max(h.metrics_totals().get(tok).copied().unwrap_or(0))
    };
    let before = key_pending(Arc::clone(&ma)).await;
    let second = {
        let g = mb.handle().await;
        g.as_ref()
            .unwrap()
            .request(t.destination, &t.node_kid, ciris_server::add_device::JOIN_KIND, b"second".to_vec(), Duration::from_secs(6))
            .await
    };
    println!("the second join on the wire: {second:?}");
    assert!(
        !matches!(second, Ok((ciris_edge::mesh::frame::Status::Ok, _))),
        "a second join is never answered Ok: {second:?}"
    );
    let after = until(10, || async {
        let n = key_pending(Arc::clone(&ma)).await;
        (n > before).then_some(n)
    })
    .await;
    assert!(after.is_some(), "A's door counts mesh_request_key_pending; totals {:?}", ma.metrics_totals());
    let (_, l) = call(&p.ra, "GET", "/v1/self/add-device", Some(&p.a.token), None).await;
    let held_now: Vec<_> = l["requests"].as_array().unwrap().iter().filter(|r| r["state"] == "held").collect();
    assert_eq!(held_now.len(), 1, "the owner sees one held join: {l}");
    // The first is still the owner's to decide.
    let link = held["link"].as_u64().unwrap();
    let (st, _) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/deny"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200);
    let end = b_ends(&p, 60).await;
    assert_eq!(end["state"], "denied", "{end}");
    stop(p).await;
}
