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
//! | `a_second_pending_join_is_refused_by_name` | a second `POST` while one is held → `add_device.join_in_flight`; a second join on the wire from the same key → A's door counts `mesh_request_key_pending` and never shows it to the owner; the owner's deny by the link they were shown still answers 200 (CIRISServer#1080) |
//! | `a_join_denied_while_the_window_was_closed_seats_when_asked_again` | CIRISServer#996: a join to a closed window ends `denied`; after the owner opens it the same device asks again and is seated |
//! | `a_join_asked_again_after_the_owners_deny_is_shown_and_seats` | CIRISServer#996: after the owner's deny, the device's next join is shown to the owner as a held request (even on the same link) and a confirm seats it |
//! | `a_join_whose_answer_was_lost_is_answered_its_seat_again` | CIRISServer#1029: the owner confirmed, the device never took the answer; its next join, confirmed, is answered the same seat (not `add_device.join_pending`) and the device ends seated |
//! | `a_device_added_to_a_person_with_no_rooms_receives_its_mail` | CIRISServer#1081: with no route read, the new device's mail loop opens the person's pen once the join finishes, and an invitation another person sends to the person reaches the device |
//!
//! `timeout 900 cargo test --test add_device_v62 -- --nocapture --test-threads=1`

mod rooms_support;

/// One test at a time. `rooms_support::node` sets the process-wide
/// `CIRIS_HOME`, and the owner's sealed key is re-opened under it later; two
/// tests in one process moved it under each other ("Key not found:
/// mldsa65.seed" on the open, about one run in two).
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    pair_with(seed, true).await
}

/// [`pair`]; `b_claimed: false` gives a new device nobody claimed yet (0.6 rev 20).
async fn pair_with(seed: u8, b_claimed: bool) -> Pair {
    let al: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == al.port() {
        pb = free_port();
    }
    let bl: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("ada", seed, Some((al, Vec::new()))).await;
    let b = if b_claimed {
        rooms_support::node("adb", seed + 1, Some((bl, vec![al]))).await
    } else {
        rooms_support::node_unclaimed("adb", seed + 1, Some((bl, vec![al]))).await
    };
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
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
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
    // 0.6 rev 20: B's node already has its own owner here; it is left alone.
    assert_eq!(end["node_owner"], "owned_by_another", "{end}");
    assert_eq!(end["node_owner_reason_id"], "add_device.node_owned_by_another", "{end}");
    assert_eq!(
        ciris_server::auth::ownership::node_owner(&p.b.engine, &p.b.node_key).await.unwrap().as_deref(),
        Some(p.b.person.as_str()),
        "B's owner is unchanged"
    );
    stop(p).await;
}

/// 0.6 rev 20 (gap a): a new device nobody claimed becomes the person's NODE
/// too: on confirm A signs the owner binding of B's node with the person's pen,
/// B holds it with its own statement, and B's owner reading names the person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirm_also_makes_the_new_devices_node_the_persons() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let p = pair_with(0x95, false).await;
    assert!(p.b.claimed.is_err(), "B starts unclaimed");
    assert_eq!(ciris_server::auth::ownership::node_owner(&p.b.engine, &p.b.node_key).await.unwrap(), None);
    let (st, started) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "device_class": "phone" }))).await;
    assert_eq!(st, 202, "join: {started}");
    let (held, at_b) = both_codes(&p).await;
    assert_eq!(held["digits"], at_b["digits"]);
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    println!("B ends {end}");
    assert_eq!(end["state"], "seated", "{end}");
    assert_eq!(end["node_owner"], "bound", "{end}");
    let owner = ciris_server::auth::ownership::node_owner(&p.b.engine, &p.b.node_key).await.unwrap();
    assert_eq!(owner.as_deref(), Some(p.a.person.as_str()), "B's node is the person's");

    // The app that asked to join collects the owner's session on B: once,
    // with what the join's own answer carried.
    let pickup = started["session_pickup"].as_str().expect("the join's answer carries the pickup").to_owned();
    assert!(end.get("session_pickup").is_none(), "the pickup is never shown again: {end}");
    assert_eq!(end["session"], "waiting", "{end}");
    let (st, no) = call(&p.rb, "POST", "/v1/setup/add-device/session", None, Some(json!({ "pickup": "not-it" }))).await;
    assert_eq!((st.as_u16(), no["reason_id"].as_str()), (401, Some("add_device.session_pickup_invalid")), "{no}");
    let (st, grant) = call(&p.rb, "POST", "/v1/setup/add-device/session", None, Some(json!({ "pickup": pickup }))).await;
    assert_eq!(st, 200, "collect: {grant}");
    let token = grant["access_token"].as_str().expect("a session").to_owned();
    let (st, list) = call(&p.rb, "GET", "/v1/self/add-device", Some(&token), None).await;
    assert_eq!(st, 200, "the collected session is the owner's on B: {list}");
    let (st, again) = call(&p.rb, "POST", "/v1/setup/add-device/session", None, Some(json!({ "pickup": pickup }))).await;
    assert_eq!((st.as_u16(), again["reason_id"].as_str()), (404, Some("add_device.session_collected")), "{again}");
    assert_eq!(b_status(&p).await["session"], "collected");
    stop(p).await;
}

/// 0.6 rev 20 (gap b): a node that joins and hosts at once shows ITS join's
/// code, not the first code its node shows. B hosts C's join (held on B) and
/// joins A in the same window; B's progress carries A's code, B's host list
/// carries C's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_joining_and_hosting_shows_its_own_joins_code() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let p = pair(0x99).await;
    let cl: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let bl = p.b.mesh.as_ref().unwrap().listen().expect("B listens");
    let c = rooms_support::node("adc", 0x9b, Some((cl, vec![bl]))).await;
    let hc = ciris_server::add_device::AddDevice::install(c.rooms.clone(), c.mesh.clone().unwrap()).await.expect("install");
    let rc = ciris_server::add_device::router(Arc::clone(&c.engine), c.home.join("user_seeds"), c.rooms.clone(), Some(hc));
    let (mb, mc) = (p.b.mesh.clone().unwrap(), c.mesh.clone().unwrap());
    let settled = until(90, || async { (mb.knows_peer(&c.node_key) && mc.knows_peer(&p.b.node_key)).then_some(()) }).await;
    println!("B-C links settled: {}", settled.is_some());
    tokio::time::sleep(Duration::from_secs(5)).await;

    // B opens "add a device", then B starts its own join to A and, at once,
    // C asks to join B's person: B shows two codes in the same seconds, one
    // for the join it makes and one for the join it hosts.
    let (st, opened) = call(&p.rb, "POST", "/v1/self/add-device", Some(&p.b.token), Some(json!({}))).await;
    assert_eq!(st, 200, "B opens: {opened}");
    let b_code = opened["code"].as_str().unwrap().to_owned();
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (st, _) = call(&rc, "POST", "/v1/setup/add-device", None, Some(json!({ "code": b_code }))).await;
    assert_eq!(st, 202);
    let c_held_on_b = until(90, || async {
        let (_, l) = call(&p.rb, "GET", "/v1/self/add-device", Some(&p.b.token), None).await;
        l["requests"].as_array().and_then(|r| r.iter().find(|x| x["state"] == "held").cloned())
    })
    .await
    .expect("C's join is held on B");
    let c_shows = until(30, || async {
        let s = call(&rc, "GET", "/v1/setup/add-device", None, None).await.1;
        s.get("digits").is_some().then_some(s)
    })
    .await
    .expect("C shows a code");
    assert_eq!(c_held_on_b["digits"], c_shows["digits"], "C's code on B and on C");
    let (held_on_a, b_shows) = both_codes(&p).await;
    println!("A holds {held_on_a}
B shows {b_shows}
B holds C's {c_held_on_b}");
    assert_eq!(held_on_a["digits"], b_shows["digits"], "B shows ITS join's code (A's)");
    assert_eq!(held_on_a["words"], b_shows["words"]);
    assert_ne!(b_shows["link"], c_held_on_b["link"], "not the link C's join came in on");
    let (_, l) = call(&p.rb, "GET", "/v1/self/add-device", Some(&p.b.token), None).await;
    let held_on_b: Vec<Value> = l["requests"].as_array().unwrap().iter().filter(|x| x["state"] == "held").cloned().collect();
    assert_eq!(held_on_b.len(), 1, "B's owner sees C's join only: {l}");
    assert_eq!(held_on_b[0]["digits"], c_shows["digits"]);

    // Deny both.
    let la = held_on_a["link"].as_u64().unwrap();
    let lb = c_held_on_b["link"].as_u64().unwrap();
    call(&p.ra, "POST", &format!("/v1/self/add-device/{la}/deny"), Some(&p.a.token), Some(json!({}))).await;
    call(&p.rb, "POST", &format!("/v1/self/add-device/{lb}/deny"), Some(&p.b.token), Some(json!({}))).await;
    let end = b_ends(&p, 60).await;
    assert_eq!(end["state"], "denied", "{end}");
    c.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    stop(p).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deny_writes_nothing() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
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
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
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
        let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
        assert_eq!(st, 200, "confirm on A: {c}; held {held}");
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
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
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

/// CIRISServer#996 (the client's dial): the device asked while the owner's
/// window was closed and was denied; the owner opened the window and the
/// device asked again. The retry must be held, shown and seat the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_denied_while_the_window_was_closed_seats_when_asked_again() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let p = pair(0xd1).await;
    // `pair` opened the window to read the code; the owner closes it again.
    let (st, _) = call(&p.ra, "DELETE", "/v1/self/add-device", Some(&p.a.token), None).await;
    assert_eq!(st, 200);
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let first = b_ends(&p, 150).await;
    println!("the join to a closed window ends {first}");
    assert_eq!(first["state"], "denied", "{first}");
    assert_eq!(first["reason_id"], "add_device.denied", "{first}");

    let (st, opened) = call(&p.ra, "POST", "/v1/self/add-device", Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "open: {opened}");
    let (st, again) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202, "the device asks again: {again}");
    let (held, at_b) = both_codes(&p).await;
    assert_eq!(held["digits"], at_b["digits"]);
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    assert_eq!(end["state"], "seated", "{end}");
    stop(p).await;
}

/// CIRISServer#996: the owner denied the first request; the device's next
/// join (on the same link or another) is shown as held, and seats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_asked_again_after_the_owners_deny_is_shown_and_seats() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let p = pair(0xd5).await;
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (held, _) = both_codes(&p).await;
    let first = held["link"].as_u64().unwrap();
    let (st, d) = call(&p.ra, "POST", &format!("/v1/self/add-device/{first}/deny"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "deny: {d}");
    let end = b_ends(&p, 60).await;
    assert_eq!(end["state"], "denied", "{end}");

    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (held, at_b) = both_codes(&p).await;
    println!("the second join is held as {held} (the first was on link {first})");
    assert_eq!(held["digits"], at_b["digits"]);
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    assert_eq!(end["state"], "seated", "{end}");
    stop(p).await;
}

/// CIRISServer#1029: the owner confirmed and the owner's node answered, but
/// the answer never reached the device (here: the device stopped waiting
/// first). The device's key is minted once, so its next join names the same
/// device; once confirmed it is answered the same seat and the device ends
/// seated, not refused `add_device.join_pending` for fifteen minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_whose_answer_was_lost_is_answered_its_seat_again() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let p = pair(0xd9).await;
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (held, at_b) = both_codes(&p).await;
    let device = at_b["device_key_id"].as_str().expect("B names its device key").to_owned();
    let first = held["link"].as_u64().unwrap();
    // The device stops waiting before the owner decides: the answer that
    // follows reaches nobody.
    let (st, cancelled) = call(&p.rb, "DELETE", "/v1/setup/add-device", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(cancelled["state"], "cancelled", "{cancelled}");
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{first}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let awaiting = until(60, || async {
        let (_, l) = call(&p.ra, "GET", "/v1/self/add-device", Some(&p.a.token), None).await;
        l["requests"].as_array().and_then(|r| r.iter().find(|x| x["state"] == "awaiting_voice").cloned())
    })
    .await
    .expect("A seated the device's record and waits for its voice");
    assert_eq!(awaiting["device_key_id"], device.as_str());
    assert!(!p.a.rooms.device_seated(&p.a.person, &device).await.unwrap(), "not live without the device's voice");

    // The device asks again; the owner confirms again.
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code }))).await;
    assert_eq!(st, 202);
    let (held, at_b) = both_codes(&p).await;
    assert_eq!(at_b["device_key_id"], device.as_str(), "the same device key");
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm again: {c}");
    let end = b_ends(&p, 150).await;
    println!("B ends {end}");
    assert_ne!(end["reason_id"], "add_device.join_pending", "{end}");
    assert_eq!(end["state"], "seated", "{end}");
    assert!(p.a.rooms.device_seated(&p.a.person, &device).await.unwrap(), "A reads the device live");
    assert!(p.b.rooms.device_seated(&p.a.person, &device).await.unwrap(), "B reads the device live");
    stop(p).await;
}

/// CIRISServer#1081: a device joins a person who has NO rooms. Nothing reads
/// a route on it. Its mail loop must open the person's pen once the join
/// finishes (through the node's owner: the device holds no room key that
/// would name the person), so the mailbox is told whose mail to take, and
/// mail sealed to the person reaches the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_added_to_a_person_with_no_rooms_receives_its_mail() {
    use ciris_server::room_mail::{self, PenSource};
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let p = pair_with(0xdd, false).await;
    assert!(p.b.claimed.is_err(), "B starts unclaimed");
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let b_loop = room_mail::spawn(
        p.b.rooms.clone(),
        PenSource::OwnedNode { node_key: p.b.node_key.clone(), seed_dir: p.b.home.join("user_seeds") },
        stop_rx,
    );
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "device_class": "phone" }))).await;
    assert_eq!(st, 202);
    let (held, _) = both_codes(&p).await;
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    assert_eq!(end["state"], "seated", "{end}");
    assert_eq!(end["node_owner"], "bound", "{end}");

    // 1. The loop holds the person's pen with no read (the join pokes it).
    let opened = format!("the owner's pen opened ({})", p.a.person);
    let pen = until(40, || async { p.b.rooms.notes().iter().any(|n| n.contains(&opened)).then_some(()) }).await;
    assert!(pen.is_some(), "B's mail loop never opened the person's pen; B's notes {:?}", p.b.rooms.notes());

    // 2. Mail sealed to the person reaches the device: another person invites
    // them, introduced by the device's own rows (as a contact holds them).
    let bl = p.b.mesh.as_ref().unwrap().listen().expect("B listens");
    let al = p.a.mesh.as_ref().unwrap().listen().expect("A listens");
    let cl: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let c = rooms_support::node("adm", 0xdf, Some((cl, vec![bl, al]))).await;
    let (mb, mc) = (p.b.mesh.clone().unwrap(), c.mesh.clone().unwrap());
    let linked = until(90, || async { (mb.knows_peer(&c.node_key) && mc.knows_peer(&p.b.node_key)).then_some(()) }).await;
    assert!(linked.is_some(), "C and B never linked");
    let pen_b = p.b.rooms.seated_device_pen(&p.a.person).await.expect("seat lane").expect("B's seated device pen");
    let room = c.rooms.found(&c.pen, "mail to a device added later", true).await.expect("found");
    let intro = p.b.rooms.device_rows(&pen_b).await.expect("B's device rows");
    if let Err(r) = c.rooms.invite(&room, &c.pen, &p.a.person, &intro).await {
        panic!("invite: {r:?}; C's notes {:?}", c.rooms.notes());
    }
    let got = until(120, || async {
        p.b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(
        got.is_some(),
        "the invitation sealed to the person never reached B by its mail loop; B's notes {:?}; C's notes {:?}",
        p.b.rooms.notes(),
        c.rooms.notes()
    );
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(30), b_loop).await;
    c.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    stop(p).await;
}

/// **A key that was half taken is finished.** A later device made its key in a
/// room of its person and was stopped before the first device had its answer (a
/// phone put away 300 ms into it, 2026-12-24). The first device then holds a
/// placement nobody cosigned; whatever is placed after it builds on that one,
/// so nothing concludes there, and the room's rows are never offered: the
/// device knew of the chat and never got into it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_half_taken_is_finished() {
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,ciris_server::add_device=debug,ciris_server::rooms=info")
        .with_ansi(false)
        .try_init();
    let p = pair_with(0xe5, false).await;
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "device_class": "phone" }))).await;
    assert_eq!(st, 202);
    let (held, _) = both_codes(&p).await;
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    assert_eq!((end["state"].as_str(), end["node_owner"].as_str()), (Some("seated"), Some("bound")), "{end}");

    // The first device's room, and the second one's key in it: made, placed and
    // cosigned, and the answer never leaves.
    let person = p.a.person.clone();
    let room = p.a.rooms.found(&p.a.pen, "taken twice", true).await.expect("found").group;
    let voice = p.a.rooms.person_room_voices(&person).await.expect("voices").into_iter().find(|(g, _)| *g == room).expect("A sits in it").1;
    let record = p.b.rooms.mint_device_room_key(&person, &room, &voice).await.expect("B's key");
    for st in p.a.rooms.voice_proofs(&room).await {
        p.b.rooms.take_voice_proof(&st).await;
    }
    let placed = p.a.rooms.place_device_room_key(&room, &record).await.expect("A places it");
    let lost = p.b.rooms.finish_device_room_key(&room, &placed).await.expect("B's answer");
    assert!(lost.len() >= 2, "a cosign and a binding: {}", lost.len());
    assert!(p.b.rooms.view(&room).await.expect("read").is_none(), "premise: B holds nothing of the room");

    // Nobody does anything: B asks A for its rooms, sees that this one never
    // read, and finishes.
    let t0 = std::time::Instant::now();
    let read = until(150, || async {
        // With no mail loop in this process a read is what makes A tell B.
        let _ = p.a.get("/v1/self/invites").await;
        p.b.rooms.view(&room).await.ok().flatten().map(|_| ())
    })
    .await;
    println!("B reads the room after {:?}", t0.elapsed());
    assert!(read.is_some(), "B never got into the room; B's notes {:?}; A's notes {:?}", p.b.rooms.notes(), p.a.rooms.notes());
    stop(p).await;
}

/// **An old chat whose rows came without a word of it gets its words.** On a
/// device just let into a room the chat's rows can come before the first
/// device's proof that it sits there; persist then drops the text handed over
/// with them, and edge asked again after two minutes at the earliest. The whole
/// chat read "malformed", from somebody without a name (Agent, 2026-12-24).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chat_that_came_without_its_words_gets_them() {
    use ciris_server::room_mail::{self, PenSource};
    use ciris_server::rooms::{text_inner, CHAT_DIMENSION};
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,ciris_server::add_device=debug,ciris_server::rooms=info")
        .with_ansi(false)
        .try_init();
    let p = pair_with(0xe9, false).await;
    let room = p.a.rooms.found(&p.a.pen, "written long ago", true).await.expect("found");
    let mut said = Vec::new();
    for n in 0..12 {
        said.push(p.a.rooms.send(&room, &p.a.pen, &text_inner(&format!("line {n}")), None).await.expect("send").id);
    }
    // The rows as they come where nobody can say yet who handed them over.
    let (da, eb) = (p.a.engine.federation_directory(), &p.b.engine);
    for id in &said {
        for st in da.edition2_voices(id).await.expect("read") {
            eb.apply_replicated_statement(&st, &id.0).await.expect("the row comes in");
        }
        let bare = eb.row_payload_opened(id).await.expect("read");
        assert!(bare.is_none_or(|b| ciris_persist::federation::erasable::is_erasable(&b)), "premise: here without its text");
        assert!(!p.b.engine.federation_directory().edition2_voices(id).await.expect("read").is_empty(), "premise: the row is here");
    }

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let b_loop = room_mail::spawn(
        p.b.rooms.clone(),
        PenSource::OwnedNode { node_key: p.b.node_key.clone(), seed_dir: p.b.home.join("user_seeds") },
        stop_rx,
    );
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "device_class": "phone" }))).await;
    assert_eq!(st, 202);
    let (held, _) = both_codes(&p).await;
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    assert_eq!((end["state"].as_str(), end["node_owner"].as_str()), (Some("seated"), Some("bound")), "{end}");

    let person = p.a.person.clone();
    let view = until(60, || async { p.b.rooms.view(&room.group).await.ok().flatten().filter(|v| v.roster.len() > 0) }).await.expect("B reads the room");
    let t0 = std::time::Instant::now();
    let mut why: Vec<Option<&'static str>> = Vec::new();
    let mut read = 0;
    while t0.elapsed() < Duration::from_secs(40) {
        // The app's look at an open chat, every second.
        let ms = p.b.rooms.messages(&view, &person).await.expect("messages");
        let lines: Vec<_> = ms.iter().filter(|m| m.dimension == CHAT_DIMENSION).collect();
        for m in &lines {
            if !why.contains(&m.unopened) {
                why.push(m.unopened);
            }
        }
        read = lines.iter().filter(|m| m.inner.is_some()).count();
        if read == said.len() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!("B reads {read} of {} after {:?}; what it said meanwhile: {why:?}", said.len(), t0.elapsed());
    assert_eq!(read, said.len(), "the words never came; it said {why:?}");
    assert!(!why.contains(&Some("malformed_body")), "a text on its way is not a broken one: {why:?}");
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(30), b_loop).await;
    stop(p).await;
}

/// **A text that is missing is asked for when somebody who has it comes back.**
/// The phone holds a message without its text; another node is linked, so edge's
/// first try is spent on that one and its next is two minutes away. Then the
/// laptop wakes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_is_asked_for_when_its_holder_comes_back() {
    use ciris_server::mesh_runtime::{MeshRuntime, MeshStart};
    use ciris_server::room_mail::{self, PenSource};
    use ciris_server::rooms::text_inner;
    let _one_at_a_time = ONE_AT_A_TIME.lock().await;
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,ciris_server::add_device=debug,ciris_server::rooms=info")
        .with_ansi(false)
        .try_init();
    let p = pair_with(0xec, false).await;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let b_loop = room_mail::spawn(
        p.b.rooms.clone(),
        PenSource::OwnedNode { node_key: p.b.node_key.clone(), seed_dir: p.b.home.join("user_seeds") },
        stop_rx,
    );
    let room = p.a.rooms.found(&p.a.pen, "two devices", true).await.expect("found");
    let first = p.a.rooms.send(&room, &p.a.pen, &text_inner("awake"), None).await.expect("send").id;
    let (st, _) = call(&p.rb, "POST", "/v1/setup/add-device", None, Some(json!({ "code": p.code, "device_class": "phone" }))).await;
    assert_eq!(st, 202);
    let (held, _) = both_codes(&p).await;
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&p.ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&p.a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = b_ends(&p, 150).await;
    assert_eq!((end["state"].as_str(), end["node_owner"].as_str()), (Some("seated"), Some("bound")), "{end}");
    let person = p.a.person.clone();
    // What B says of one message: `Some(None)`: its text is read.
    let says = |id| {
        let (rooms, group, person) = (p.b.rooms.clone(), room.group.clone(), person.clone());
        async move {
            let view = rooms.view(&group).await.ok().flatten()?;
            rooms.messages(&view, &person).await.ok()?.into_iter().find(|m| m.id == id).map(|m| m.unopened)
        }
    };
    let ok = until(150, || async { (says(first).await == Some(None)).then_some(()) }).await;
    assert!(ok.is_some(), "premise: B reads the chat; it says {:?}", says(first).await);

    // Somebody else who is linked and has nothing of the room.
    let (al, bl) = (p.a.mesh.as_ref().unwrap().listen().expect("A listens"), p.b.mesh.as_ref().unwrap().listen().expect("B listens"));
    let cl: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let c = rooms_support::node("adq", 0xee, Some((cl, vec![bl]))).await;
    let (ma, mb) = (p.a.mesh.clone().unwrap(), p.b.mesh.clone().unwrap());
    let linked = |n: &str| mb.attributed_peers().iter().any(|p| p == n);
    assert!(until(90, || async { linked(&c.node_key).then_some(()) }).await.is_some(), "C and B never linked");

    // The laptop sleeps; a message of it reaches the phone without its text.
    ma.shutdown(Duration::from_secs(5)).await;
    assert!(until(90, || async { (!linked(&p.a.node_key)).then_some(()) }).await.is_some(), "B still sees A");
    assert!(linked(&c.node_key), "premise: somebody else is linked");
    // It writes where nobody hears it, then it is gone.
    let start_a = |listen: SocketAddr, bootstrap: Vec<SocketAddr>| {
        let start = MeshStart {
            identity_dir: p.a.home.join("identity"),
            data_dir: p.a.home.join("data"),
            key_id: p.a.node_key.clone(),
            listen: Some(listen),
            bootstrap,
            ws: Default::default(),
            serve_nodes: Vec::new(),
            announced: true,
            owned: true,
            mail_host: None,
            call_ports: Default::default(),
            choices: Default::default(),
            interfaces: Vec::new(),
            transport: false,
            port_mapping: false,
        };
        let engine = Arc::clone(&p.a.engine);
        async move { MeshRuntime::start(engine, start).await.expect("mesh start step").expect("edge starts") }
    };
    let alone = start_a(format!("127.0.0.1:{}", free_port()).parse().unwrap(), Vec::new()).await;
    let rooms_alone = ciris_server::rooms::RoomsHost::new(
        Arc::clone(&p.a.engine),
        p.a.home.join("data"),
        Some(Arc::clone(&alone)),
        ciris_server::rooms::Inbox::new(),
    );
    let late = rooms_alone.send(&room, &p.a.pen, &text_inner("from before it slept"), None).await.expect("send").id;
    alone.shutdown(Duration::from_secs(5)).await;
    assert!(p.b.engine.federation_directory().edition2_voices(&late).await.expect("read").is_empty(), "premise: B has not heard of it");
    for st in p.a.engine.federation_directory().edition2_voices(&late).await.expect("read") {
        p.b.engine.apply_replicated_statement(&st, &late.0).await.expect("the row comes in");
    }
    mb.store_changed().await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(says(late).await, Some(Some("not_fetched")), "it says that the text has not come yet");

    // It wakes up.
    let again = start_a(al, vec![bl]).await;
    assert!(until(90, || async { linked(&p.a.node_key).then_some(()) }).await.is_some(), "A never came back");
    let t0 = std::time::Instant::now();
    let read = until(30, || async { (says(late).await == Some(None)).then_some(()) }).await;
    println!("B reads it {:?} after A came back: {}", t0.elapsed(), read.is_some());
    assert!(read.is_some(), "the text never came; it says {:?}", says(late).await);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(30), b_loop).await;
    again.shutdown(Duration::from_secs(5)).await;
    c.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    p.b.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
}
