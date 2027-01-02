//! **A guest accepts a public room's invitation on their second device**
//! (persist 63.1). A person acting by their device list names the list's
//! head on each row (`RoomVoice::Roster`, from `Engine::mls_signer_voice`);
//! a second device signs as the person with its own key, and its acceptance
//! seats the person.
//!
//! F founds a public room. G has two devices: G1 (claimed) and G2, added
//! through "add a device" on G1. F invites G, sealed to G2's device
//! occurrence; G2 accepts with its seated device pen; F seats G.
//!
//! CIRISServer#1073, the same shape in a PRIVATE room: the inviter proposes
//! the second device's room key, sends it the rows and the binding challenge
//! while that key is not seated yet. Each goes to the device's NODE (sealed to
//! the room key), which routes at once. The copies 0.7.6 sent (to the room
//! key, and the proposal to the person) are still sent for older joiners; the
//! joiner acts on the first copy and skips the others.
//!
//! `timeout 1200 cargo test --features test-anchor --test public_invite_on_a_second_device -- --nocapture`

#![cfg(feature = "test-anchor")]

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use rooms_support::{call, until, Node};

fn free_addr(taken: &[SocketAddr]) -> SocketAddr {
    loop {
        let p = TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().unwrap().port();
        let a: SocketAddr = format!("127.0.0.1:{p}").parse().unwrap();
        if (20000..60000).contains(&p) && !taken.contains(&a) {
            return a;
        }
    }
}

async fn linked(a: &Node, b: &Node) -> bool {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await
    .is_some()
}

/// G2 joins G1 as G's second device ("add a device", confirmed on G1).
async fn add_second_device(g1: &Node, g2: &Node) {
    let install = |n: &Node| {
        let rooms = n.rooms.clone();
        let mesh = n.mesh.clone().expect("mesh");
        async move { ciris_server::add_device::AddDevice::install(rooms, mesh).await.expect("install") }
    };
    let (h1, h2) = (install(g1).await, install(g2).await);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let r1 = ciris_server::add_device::router(Arc::clone(&g1.engine), g1.home.join("user_seeds"), g1.rooms.clone(), Some(h1));
    let r2 = ciris_server::add_device::router(Arc::clone(&g2.engine), g2.home.join("user_seeds"), g2.rooms.clone(), Some(h2));
    let (st, opened) = call(&r1, "POST", "/v1/self/add-device", Some(&g1.token), Some(json!({}))).await;
    assert_eq!(st, 200, "open: {opened}");
    let code = opened["code"].as_str().expect("code").to_owned();
    let (st, started) = call(&r2, "POST", "/v1/setup/add-device", None, Some(json!({ "code": code, "device_class": "phone" }))).await;
    assert_eq!(st, 202, "join: {started}");
    let held = until(90, || async {
        let (_, l) = call(&r1, "GET", "/v1/self/add-device", Some(&g1.token), None).await;
        l["requests"].as_array().and_then(|r| r.iter().find(|x| x["state"] == "held").cloned())
    })
    .await
    .expect("G1 holds G2's join");
    let link = held["link"].as_u64().unwrap();
    let (st, c) = call(&r1, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&g1.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = until(150, || async {
        let s = call(&r2, "GET", "/v1/setup/add-device", None, None).await.1;
        matches!(s["state"].as_str(), Some("seated" | "denied" | "failed" | "expired")).then_some(s)
    })
    .await
    .expect("G2's join ends");
    assert_eq!(end["state"], "seated", "{end}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_accepts_a_public_invitation_on_their_second_device() {
    let fl = free_addr(&[]);
    let g1l = free_addr(&[fl]);
    let g2l = free_addr(&[fl, g1l]);
    let f = rooms_support::node("pif", 0xA1, Some((fl, Vec::new()))).await;
    let g1 = rooms_support::node("pig1", 0xA2, Some((g1l, vec![fl]))).await;
    let g2 = rooms_support::node_unclaimed("pig2", 0xA3, Some((g2l, vec![g1l, fl]))).await;
    assert!(linked(&f, &g1).await && linked(&g1, &g2).await, "the three nodes never linked");

    add_second_device(&g1, &g2).await;
    let pen2 = g2
        .rooms
        .seated_device_pen(&g1.person)
        .await
        .expect("seat lane")
        .expect("G2 holds a seated device pen of G");
    assert_eq!(pen2.pen.iss, g1.person, "the second device signs as G");
    assert_ne!(pen2.pen.iss, ciris_verify_core::edition2::identity_ref(&pen2.pen.kid), "with its own key");

    let room = f.rooms.found(&f.pen, "public, second device", false).await.expect("found");
    let intro = g2.rooms.device_rows(&pen2).await.expect("G2's device rows");
    if let Err(r) = f.rooms.invite(&room, &f.pen, &g1.person, &intro).await {
        panic!("invite: {r:?}; F's notes: {:?}", f.rooms.notes());
    }
    let got = until(90, || async {
        g2.rooms.read_mail(&pen2).await.ok()?;
        g2.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "G2 never held the invitation; F's notes: {:?}; G2's notes: {:?}", f.rooms.notes(), g2.rooms.notes());
    if let Err(r) = g2.rooms.answer(&pen2, &room.group, true).await {
        panic!("accept on the second device: {r:?}; G2's notes: {:?}", g2.rooms.notes());
    }
    let seated = until(90, || async {
        let _ = g2.rooms.read_mail(&pen2).await;
        f.rooms.read_mail(&f.pen).await.ok()?;
        let v = f.rooms.view(&room.group).await.ok()??;
        v.roster.iter().any(|m| m == &g1.person).then_some(v)
    })
    .await;
    assert!(
        seated.is_some(),
        "F never seated G; F's notes: {:?}; G2's notes: {:?}",
        f.rooms.notes(),
        g2.rooms.notes()
    );
    for n in [&f, &g1, &g2] {
        n.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// CIRISServer#1073: G2, G's second device, accepts a PRIVATE room's
/// invitation. F proposes G2's room key to G2's node (the room key is not
/// seated until that proposal's widening counts) and seats G2's key. The
/// older copies are still sent; G2 signs ONE acceptance however many copies
/// of the proposal reach it, and F widens once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_invitation_on_a_second_device_is_proposed_to_its_node() {
    let fl = free_addr(&[]);
    let g1l = free_addr(&[fl]);
    let g2l = free_addr(&[fl, g1l]);
    let f = rooms_support::node("pvf", 0xB1, Some((fl, Vec::new()))).await;
    let g1 = rooms_support::node("pvg1", 0xB2, Some((g1l, vec![fl]))).await;
    let g2 = rooms_support::node_unclaimed("pvg2", 0xB3, Some((g2l, vec![g1l, fl]))).await;
    assert!(linked(&f, &g1).await && linked(&g1, &g2).await, "the three nodes never linked");

    add_second_device(&g1, &g2).await;
    let pen2 = g2
        .rooms
        .seated_device_pen(&g1.person)
        .await
        .expect("seat lane")
        .expect("G2 holds a seated device pen of G");

    let room = f.rooms.found(&f.pen, "private, second device", true).await.expect("found");
    assert!(room.private);
    let intro = g2.rooms.device_rows(&pen2).await.expect("G2's device rows");
    if let Err(r) = f.rooms.invite(&room, &f.pen, &g1.person, &intro).await {
        panic!("invite: {r:?}; F's notes: {:?}", f.rooms.notes());
    }
    let got = until(90, || async {
        g2.rooms.read_mail(&pen2).await.ok()?;
        g2.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "G2 never held the invitation; F's notes: {:?}; G2's notes: {:?}", f.rooms.notes(), g2.rooms.notes());
    if let Err(r) = g2.rooms.answer(&pen2, &room.group, true).await {
        panic!("accept on the second device: {r:?}; G2's notes: {:?}", g2.rooms.notes());
    }
    // Every node reads its mail, G1 too: whatever F sends it, it must open.
    // F's notes are kept as they come (the host keeps only its last 64).
    let seen = std::sync::Mutex::new(Vec::<String>::new());
    let seen2 = std::sync::Mutex::new(Vec::<String>::new());
    let keep = |into: &std::sync::Mutex<Vec<String>>, ns: Vec<String>| {
        let mut g = into.lock().unwrap();
        for n in ns {
            if !g.contains(&n) {
                g.push(n);
            }
        }
    };
    keep(&seen, f.rooms.notes());
    let seated = until(120, || async {
        let _ = g2.rooms.read_mail(&pen2).await;
        keep(&seen2, g2.rooms.notes());
        let _ = g1.rooms.read_mail(&g1.pen).await;
        let read = f.rooms.read_mail(&f.pen).await;
        keep(&seen, f.rooms.notes());
        read.ok()?;
        let v = f.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    // The later copies (to the room key once it is seated, to the person)
    // arrive after the seat: the mail is read a while longer.
    for _ in 0..20 {
        let _ = g2.rooms.read_mail(&pen2).await;
        keep(&seen2, g2.rooms.notes());
        let _ = g1.rooms.read_mail(&g1.pen).await;
        let _ = f.rooms.read_mail(&f.pen).await;
        keep(&seen, f.rooms.notes());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let notes = seen.lock().unwrap().clone();
    let notes2 = seen2.lock().unwrap().clone();
    assert!(seated.is_some(), "F never seated G2's room key; F's notes: {notes:?}; G2's notes: {:?}", g2.rooms.notes());
    assert!(
        notes.iter().any(|n| n.starts_with("proposal ") && n.contains("sent to the joiner's node")),
        "the proposal went to G2's node: {notes:?}"
    );
    // G2 acts on one copy of the proposal: one acceptance, one widening.
    let accepted: Vec<&String> = notes2.iter().filter(|n| n.starts_with("acceptance ") && n.contains(" of proposal ")).collect();
    assert_eq!(accepted.len(), 1, "G2 signs one acceptance however many copies arrive: {notes2:?}");
    let skipped = notes2.iter().filter(|n| n.contains("was already accepted here; this copy is skipped")).count();
    println!("G2 skipped {skipped} repeated cop(ies) of the proposal");
    let widened = notes.iter().filter(|n| n.starts_with("widening ") && n.contains(" put (cites acceptance ")).count();
    assert_eq!(widened, 1, "F widens once: {notes:?}");
    assert_eq!(f.rooms.view(&room.group).await.ok().flatten().map(|v| v.roster.len()), Some(2), "still two seats");
    for n in [&f, &g1, &g2] {
        n.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// CIRISServer#982: F invites G into a private room, and G adds a device before they
/// answer. F's catch-up sends the invitation to that device too, and it is the only
/// thing F's room key is asked about: once G has answered, nothing is (#1121).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_invitation_reaches_a_device_added_later() {
    let fl = free_addr(&[]);
    let g1l = free_addr(&[fl]);
    let g2l = free_addr(&[fl, g1l]);
    let f = rooms_support::node("lif", 0xC1, Some((fl, Vec::new()))).await;
    let g1 = rooms_support::node("lig1", 0xC2, Some((g1l, vec![fl]))).await;
    let g2 = rooms_support::node_unclaimed("lig2", 0xC3, Some((g2l, vec![g1l, fl]))).await;
    assert!(linked(&f, &g1).await && linked(&g1, &g2).await, "the three nodes never linked");

    let room = f.rooms.found(&f.pen, "private, a device added later", true).await.expect("found");
    assert!(f.rooms.inviting_voices().await.expect("read").is_empty(), "nobody is invited yet");
    let intro = g1.rooms.device_rows(&g1.pen).await.expect("G1's device rows");
    f.rooms.invite(&room, &f.pen, &g1.person, &intro).await.unwrap_or_else(|r| panic!("invite: {r:?}"));
    assert_eq!(f.rooms.inviting_voices().await.expect("read").len(), 1, "F's key of that room");

    add_second_device(&g1, &g2).await;
    let pen2 = g2.rooms.seated_device_pen(&g1.person).await.expect("seat lane").expect("G2 holds a seated device pen of G");
    rooms_support::carry(&g2.engine, &f.engine).await;
    let catch_up = ciris_server::add_device::AddDevice::install(f.rooms.clone(), f.mesh.clone().expect("mesh")).await.expect("install");
    let got = until(60, || async {
        catch_up.owed_pass().await;
        g2.rooms.read_mail(&pen2).await.ok()?;
        g2.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "G2 never held the invitation; F's notes: {:?}; G2's notes: {:?}", f.rooms.notes(), g2.rooms.notes());

    g2.rooms.answer(&pen2, &room.group, true).await.unwrap_or_else(|r| panic!("G2 accepts: {r:?}"));
    let seated = until(120, || async {
        let _ = g2.rooms.read_mail(&pen2).await;
        f.rooms.read_mail(&f.pen).await.ok()?;
        (f.rooms.view(&room.group).await.ok()??.roster.len() == 2).then_some(())
    })
    .await;
    assert!(seated.is_some(), "F never seated G; F's notes: {:?}", f.rooms.notes());
    let done = until(30, || async { f.rooms.inviting_voices().await.ok()?.is_empty().then_some(()) }).await;
    assert!(done.is_some(), "the invitation is answered: F's room key is asked about no more");
    for n in [&f, &g1, &g2] {
        n.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
