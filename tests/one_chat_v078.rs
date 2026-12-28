//! 0.7.8: one person, one chat. What the scenarios with whole nodes do not
//! look at from close by: finding founds nothing and tells nobody, a room of
//! two says so in its first version, and every id of the pair answers the
//! same chat.

mod rooms_support;

use std::net::SocketAddr;

use serde_json::{json, Value};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Two claimed, linked, announced nodes.
async fn two(names: (&'static str, &'static str), seeds: (u8, u8)) -> (rooms_support::Node, rooms_support::Node) {
    let pa = free_port();
    let mut pb = free_port();
    while pb == pa {
        pb = free_port();
    }
    let (la, lb): (SocketAddr, SocketAddr) = (([127, 0, 0, 1], pa).into(), ([127, 0, 0, 1], pb).into());
    let a = rooms_support::node(names.0, seeds.0, Some((la, Vec::new()))).await;
    let b = rooms_support::node(names.1, seeds.1, Some((lb, vec![la]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .expect("the node is announced");
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "no attributed link between A and B within 120 s");
    (a, b)
}

/// `POST /v1/chat {"create": false}`.
async fn find(n: &rooms_support::Node, other: &str) -> Value {
    let (st, v) = n.post("/v1/chat", json!({ "key_id": other, "create": false })).await;
    assert_eq!(st.as_u16(), 200, "{}: finding answers: {v}", n.name);
    v
}

async fn rows_with(n: &rooms_support::Node, other: &str) -> Vec<String> {
    let (_, l) = n.get("/v1/communities").await;
    l["communities"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|c| c["chat_with"] == json!(other))
        .filter_map(|c| c["community_id"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finding_founds_nothing_and_a_room_of_two_says_so() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let (a, b) = two(("a078", "b078"), (0x78, 0x79)).await;

    // A tap: no chat, nothing founded, nobody told.
    let v = find(&a, &b.person).await;
    assert_eq!((v["state"].as_str(), v["community_id"].is_null()), (Some("none"), true), "{v}");
    assert!(a.rooms.rooms_of(&a.person).await.expect("rooms").is_empty(), "a look founded a room");
    assert!(rows_with(&a, &b.person).await.is_empty());

    // The press begins it.
    let (_, kb) = b.get("/v1/self/device-rows").await;
    let (st, first) = a.post("/v1/chat", json!({ "key_id": b.person, "introduction": kb["rows_hex"] })).await;
    assert_eq!(st.as_u16(), 200, "{first}");
    let room = first["community_id"].as_str().expect("a room").to_owned();
    let v = find(&a, &b.person).await;
    assert_eq!((v["state"].as_str(), v["community_id"].as_str()), (Some("waiting_for_them"), Some(room.as_str())), "{v}");
    assert_eq!(v["invitation_stands"], json!(true), "{v}");
    let view = a.rooms.view(&room).await.expect("read").expect("held");
    assert!(view.of_two, "a room of two states cohort_subkind: pair in its first version (CC 3.2)");
    assert_eq!(view.asserted_at_ms, view.founded_at_ms);

    // A group does not say it.
    let (st, g) = a.post("/v1/communities", json!({ "name": "a group" })).await;
    assert!(st.is_success(), "{g}");
    let gid = g["community_id"].as_str().expect("group id").to_owned();
    assert!(!a.rooms.view(&gid).await.expect("read").expect("held").of_two);

    // The other side sees whose invitation it is, before and after its yes.
    let seen = rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        let v = find(&b, &a.person).await;
        matches!(v["state"].as_str(), Some("invited_by_them" | "accepted" | "chat")).then_some(v)
    })
    .await
    .expect("the invitation arrives");
    println!("B before its yes: {seen}");
    let (st, open) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert!(st.is_success(), "{open}");
    let both = rooms_support::until(120, || async {
        for n in [&a, &b] {
            let _ = n.get("/v1/self/invites").await;
        }
        let (va, vb) = (find(&a, &b.person).await, find(&b, &a.person).await);
        (va["state"] == json!("chat") && vb["state"] == json!("chat")).then_some((va, vb))
    })
    .await
    .expect("both sit in the chat");
    assert_eq!((both.0["community_id"].as_str(), both.1["community_id"].as_str()), (Some(room.as_str()), Some(room.as_str())));
    assert!(b.rooms.view(&room).await.expect("read").expect("held").of_two, "the other side reads the same word");
    assert_eq!(rows_with(&a, &b.person).await, [room.clone()]);
    assert_eq!(rows_with(&b, &a.person).await, [room.clone()]);

    // Left: no chat, and a look does not bring it back.
    let (st, left) = b.post(&format!("/v1/communities/{room}/leave"), json!({})).await;
    assert!(st.is_success(), "{left}");
    let v = find(&b, &a.person).await;
    assert_eq!(v["state"], json!("none"), "a chat this person left is none: {v}");
    assert!(rows_with(&b, &a.person).await.is_empty());

    // He begins a new one. She still sits in the old room, alone, and it was
    // hers: his standing invitation is the way on, not her old room (the
    // scenario of 2026-12-23: she invited him back into it instead).
    let gone = rooms_support::until(120, || async {
        let _ = a.get("/v1/self/invites").await;
        let v = find(&a, &b.person).await;
        (v["state"] != json!("chat")).then_some(v)
    })
    .await
    .expect("she learns that he left");
    println!("A after he left: {gone}");
    let (st, again) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert!(st.is_success(), "{again}");
    let new_room = again["community_id"].as_str().expect("a room").to_owned();
    assert_ne!(new_room, room);
    // What he writes before she is in it reaches her.
    let (st, sent) = b.post(&format!("/v1/chat/{new_room}/messages"), json!({ "body": "written while waiting" })).await;
    assert!(st.is_success(), "{sent}");
    let mut last = (json!(null), json!(null));
    let settled = rooms_support::until(120, || async {
        for n in [&a, &b] {
            let _ = n.get("/v1/self/invites").await;
        }
        let (va, vb) = (find(&a, &b.person).await, find(&b, &a.person).await);
        (va["state"] == json!("chat") && vb["state"] == json!("chat") && va["community_id"] == vb["community_id"])
            .then(|| va["community_id"].clone())
    })
    .await;
    if settled.is_none() {
        last = (find(&a, &b.person).await, find(&b, &a.person).await);
    }
    assert_eq!(settled, Some(json!(new_room)), "she goes over into his new room: {last:?}");
    let read = rooms_support::until(120, || async {
        let (_, m) = a.get(&format!("/v1/chat/{new_room}/messages")).await;
        m["messages"].as_array()?.iter().any(|x| x["body"] == json!("written while waiting")).then_some(())
    })
    .await;
    assert!(read.is_some(), "what he wrote before she came in never reached her");
}

/// Both sit in one chat, by the answer of either node; its id.
async fn in_one_chat(a: &rooms_support::Node, b: &rooms_support::Node, not: &[&str]) -> String {
    let mut last = (json!(null), json!(null));
    for _ in 0..240 {
        for n in [a, b] {
            let _ = n.get("/v1/self/invites").await;
        }
        last = (find(a, &b.person).await, find(b, &a.person).await);
        let id = last.0["community_id"].as_str().unwrap_or_default().to_owned();
        if last.0["state"] == json!("chat") && last.1["state"] == json!("chat") && last.1["community_id"] == json!(id) && !not.contains(&id.as_str()) {
            return id;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("they never sat in one chat: {last:?}");
}

async fn said_in(n: &rooms_support::Node, room: &str, words: &str) -> bool {
    rooms_support::until(120, || async {
        let (_, m) = n.get(&format!("/v1/chat/{room}/messages")).await;
        m["messages"].as_array()?.iter().any(|x| x["body"] == json!(words)).then_some(())
    })
    .await
    .is_some()
}

/// **A chat of two goes on when its founder has left** (CIRISServer#1126). Nobody
/// moderates the old room any more and nobody can come into it: whoever writes, or
/// opens the chat, goes on in a new one, and what was said stays above it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chat_of_two_goes_on_when_its_founder_has_left() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let (a, b) = two(("a1126", "b1126"), (0x7a, 0x7b)).await;
    let (_, kb) = b.get("/v1/self/device-rows").await;
    let (st, first) = a.post("/v1/chat", json!({ "key_id": b.person, "introduction": kb["rows_hex"] })).await;
    assert_eq!(st.as_u16(), 200, "{first}");
    let old = first["community_id"].as_str().expect("a room").to_owned();
    rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        (find(&b, &a.person).await["state"] == json!("invited_by_them")).then_some(())
    })
    .await
    .expect("the invitation arrives");
    let (st, open) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert!(st.is_success(), "{open}");
    assert_eq!(in_one_chat(&a, &b, &[]).await, old);
    let (st, v) = a.post(&format!("/v1/chat/{old}/messages"), json!({ "body": "in the first room" })).await;
    assert!(st.is_success(), "{v}");
    assert!(said_in(&b, &old, "in the first room").await);

    // Its founder leaves. A look tells the other so and founds nothing.
    let (st, left) = a.post(&format!("/v1/communities/{old}/leave"), json!({})).await;
    assert!(st.is_success(), "{left}");
    let alone = rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        let v = find(&b, &a.person).await;
        (v["state"] == json!("waiting_for_them")).then_some(v)
    })
    .await
    .expect("the one who stayed learns that the founder left");
    assert_eq!((alone["community_id"].as_str(), &alone["invitation_stands"]), (Some(old.as_str()), &json!(false)), "{alone}");
    assert_eq!(rows_with(&b, &a.person).await, [old.clone()], "the chat is still in the list");

    // The one who stayed writes on: that begins the new room, and asks the other.
    let (st, sent) = b.post(&format!("/v1/chat/{old}/messages"), json!({ "body": "are you still there?" })).await;
    assert!(st.is_success(), "{sent}");
    let second = sent["community_id"].as_str().expect("a room").to_owned();
    assert_ne!(second, old, "nobody can come into the old one");
    assert_eq!(rows_with(&b, &a.person).await, [second.clone()], "one chat with one person");
    // (B came into the old one by a yes of their own, moments ago.)
    assert!(said_in(&b, &second, "in the first room").await, "what was said before stays above it");
    let asked = rooms_support::until(120, || async {
        let _ = a.get("/v1/self/invites").await;
        (find(&a, &b.person).await["state"] == json!("invited_by_them")).then_some(())
    })
    .await;
    assert!(asked.is_some(), "who left is asked, and not put back: {}", find(&a, &b.person).await);
    let (st, open) = a.post("/v1/chat", json!({ "key_id": b.person })).await;
    assert!(st.is_success(), "{open}");
    assert_eq!(in_one_chat(&a, &b, &[old.as_str()]).await, second);
    assert!(said_in(&a, &second, "are you still there?").await, "what was written before they came reaches them");

    // The other way round: the founder of this one leaves and opens the chat again.
    let (st, left) = b.post(&format!("/v1/communities/{second}/leave"), json!({})).await;
    assert!(st.is_success(), "{left}");
    rooms_support::until(120, || async {
        let _ = a.get("/v1/self/invites").await;
        (find(&a, &b.person).await["state"] == json!("waiting_for_them")).then_some(())
    })
    .await
    .expect("the one who stayed learns that the founder left");
    let (st, again) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert!(st.is_success(), "{again}");
    let third = again["community_id"].as_str().expect("a room").to_owned();
    assert!(third != second && third != old, "{again}");
    assert_eq!(in_one_chat(&a, &b, &[old.as_str(), second.as_str()]).await, third, "the other goes over by itself");
    let (st, v) = a.post(&format!("/v1/chat/{second}/messages"), json!({ "body": "here I am" })).await;
    assert!(st.is_success(), "{v}");
    assert_eq!(v["community_id"], json!(third), "an old id is the one chat");
    assert!(said_in(&b, &third, "here I am").await);
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The chat list grows with the number of people, never with its square
/// (2026-12-24: every row read the whole list of pairs again: 20 people 206 ms,
/// 40 people 742 ms, where 0.7.7 took 10 and 20). Judged by the slope, not by a
/// time: four times the people may take at most eight times as long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_grows_with_the_people_not_with_their_square() {
    use base64::Engine as _;
    let _serial = ONE_AT_A_TIME.lock().await;
    let a = rooms_support::node("list078", 0x7a, None).await;
    if let Err(e) = &a.claimed {
        panic!("claim: {e}");
    }
    let person = |i: usize| {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        format!("urn:ietf:params:oauth:ckt:sha-256:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
    };
    let mut have = 0;
    let mut took = Vec::new();
    for want in [15usize, 60] {
        while have < want {
            a.rooms.found_for_pair(&a.pen, &person(have)).await.expect("a room of two");
            have += 1;
        }
        let mut best = std::time::Duration::MAX;
        for _ in 0..5 {
            // Another question each time, or a kept answer is measured.
            let t = std::time::Instant::now();
            let pairs = a.rooms.rooms_of(&a.person).await.expect("rooms");
            assert_eq!(pairs.len(), want);
            let (st, l) = a.get("/v1/communities").await;
            assert_eq!(st.as_u16(), 200, "{l}");
            assert_eq!(l["communities"].as_array().map(Vec::len), Some(want));
            best = best.min(t.elapsed());
        }
        took.push(best);
    }
    println!("15 people {:?}, 60 people {:?}", took[0], took[1]);
    assert!(took[1] <= took[0] * 8, "four times the people took {:?}, from {:?}", took[1], took[0]);
}
