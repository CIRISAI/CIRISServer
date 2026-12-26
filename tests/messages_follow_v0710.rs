//! 0.7.10: **a message names its author's previous one** (`refs.prev`, further
//! ones in `refs.further_prev`; CC 3.1.3.2, CIRISServer#1134), between two
//! nodes in a private room of two: what is written down, that a message whose
//! previous one is missing is kept where the list reads it, and that two files
//! stay two files.

mod rooms_support;

use std::net::SocketAddr;

use base64::Engine as _;
use ciris_persist::ask::rows::{decode_statement, rows_by_family};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory as _;
use ciris_verify_core::cde::Value as Cde;
use rooms_support::Node;
use serde_json::{json, Value};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn digest(v: &Cde) -> Option<String> {
    match v.as_array()? {
        [_, inner] if inner.as_array().is_some() => digest(inner),
        [_, b] => b.as_bytes().map(hex::encode),
        _ => None,
    }
}

/// What the held row `id` follows: `prev`, and the set `further_prev`.
async fn follows(n: &Node, id: &str) -> (Option<String>, Vec<String>) {
    let row = RowId(hex::decode(id).unwrap().try_into().unwrap());
    let st = n.engine.federation_directory().edition2_voices(&row).await.expect("read").into_iter().next().expect("the row is held");
    let payload = decode_statement(&st).expect("a row").payload;
    let refs = payload.get_text("refs").expect("refs");
    let further = refs.get_text("further_prev").and_then(Cde::as_array).into_iter().flatten().filter_map(digest).collect();
    (refs.get_text("prev").and_then(digest), further)
}

async fn say(n: &Node, room: &str, text: &str) -> String {
    let (st, r) = n.post(&format!("/v1/chat/{room}/messages"), json!({ "body": text })).await;
    assert!(st.is_success(), "{} says {text}: {st} {r}", n.name);
    r["attestation_id"].as_str().expect("the row").to_owned()
}

async fn put_file(n: &Node, room: &str, name: &str, fill: u8) -> String {
    let data = base64::engine::general_purpose::STANDARD.encode(vec![fill; 20_000]);
    let (st, r) = n.post(&format!("/v1/chat/{room}/files"), json!({ "name": name, "format": "application/octet-stream", "data_base64": data })).await;
    assert!(st.is_success(), "{name}: {st} {r}");
    r["attestation_id"].as_str().expect("the row").to_owned()
}

/// The texts `n` reads in the room, oldest first.
async fn texts(n: &Node, room: &str) -> Vec<String> {
    let (st, t) = n.get(&format!("/v1/chat/{room}/messages")).await;
    assert_eq!(st.as_u16(), 200, "{t}");
    t["messages"].as_array().into_iter().flatten().filter_map(|m| m["body"].as_str().map(str::to_owned)).collect()
}

async fn files(n: &Node, room: &str) -> Vec<String> {
    let (st, l) = n.get(&format!("/v1/chat/{room}/files")).await;
    assert_eq!(st.as_u16(), 200, "{l}");
    let mut names: Vec<String> = l["files"].as_array().into_iter().flatten().filter_map(|f| f["name"].as_str().map(str::to_owned)).collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_names_the_one_before_it_and_waits_for_none() {
    let (la, lb): (SocketAddr, SocketAddr) = (([127, 0, 0, 1], free_port()).into(), ([127, 0, 0, 1], free_port()).into());
    let a = rooms_support::node("fola", 0xa1, Some((la, Vec::new()))).await;
    let b = rooms_support::node("folb", 0xa2, Some((lb, vec![la]))).await;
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
        let (ma, mb, ak, bk) = (ma.clone(), mb.clone(), a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "no attributed link between A and B within 120 s");

    let (_, kb) = b.get("/v1/self/device-rows").await;
    let (st, first) = a.post("/v1/chat", json!({ "key_id": b.person, "introduction": kb["rows_hex"] })).await;
    assert_eq!(st.as_u16(), 200, "{first}");
    let find = |n: &Node, other: String| {
        let (chat, token) = (n.chat.clone(), n.token.clone());
        async move { rooms_support::call(&chat, "POST", "/v1/chat", Some(&token), Some(json!({ "key_id": other, "create": false }))).await.1 }
    };
    let invited = rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        matches!(find(&b, a.person.clone()).await["state"].as_str(), Some("invited_by_them" | "accepted" | "chat")).then_some(())
    })
    .await;
    assert!(invited.is_some(), "the invitation never came");
    let (st, open) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert!(st.is_success(), "{open}");
    let room = rooms_support::until(120, || async {
        for n in [&a, &b] {
            let _ = n.get("/v1/self/invites").await;
        }
        let (va, vb) = (find(&a, b.person.clone()).await, find(&b, a.person.clone()).await);
        (va["state"] == json!("chat") && vb["state"] == json!("chat")).then(|| va["community_id"].as_str().unwrap_or_default().to_owned())
    })
    .await
    .expect("both sit in the chat");

    // One after the other; a file names nothing, and the next message names it.
    let one = say(&a, &room, "one").await;
    let two = say(&a, &room, "two").await;
    assert_eq!(follows(&a, &two).await.0, Some(one.clone()));
    let f1 = put_file(&a, &room, "first.bin", 1).await;
    assert_eq!(follows(&a, &f1).await, (None, vec![]), "a new file is no new version of anything");
    let three = say(&a, &room, "three").await;
    assert_eq!(follows(&a, &three).await, (Some(f1.clone()), vec![two.clone()]));
    let f2 = put_file(&a, &room, "second.bin", 2).await;
    assert_eq!(follows(&a, &f2).await, (None, vec![]));
    // An edit is a message of its own to this.
    let (st, e) = a.post(&format!("/v1/chat/{room}/messages/{two}/supersede"), json!({ "body": "two, better" })).await;
    assert!(st.is_success(), "{st} {e}");
    let four = say(&a, &room, "four").await;
    let (prev, further) = follows(&a, &four).await;
    let edit = prev.expect("it follows the edit");
    assert!(further.is_empty(), "the edit tied in the file and the message before it: {further:?}");
    assert_eq!(follows(&a, &edit).await, (Some(f2.clone()), vec![three.clone()]));

    // The other's messages name the other's only.
    let of_b = say(&b, &room, "from B").await;
    let (prev, further) = follows(&b, &of_b).await;
    for r in prev.iter().chain(&further) {
        assert!(![&one, &two, &three, &four, &f1, &f2, &edit].contains(&r), "B's message names a row of A's");
    }

    // Both read all of it, and see two files.
    let all = ["one", "two, better", "three", "four", "from B"];
    for n in [&a, &b] {
        let got = rooms_support::until(120, || async { (texts(n, &room).await == all && files(n, &room).await.len() == 2).then_some(()) }).await;
        assert!(got.is_some(), "{}: {:?} {:?}", n.name, texts(n, &room).await, files(n, &room).await);
        assert_eq!(files(n, &room).await, ["first.bin", "second.bin"], "{}", n.name);
    }

    // The longest text there may be, with the names it carries, beside short
    // ones before and after it.
    for (what, text) in [("a short", "short".to_owned()), ("the longest", "x".repeat(ciris_server::rooms::MAX_TEXT_BYTES)), ("another short", "short again".to_owned())] {
        let t0 = std::time::Instant::now();
        say(&a, &room, &text).await;
        let got = rooms_support::until(60, || async { texts(&b, &room).await.contains(&text).then_some(()) }).await;
        assert!(got.is_some(), "{what} message did not come");
        println!("{what} message was read after {:.1} s", t0.elapsed().as_secs_f32());
    }

    // B is cut off, and A writes two. The second one alone is handed to B: it
    // names a message B doesn't hold, and is kept all the same, where the list
    // of messages and the time of the last one are read from. (Without its mesh
    // B has no room keys, so it can't be asked for the list itself.)
    let chat = |l: Value| l["communities"].as_array().into_iter().flatten().find(|c| c["community_id"] == json!(room)).cloned().unwrap_or(Value::Null);
    let before = chat(b.get("/v1/communities").await.1)["last_message_at"].clone();
    assert!(before.is_string(), "premise: B's list says when the last message came: {before}");
    mb.shutdown(std::time::Duration::from_secs(10)).await;
    let missing = say(&a, &room, "B never gets this one").await;
    let next = say(&a, &room, "and gets this one").await;
    assert_eq!(follows(&a, &next).await.0, Some(missing.clone()));
    let id = |hex_: &str| RowId(hex::decode(hex_).unwrap().try_into().unwrap());
    let st = a.engine.federation_directory().edition2_voices(&id(&next)).await.unwrap().into_iter().next().unwrap();
    let out = b.engine.put_edition2_statement(&st, None).await.expect("the door takes it");
    println!("a message whose previous one is missing: {out:?}");
    let family = ciris_persist::federation::edition2::emit::family_of_dimension(ciris_server::rooms::CHAT_DIMENSION).expect("a family");
    let held = rows_by_family(b.engine.federation_directory().as_ref(), &family).await.expect("read");
    assert!(held.contains(&id(&next)) && !held.contains(&id(&missing)));
    let after = chat(b.get("/v1/communities").await.1)["last_message_at"].clone();
    assert_ne!(after, before, "B's list doesn't know of the message");

    // A long chat: what the names cost the one who writes. Printed, not judged.
    if let Some(n) = std::env::var("CIRIS_TEST_MANY").ok().and_then(|n| n.parse::<usize>().ok()) {
        let mut took = Vec::with_capacity(n);
        for i in 0..n {
            let t = std::time::Instant::now();
            say(&a, &room, &format!("many {i}")).await;
            took.push(t.elapsed().as_secs_f32() * 1000.0);
        }
        for (i, c) in took.chunks(100).enumerate() {
            println!("messages {:>5}: {:.0} ms each", i * 100, c.iter().sum::<f32>() / c.len() as f32);
        }
    }

    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
