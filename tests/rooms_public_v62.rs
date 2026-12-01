//! 0.6 rev 6: a PUBLIC room on one node, through the 0.5 HTTP routes, on
//! persist's producers (no mesh: a public room's rows are in clear).
//!
//! Found; send a text, a reply, a reaction and a small inline file; write a
//! room file (`file:v1`) and read it back; a large file is refused by name;
//! edit, withdraw and recant; the transcript reads each back.
//!
//! `timeout 1500 cargo test --test rooms_public_v62 -- --nocapture`

mod rooms_support;

use base64::Engine as _;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_room_on_one_node() {
    let a = rooms_support::node("pub", 0x41, None).await;
    if let Err(e) = &a.claimed {
        panic!(
            "claim: the node has no owner, so the owner-gated room routes cannot be reached. \
             PERSIST gap G0 (Engine::submit_owner_binding answers VoiceOutcome::Waiting with an \
             empty reason for the held ownership row): {e}"
        );
    }

    let (st, room) = a.post("/v1/communities", json!({"name": "town square", "private": false})).await;
    assert_eq!(st.as_u16(), 201, "found: {room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    assert_eq!(room["private"], json!(false));
    assert_eq!(room["member_count"], json!(1), "{room}");
    assert_eq!(room["my_key_id"].as_str(), Some(a.person.as_str()), "a public room seats the person: {room}");
    assert_eq!(room["duty_holders"]["moderate"], json!([a.person]), "the founding names a holder for its duty: {room}");

    let (st, list) = a.get("/v1/communities").await;
    assert_eq!(st.as_u16(), 200, "{list}");
    assert!(
        list["communities"].as_array().unwrap().iter().any(|c| c["community_id"] == json!(id)),
        "the room is listed: {list}"
    );

    let msgs = format!("/v1/chat/{id}/messages");
    let (st, m1) = a.post(&msgs, json!({"body": "hello"})).await;
    assert_eq!(st.as_u16(), 200, "send: {m1}");
    let m1 = m1["attestation_id"].as_str().unwrap().to_owned();
    let (st, r) = a.post(&msgs, json!({"body": "a reply", "reply_to": m1})).await;
    assert_eq!(st.as_u16(), 200, "reply: {r}");
    let reply = r["attestation_id"].as_str().unwrap().to_owned();
    let (st, r) = a.post(&msgs, json!({"reaction": "+1", "reply_to": m1})).await;
    assert_eq!(st.as_u16(), 200, "reaction: {r}");
    let reaction = r["attestation_id"].as_str().unwrap().to_owned();
    let small = b"small file bytes".to_vec();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&small);
    let (st, r) = a
        .post(&msgs, json!({"file": {"name": "a.txt", "mime": "text/plain", "data_base64": b64}}))
        .await;
    assert_eq!(st.as_u16(), 200, "inline file: {r}");

    // A room file (`file:v1`), listed and downloaded.
    let files = format!("/v1/chat/{id}/files");
    let (st, f) = a
        .post(&files, json!({"name": "notes.txt", "format": "text/plain", "data_base64": b64}))
        .await;
    assert_eq!(st.as_u16(), 201, "file: {f}");
    let fid = f["attestation_id"].as_str().unwrap().to_owned();
    let (st, fl) = a.get(&files).await;
    assert_eq!(st.as_u16(), 200, "{fl}");
    assert_eq!(fl["files"].as_array().unwrap().len(), 1, "{fl}");
    let (st, bytes) = rooms_support::call_raw(&a.chat, &format!("{files}/{fid}"), &a.token).await;
    assert_eq!(st.as_u16(), 200);
    assert_eq!(bytes, small, "the file reads back byte for byte");
    let big = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 200 * 1024]);
    let (st, r) = a.post(&files, json!({"name": "big.bin", "data_base64": big})).await;
    assert_eq!(st.as_u16(), 413, "{r}");
    assert_eq!(r["reason_id"], json!("files_blob_plane_unavailable"), "{r}");

    // Revisions.
    let (st, e) = a
        .post(&format!("{msgs}/{m1}/supersede"), json!({"body": "hello, edited"}))
        .await;
    assert_eq!(st.as_u16(), 200, "edit: {e}");
    let (st, w) = a.post(&format!("{msgs}/{reply}/withdraw"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "withdraw: {w}");
    let (st, rc) = a.post(&format!("{msgs}/{reaction}/recant"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "recant: {rc}");

    let (st, t) = a.get(&msgs).await;
    assert_eq!(st.as_u16(), 200, "{t}");
    println!("transcript: {t:#}");
    let ms = t["messages"].as_array().unwrap();
    assert_eq!(ms.len(), 4, "four messages (the edit shows as its head): {t}");
    let first = &ms[0];
    assert_eq!(first["body"], json!("hello, edited"), "{t}");
    assert_eq!(first["edits"].as_str(), Some(m1.as_str()), "{t}");
    assert_eq!(first["status"], json!("live"));
    let rep = ms.iter().find(|m| m["attestation_id"] == json!(reply)).unwrap();
    assert_eq!(rep["status"], json!("withdrawn"), "{t}");
    assert_eq!(rep["reply_to"].as_str(), Some(m1.as_str()));
    let rea = ms.iter().find(|m| m["attestation_id"] == json!(reaction)).unwrap();
    assert_eq!(rea["status"], json!("recanted"), "{t}");
    let file_msg = ms.iter().find(|m| !m["file"].is_null()).expect("the inline file message");
    assert_eq!(file_msg["file"]["name"], json!("a.txt"), "{t}");

    let _ = std::fs::remove_dir_all(&a.home);
}

/// The same flow below the HTTP owner gate: the room verbs of
/// `ciris_server::rooms` with the person's own pen, so the rooms port is
/// tested apart from the ownership gap (G0).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_room_on_one_node_below_the_owner_gate() {
    use ciris_server::rooms;
    let a = rooms_support::node("publib", 0x43, None).await;
    let r = &a.rooms;
    let room = r.found(&a.pen, "lib square", false).await.expect("found");
    assert!(!room.private);
    assert_eq!(room.roster, vec![a.pen.iss().to_owned()], "{room:?}");
    assert_eq!(room.duty_holders.get(rooms::FOUNDING_DUTY), Some(&vec![a.pen.iss().to_owned()]));
    let listed = r.rooms_of(a.pen.iss()).await.expect("rooms_of");
    assert!(listed.iter().any(|x| x.group == room.group), "listed: {listed:?}");

    let m1 = r.send(&room, &a.pen, &rooms::text_inner("hello"), None).await.expect("text").id;
    let reply = r.send(&room, &a.pen, &rooms::text_inner("a reply"), Some(m1)).await.expect("reply").id;
    let reaction = r.send(&room, &a.pen, &rooms::reaction_inner("+1"), Some(m1)).await.expect("reaction").id;
    r.send(&room, &a.pen, &rooms::file_inner("a.txt", "text/plain", b"tiny"), None).await.expect("inline file");
    let f = r.put_file(&room, &a.pen, "notes.txt", "text/plain", b"file bytes").await.expect("file:v1");
    let big = r.put_file(&room, &a.pen, "big.bin", "application/octet-stream", &vec![1u8; 200 * 1024]).await;
    let refusal = big.expect_err("a large file without the Files plane is refused");
    assert_eq!(refusal.reason, "files_blob_plane_unavailable", "{refusal}");
    println!("large file: {refusal}");

    r.edit(&room, &a.pen, &m1, &rooms::text_inner("hello, edited")).await.expect("edit");
    r.retract(&room, &a.pen, &reply, false).await.expect("withdraw");
    r.retract(&room, &a.pen, &reaction, true).await.expect("recant");

    let ms = r.messages(&room, a.pen.iss()).await.expect("messages");
    for m in &ms {
        println!("{} {} {} {:?} {:?}", rooms::hex_of(&m.id), m.dimension, m.status, m.edits.as_ref().map(rooms::hex_of), m.inner);
    }
    let chat: Vec<_> = ms.iter().filter(|m| m.dimension == rooms::CHAT_DIMENSION).collect();
    assert_eq!(chat.len(), 4, "four chat entries");
    let first = chat.iter().find(|m| m.original == m1).unwrap();
    assert_eq!(first.edits, Some(m1));
    let text = |m: &rooms::Message| m.inner.as_ref().and_then(|v| v.get_text("text")).and_then(|v| v.as_text()).map(str::to_owned);
    assert_eq!(text(first).as_deref(), Some("hello, edited"));
    assert_eq!(chat.iter().find(|m| m.id == reply).unwrap().status, "withdrawn");
    assert_eq!(chat.iter().find(|m| m.id == reply).unwrap().answers, Some(m1));
    assert_eq!(chat.iter().find(|m| m.id == reaction).unwrap().status, "recanted");
    let file = ms.iter().find(|m| m.id == f).expect("the file:v1 row");
    assert_eq!(file.dimension, rooms::FILE_DIMENSION);
    assert_eq!(
        file.inner.as_ref().and_then(|v| v.get_text("data")).and_then(|v| v.as_bytes()),
        Some(&b"file bytes"[..])
    );
    let _ = std::fs::remove_dir_all(&a.home);
}
