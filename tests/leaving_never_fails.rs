//! 0.7.7: a person can ALWAYS leave a room (CIRISServer#1071), and the three
//! refusals the app's cards key on (CIRISServer#1072), on ONE node in
//! process (no mesh). The leaves that need more than one node are in
//! `rooms_private_two_node_v62.rs` and the harness
//! (`harness/scenarios_077/rooms_scenarios.py`).
//!
//! - The last member of a private room, its founder and only duty holder,
//!   leaves: the resignation is signed by the room key this node holds (no
//!   person key is opened for it), the room is gone from the person's list,
//!   its routes answer `community.left`, and a repeated leave and a removal
//!   naming one's own key answer the same leave.
//! - A public room left with the person's key NOT open: the room is gone on
//!   this device at once (`left_here`) and the resignation is owed; the mail
//!   pass signs it when the key opens.
//! - A room nothing of which is held here: 404 `community.not_found`.
//! - Inviting someone already in the room: 409 `community.already_member`;
//!   inviting someone who is not a contact: 403 `community.not_a_contact`.
//!
//! `timeout 900 cargo test --test leaving_never_fails -- --nocapture`

mod rooms_support;

use serde_json::json;

fn lists(v: &serde_json::Value, id: &str) -> bool {
    v["communities"]
        .as_array()
        .is_some_and(|l| l.iter().any(|c| c["community_id"] == json!(id)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_member_and_founder_of_a_private_room_leaves() {
    let a = rooms_support::node("leave1", 0x31, None).await;
    if let Err(e) = &a.claimed {
        panic!("claim: {e}");
    }
    let (st, room) = a.post("/v1/communities", json!({"name": "alone", "private": true})).await;
    assert_eq!(st.as_u16(), 201, "found: {room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    let mine = room["my_key_id"].as_str().unwrap().to_owned();
    assert_eq!(room["my_role"], json!("founder"), "{room}");
    let (_, list) = a.get("/v1/communities").await;
    assert!(lists(&list, &id), "listed before the leave: {list}");

    // The last member, the founder and the only duty holder: never refused
    // for leaving the group empty (CC 3.1.3.2).
    let (st, l) = a.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "leave: {l}");
    assert_eq!(l["op"], json!("leave"), "{l}");
    assert_eq!(l["state"], json!("left"), "the room key held here signs the resignation at once: {l}");
    assert!(l["attestation_id"].is_string(), "the resignation row is named: {l}");
    assert_eq!(l["everywhere"], json!(true), "{l}");

    let (_, list) = a.get("/v1/communities").await;
    assert!(!lists(&list, &id), "the room is gone from the person's list: {list}");
    for path in [format!("/v1/communities/{id}"), format!("/v1/chat/{id}/messages")] {
        let (st, v) = a.get(&path).await;
        assert_eq!(st.as_u16(), 404, "{path}: {v}");
        assert_eq!(v["reason_id"], json!("community.left"), "{path}: a person who left is told so: {v}");
    }
    let (st, v) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "after"})).await;
    assert_eq!((st.as_u16(), v["reason_id"].clone()), (404, json!("community.left")), "a send after leaving: {v}");

    // Leaving again is the same leave, and so is a removal naming oneself.
    let (st, again) = a.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "a repeated leave: {again}");
    assert_eq!(again["state"], json!("left"), "{again}");
    assert_eq!(again["attestation_id"], l["attestation_id"], "the same resignation: {again}");
    let (st, rm) = a.delete(&format!("/v1/communities/{id}/members/{mine}")).await;
    assert_eq!(st.as_u16(), 200, "a removal of one's own key is leaving: {rm}");
    assert_eq!(rm["op"], json!("leave"), "{rm}");
    assert!(a.rooms.left_here(&id, &a.person).await);
    let _ = std::fs::remove_dir_all(&a.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_room_left_without_the_persons_key_is_gone_here_and_resigned_when_it_opens() {
    let a = rooms_support::node("leave2", 0x33, None).await;
    // A public room's resignation is signed by the person's own key (the
    // code of public rooms stays tested while they are off).
    let room = a.rooms.found(&a.pen, "square", false).await.expect("found");
    let id = room.group.clone();
    let l = a.rooms.leave_room(&id, &a.person, None).await.expect("the room is held for the person");
    assert_eq!(l.state, "left_here", "no key open: the room is left on this device, the resignation owed: {l:?}");
    assert!(!l.everywhere && l.row.is_none(), "{l:?}");
    assert!(a.rooms.left_here(&id, &a.person).await);
    let rooms = a.rooms.rooms_of(&a.person).await.expect("rooms_of");
    assert!(rooms.iter().all(|r| r.group != id), "gone from the list at once, unsigned");
    let (st, v) = a.get(&format!("/v1/chat/{id}/messages")).await;
    assert_eq!((st.as_u16(), v["reason_id"].clone()), (404, json!("community.left")), "{v}");

    // The mail pass leaves a fresh leave to its route for 30 s (one leave
    // never signs two resignations): nothing is signed yet.
    a.rooms.finish_leaves(&a.pen).await;
    let l = a.rooms.leave_room(&id, &a.person, None).await.expect("still held");
    assert_eq!(l.state, "left_here", "{l:?}");
    // The person's key opens (a leave again with the pen): the owed
    // resignation is signed.
    let l = a.rooms.leave_room(&id, &a.person, Some(&a.pen)).await.expect("still held");
    assert_eq!(l.state, "left", "the owed resignation is signed once the key opens: {l:?}; notes {:?}", a.rooms.notes());
    assert!(l.everywhere && l.row.is_some(), "{l:?}");
    let _ = std::fs::remove_dir_all(&a.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_room_nothing_of_which_is_held_is_not_found() {
    let a = rooms_support::node("leave3", 0x35, None).await;
    let id = "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (st, v) = a.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 404, "{v}");
    assert_eq!(v["reason_id"], json!("community.not_found"), "{v}");
    let _ = std::fs::remove_dir_all(&a.home);
}

/// CIRISServer#1072 (CSD-103, CSD-106 R3): the add refusals by the ids and
/// statuses the app reads (`CommunityRefusalTitleTest`: 409
/// `community.already_member`, 403 `community.not_a_contact`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_add_names_already_member_and_not_a_contact() {
    let a = rooms_support::node("add1072", 0x37, None).await;
    if let Err(e) = &a.claimed {
        panic!("claim: {e}");
    }
    let (st, room) = a.post("/v1/communities", json!({"name": "ours", "private": true})).await;
    assert_eq!(st.as_u16(), 201, "found: {room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    let members = format!("/v1/communities/{id}/members");

    let (st, v) = a.post(&members, json!({"key_id": a.person})).await;
    assert_eq!(st.as_u16(), 409, "{v}");
    assert_eq!(v["reason_id"], json!("community.already_member"), "{v}");
    assert_eq!(v["error"], json!("That person is already in this room."), "the client's English: {v}");

    let stranger = "urn:ietf:params:oauth:ckt:sha-256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let (st, v) = a.post(&members, json!({"key_id": stranger})).await;
    assert_eq!(st.as_u16(), 403, "{v}");
    assert_eq!(v["reason_id"], json!("community.not_a_contact"), "{v}");
    assert_eq!(v["error"], json!("That person is not a contact yet. Add them as a contact first."), "{v}");
    let (st, v) = a.post(&format!("/v1/communities/{id}/invites"), json!({"key_id": stranger})).await;
    assert_eq!((st.as_u16(), v["reason_id"].clone()), (403, json!("community.not_a_contact")), "the invites route too: {v}");
    let _ = std::fs::remove_dir_all(&a.home);
}

/// The person's own notes room (the lead's ruling, 2026-12-22): there is
/// nobody to leave, and a client's leave must not hide the person's notes.
/// The leave answers success, `state: "own_notes"`, and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_persons_own_notes_room_is_not_left() {
    let a = rooms_support::node("leave4", 0x39, None).await;
    if let Err(e) = &a.claimed {
        panic!("claim: {e}");
    }
    // Founded as the node founds a self room on a first note (the name is
    // kept for it, so only the node founds one).
    let room = a.rooms.found(&a.pen, "self", true).await.expect("found the self room");
    let id = room.group.clone();
    let (st, l) = a.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "a leave never fails: {l}");
    assert_eq!(l["state"], json!("own_notes"), "{l}");
    assert!(l["attestation_id"].is_null(), "nothing is signed: {l}");
    let (_, list) = a.get("/v1/communities").await;
    assert!(lists(&list, &id), "the notes room is still the person's: {list}");
    let (st, v) = a.get(&format!("/v1/communities/{id}")).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let mine = v["my_key_id"].as_str().unwrap().to_owned();
    let (st, rm) = a.delete(&format!("/v1/communities/{id}/members/{mine}")).await;
    assert_eq!((st.as_u16(), rm["state"].clone()), (200, json!("own_notes")), "a removal of one's own key there too: {rm}");
    assert!(!a.rooms.left_here(&id, &a.person).await, "no leave is marked");
    let _ = std::fs::remove_dir_all(&a.home);
}
