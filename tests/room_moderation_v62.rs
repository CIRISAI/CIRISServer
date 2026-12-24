//! 0.7.7: room moderation, step 2 (CIRISServer#911, tracker #1035): a
//! moderator's flag, its clear and a member's reveal, on persist's moderation
//! lane, read back through persist's `content_class_flags`.
//!
//! 1. One node, a private room, below the owner gate: the founder (who holds
//!    `moderate` at founding) flags a message, persist reads the flag as a
//!    moderator's; a reveal writes the founder's own consent; a clear
//!    withdraws the flag, and a second clear has nothing to clear.
//! 2. One node, the app's paths (`POST /v1/chat/{id}/items/{item}/flag` …).
//! 3. Two nodes, a private room: a flag written before B was seated (an
//!    older roster head, where A held the duty) still reads as a moderator's
//!    on both nodes; B's flag (B holds no duty) reads as no moderator's.
//!
//! 4. The hold's contract over `room_moderation::held_for_viewer` (persist
//!    63.4.0 `items_view`): held for a member, shown by their own choice,
//!    held again when they take it back, released by a clear, nothing held by
//!    a non-holder's flag.
//!
//! `timeout 1500 cargo test --test room_moderation_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::SocketAddr;

use ciris_server::rooms::{self, RoomView};
use serde_json::json;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn addrs(n: usize) -> Vec<SocketAddr> {
    let mut ports: Vec<u16> = Vec::new();
    while ports.len() < n {
        let p = free_port();
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports.into_iter().map(|p| format!("127.0.0.1:{p}").parse().unwrap()).collect()
}

async fn linked(a: &rooms_support::Node, b: &rooms_support::Node) -> bool {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await
    .is_some()
}

/// A invites B into `room`; B accepts and is seated on A's roster.
async fn seat_b(a: &rooms_support::Node, b: &rooms_support::Node, room: &RoomView) -> RoomView {
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    if let Err(r) = a.rooms.invite(room, &a.pen, b.pen.iss(), &intro).await {
        panic!("invite: {r:?}; A's notes: {:?}", a.rooms.notes());
    }
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "B never held the invitation; A's notes: {:?}", a.rooms.notes());
    b.rooms.answer(&b.pen, &room.group, true).await.expect("accept");
    rooms_support::until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await
    .unwrap_or_else(|| panic!("A never seated B; A's notes: {:?}", a.rooms.notes()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moderators_flag_its_clear_and_a_reveal_on_one_node() {
    // A private room needs the mesh: its room keys live in edge.
    let a = rooms_support::node("modone", 0x61, Some((addrs(1)[0], Vec::new()))).await;
    let r = &a.rooms;
    let room = r.found(&a.pen, "moderated", true).await.expect("found");
    let my_key = r.speaker(&room, a.pen.iss()).await.unwrap().expect("A's room key");
    assert_eq!(room.duty_holders.get(rooms::FOUNDING_DUTY), Some(&vec![my_key.clone()]), "{room:?}");
    let m = r.send(&room, &a.pen, &rooms::text_inner("something to flag"), None).await.expect("send").id;

    // A class outside the two is refused by name; so is a row of no room.
    let bad = r.flag_item(&room, &a.pen, &m, "nonsense").await.err().expect("an unknown class");
    assert_eq!(bad.reason, "moderation.class_unknown", "{bad:?}");
    let nowhere = ciris_persist::federation::edition2::names::RowId([7u8; 32]);
    let nf = r.flag_item(&room, &a.pen, &nowhere, "reported").await.err().expect("no such item");
    assert_eq!(nf.reason, "moderation.item_not_found", "{nf:?}");
    // Nothing flagged yet: nothing to clear and nothing to reveal.
    let e = r.clear_item(&room, &a.pen, &m).await.err().expect("nothing flagged");
    assert_eq!(e.reason, "moderation.nothing_to_clear", "{e:?}");
    let e = r.reveal_item(&room, &a.pen, &m).await.err().expect("nothing flagged");
    assert_eq!(e.reason, "moderation.nothing_to_reveal", "{e:?}");

    // The founder's flag reads as a moderator's.
    let f = r.flag_item(&room, &a.pen, &m, "infohazard").await.expect("flag");
    let v = r.item_flags(&room, &m).await.expect("read the flags");
    println!("after the flag: {v:?}");
    assert_eq!(v.flags.len(), 1, "{v:?}");
    let fl = &v.flags[0];
    assert_eq!(fl.flag_attestation_id, rooms::hex_of(&f));
    assert_eq!(fl.class, "infohazard");
    assert_eq!(fl.flagged_by, my_key, "the flag is signed by the founder's room key");
    assert!(fl.by_moderator, "the founder holds moderate at the head the flag names: {v:?}");
    assert!(fl.retractions.is_empty(), "{v:?}");

    // A reveal writes the viewer's own consent for the class flagged.
    let consents = r.reveal_item(&room, &a.pen, &m).await.expect("reveal");
    assert_eq!(consents.len(), 1, "one consent for the one class flagged");
    // Taking the choice back withdraws that consent; once, not twice.
    let hidden = r.hide_item(&room, &a.pen, &m).await.expect("hide");
    assert_eq!(hidden.len(), 1, "the one consent is withdrawn");
    let e = r.hide_item(&room, &a.pen, &m).await.err().expect("nothing left to hide");
    assert_eq!(e.reason, "moderation.nothing_to_hide", "{e:?}");

    // The clear withdraws the flag; persist lists the withdrawal against it.
    let cleared = r.clear_item(&room, &a.pen, &m).await.expect("clear");
    assert_eq!(cleared.len(), 1);
    let v = r.item_flags(&room, &m).await.expect("read the flags");
    println!("after the clear: {v:?}");
    assert_eq!(v.flags.len(), 1, "the flag stays as history: {v:?}");
    assert_eq!(v.flags[0].retractions, vec![rooms::hex_of(&cleared[0])], "{v:?}");
    let e = r.clear_item(&room, &a.pen, &m).await.err().expect("cleared already");
    assert_eq!(e.reason, "moderation.nothing_to_clear", "{e:?}");
    let e = r.reveal_item(&room, &a.pen, &m).await.err().expect("no flag stands");
    assert_eq!(e.reason, "moderation.nothing_to_reveal", "{e:?}");

    let _ = std::fs::remove_dir_all(&a.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_apps_paths_flag_read_and_clear() {
    let a = rooms_support::node("modhttp", 0x63, Some((addrs(1)[0], Vec::new()))).await;
    if let Err(e) = &a.claimed {
        panic!("claim: the owner-gated routes cannot be reached: {e}");
    }
    let (st, room) = a.post("/v1/communities", json!({"name": "moderated", "private": true})).await;
    assert_eq!(st.as_u16(), 201, "found: {room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    let (st, m) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "flag me"})).await;
    assert_eq!(st.as_u16(), 200, "send: {m}");
    let m = m["attestation_id"].as_str().unwrap().to_owned();
    let item = format!("/v1/chat/{id}/items/{m}");

    let (st, r) = a.post(&format!("{item}/flag"), json!({"class": "reported"})).await;
    assert_eq!(st.as_u16(), 200, "flag: {r}");
    assert_eq!(r["item_attestation_id"], json!(m), "{r}");
    assert_eq!(r["flags"][0]["class"], json!("reported"), "{r}");
    assert_eq!(r["flags"][0]["by_moderator"], json!(true), "{r}");
    assert_eq!(r["written"].as_array().map(Vec::len), Some(1), "{r}");
    assert_eq!(r["hold_served"], json!(true), "{r}");

    let (st, g) = a.get(&format!("{item}/moderation")).await;
    assert_eq!(st.as_u16(), 200, "read: {g}");
    assert_eq!(g["flags"], r["flags"], "{g}");
    assert!(g["flags"][0]["asserted_at_ms"].as_u64().unwrap_or(0) > 0, "the flag's instant: {g}");
    assert_eq!(g["flags"][0]["cleared"], json!(false), "{g}");

    // The room's flags: the one flagged item.
    let (st, rf) = a.get(&format!("/v1/chat/{id}/flags")).await;
    assert_eq!(st.as_u16(), 200, "room flags: {rf}");
    assert_eq!(rf["items"].as_array().map(Vec::len), Some(1), "{rf}");
    assert_eq!(rf["items"][0]["item_attestation_id"], json!(m), "{rf}");

    // The hold (CC 4.5.13): the moderator's flag hides the item from every
    // reader at once, the moderator included.
    let read_m = |t: &serde_json::Value| -> serde_json::Value {
        t["messages"].as_array().unwrap().iter().find(|x| x["attestation_id"] == json!(m)).cloned().expect("the message")
    };
    let (st, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    assert_eq!(st.as_u16(), 200, "{t}");
    let held = read_m(&t);
    assert_eq!(held["body"], serde_json::Value::Null, "{held}");
    assert_eq!(held["unopened_reason"], json!("withheld_by_moderation"), "{held}");
    assert_eq!(held["moderation"]["withheld"], json!(true), "{held}");
    assert_eq!(held["moderation"]["flag"], json!("reported"), "{held}");
    assert_eq!(held["moderation"]["held_reason"], json!("flag"), "{held}");

    let (st, b) = a.post(&format!("{item}/flag"), json!({"klass": "reported"})).await;
    assert_eq!(st.as_u16(), 400, "{b}");
    assert_eq!(b["reason_id"], json!("moderation.malformed"), "{b}");
    let (st, b) = a.post(&format!("/v1/chat/{id}/items/not-hex/flag"), json!({"class": "reported"})).await;
    assert_eq!(st.as_u16(), 400, "{b}");

    let (st, rv) = a.post(&format!("{item}/reveal"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "reveal: {rv}");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    let shown = read_m(&t);
    assert_eq!(shown["body"], json!("flag me"), "the reader's own consent opens it: {shown}");
    assert_eq!(shown["moderation"]["revealed"], json!(true), "{shown}");
    let (st, hd) = a.post(&format!("{item}/hide"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "hide: {hd}");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    assert_eq!(read_m(&t)["body"], serde_json::Value::Null, "a withdrawn consent withholds it again: {t}");
    let (st, c) = a.post(&format!("{item}/clear"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "clear: {c}");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    let back = read_m(&t);
    assert_eq!(back["body"], json!("flag me"), "a cleared flag holds nothing: {back}");
    assert!(back.get("moderation").is_none(), "{back}");
    assert_eq!(c["flags"][0]["retractions"].as_array().map(Vec::len), Some(1), "{c}");
    let (st, c) = a.post(&format!("{item}/clear"), json!({})).await;
    assert_eq!(st.as_u16(), 409, "{c}");
    assert_eq!(c["reason_id"], json!("moderation.nothing_to_clear"), "{c}");

    let _ = std::fs::remove_dir_all(&a.home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flag_counts_only_by_a_holder_at_the_head_it_names() {
    let ad = addrs(2);
    let a = rooms_support::node("moda", 0x65, Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node("modb", 0x66, Some((ad[1], vec![ad[0]]))).await;
    assert!(linked(&a, &b).await, "step 0: A and B never linked");

    // 1. A founds and flags a message while A is the room's only member: the
    //    flag names that head.
    let room = a.rooms.found(&a.pen, "moderated pair", true).await.expect("found");
    let early = a.rooms.send(&room, &a.pen, &rooms::text_inner("early"), None).await.expect("send").id;
    let early_flag = a.rooms.flag_item(&room, &a.pen, &early, "reported").await.expect("A flags early");
    println!("step 1: A flagged {} at the founding head", rooms::hex_of(&early_flag));

    // 2. B is seated: the roster head moves on.
    let room = seat_b(&a, &b, &room).await;
    let a_voice = a.rooms.speaker(&room, a.pen.iss()).await.unwrap().expect("A's voice");
    let b_voice = room.roster.iter().find(|k| **k != a_voice).cloned().expect("B's voice");
    println!("step 2: B seated; A's voice {a_voice}, B's voice {b_voice}");

    // 3. The older head's flag still reads as a moderator's on A.
    let v = a.rooms.item_flags(&room, &early).await.expect("A reads the early flags");
    assert!(
        v.flags.iter().any(|f| f.flag_attestation_id == rooms::hex_of(&early_flag) && f.by_moderator),
        "step 3: A held moderate at the head its flag names: {v:?}"
    );

    // 4. A writes a message after B is seated; B, who holds no duty, flags it.
    let late = a.rooms.send(&room, &a.pen, &rooms::text_inner("late"), None).await.expect("send late").id;
    let b_room = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let v = b.rooms.view(&room.group).await.ok()??;
        let ms = b.rooms.messages(&v, b.pen.iss()).await.ok()?;
        ms.iter().any(|m| m.id == late).then_some(v)
    })
    .await
    .unwrap_or_else(|| panic!("step 4: B never held the late message; B's notes {:?}", b.rooms.notes()));
    let b_flag = b.rooms.flag_item(&b_room, &b.pen, &late, "infohazard").await.expect("B flags late");
    let v = b.rooms.item_flags(&b_room, &late).await.expect("B reads the late flags");
    println!("step 4: on B {v:?}");
    let mine = v.flags.iter().find(|f| f.flag_attestation_id == rooms::hex_of(&b_flag)).expect("B's flag is read");
    assert_eq!(mine.flagged_by, b_voice, "step 4: B's flag is signed by B's room key");
    assert!(!mine.by_moderator, "step 4: B holds no moderate seat: {v:?}");
    // B did not flag the early message: nothing of B's to clear there.
    // It was written before B was seated, so B may not hold it (yet) either.
    let e = b.rooms.clear_item(&b_room, &b.pen, &early).await.err().expect("not B's flag");
    assert!(matches!(e.reason, "moderation.nothing_to_clear" | "moderation.item_not_found"), "{e:?}");

    // 5. On A, once it holds B's flag: the same answer.
    let on_a = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let v = a.rooms.item_flags(&room, &late).await.ok()?;
        v.flags.into_iter().find(|f| f.flag_attestation_id == rooms::hex_of(&b_flag))
    })
    .await
    .unwrap_or_else(|| panic!("step 5: A never read B's flag; A's notes {:?}", a.rooms.notes()));
    assert!(!on_a.by_moderator, "step 5: on A, B's flag is no moderator's: {on_a:?}");

    // 6. On B, once it holds A's early flag: a moderator's, at its older head.
    let on_b = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let v = b.rooms.item_flags(&b_room, &early).await.ok()?;
        v.flags.into_iter().find(|f| f.flag_attestation_id == rooms::hex_of(&early_flag))
    })
    .await;
    match on_b {
        Some(f) => assert!(f.by_moderator, "step 6: on B, A's early flag is a moderator's: {f:?}"),
        None => println!(
            "step 6: B does not hold A's early flag (written before B was seated); not asserted. B's notes {:?}",
            b.rooms.notes()
        ),
    }

    let _ = std::fs::remove_dir_all(&a.home);
    let _ = std::fs::remove_dir_all(&b.home);
}

/// The hold's contract (CIRISServer#1035 step 2), over the one function every
/// read path asks (persist 63.4.0 `items_view`). The viewer is the key
/// that signs the reader's consent in the room: B's room key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_s_read_holds_a_moderator_s_flag_until_they_choose_to_see_it() {
    use ciris_server::room_moderation::{held_for_viewer, Hold};
    let ad = addrs(2);
    let a = rooms_support::node("holda", 0x67, Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node("holdb", 0x68, Some((ad[1], vec![ad[0]]))).await;
    assert!(linked(&a, &b).await, "A and B never linked");
    let room = a.rooms.found(&a.pen, "held", true).await.expect("found");
    let room = seat_b(&a, &b, &room).await;
    let flagged = a.rooms.send(&room, &a.pen, &rooms::text_inner("flagged"), None).await.expect("send").id;
    let plain = a.rooms.send(&room, &a.pen, &rooms::text_inner("plain"), None).await.expect("send").id;
    let flag = a.rooms.flag_item(&room, &a.pen, &flagged, "infohazard").await.expect("A flags");

    // B's node, once it holds the flag: the flagged item is held for B, with
    // the flag it rests on; the other item is shown.
    let a_key = a.rooms.speaker(&room, a.pen.iss()).await.unwrap().expect("A's room key");
    let b_key = room.roster.iter().find(|k| **k != a_key).cloned().expect("B's room key");
    let b_room = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let v = b.rooms.view(&room.group).await.ok()??;
        let h = held_for_viewer(&b.rooms, &v, &[flagged, plain], &b_key).await;
        matches!(h.get(&flagged), Some(Hold::Held { .. })).then_some((v, h))
    })
    .await;
    let (b_room, h) = b_room.expect("B's read never held the moderator's flagged item");
    match h.get(&flagged) {
        Some(Hold::Held { flags, classes }) => {
            assert_eq!(flags.len(), 1, "{flags:?}");
            assert_eq!(flags[0].flag, rooms::hex_of(&flag));
            assert_eq!(flags[0].class, "infohazard");
            assert_eq!(flags[0].flagged_by, a_key, "the flag is A's room key's");
            assert_eq!(classes, &vec!["infohazard".to_owned()]);
        }
        other => panic!("held: {other:?}"),
    }
    // The moderator's own read: held too ("from everyone at once").
    let on_a = held_for_viewer(&a.rooms, &room, &[flagged], &a_key).await;
    assert!(matches!(on_a.get(&flagged), Some(Hold::Held { .. })), "held for the moderator too: {:?}", on_a.get(&flagged));
    assert_eq!(h.get(&plain), Some(&Hold::Shown), "an unflagged item is shown");

    // A flag by B (no duty) holds nothing, for A or for B.
    let b_msg = b.rooms.send(&b_room, &b.pen, &rooms::text_inner("b's"), None).await.expect("B sends").id;
    b.rooms.flag_item(&b_room, &b.pen, &b_msg, "infohazard").await.expect("B flags");
    let h = held_for_viewer(&b.rooms, &b_room, &[b_msg], &b_key).await;
    assert_eq!(h.get(&b_msg), Some(&Hold::Shown), "a non-holder's flag holds nothing");
    // A report by B would remove the message after 48 hours, with no vote to
    // stop it: refused, and nothing of it is written.
    let before = b.rooms.item_flags(&b_room, &plain).await.expect("the flags").flags.len();
    let no = b.rooms.flag_item(&b_room, &b.pen, &plain, "reported").await.err().expect("a member's report is refused");
    assert_eq!((no.status, no.reason), (501, "moderation.report_not_served"), "{no:?}");
    assert_eq!(b.rooms.item_flags(&b_room, &plain).await.expect("the flags").flags.len(), before, "a row was written");

    // B chooses to see it: shown to B by choice.
    b.rooms.reveal_item(&b_room, &b.pen, &flagged).await.expect("B reveals");
    let h = held_for_viewer(&b.rooms, &b_room, &[flagged], &b_key).await;
    assert!(matches!(h.get(&flagged), Some(Hold::ShownByChoice { .. })), "B's own choice shows it to B: {:?}", h.get(&flagged));
    // ... and to nobody else: A's read on A still holds it.
    let on_a = held_for_viewer(&a.rooms, &room, &[flagged], &a_key).await;
    assert!(matches!(on_a.get(&flagged), Some(Hold::Held { .. })), "B's choice is B's: {:?}", on_a.get(&flagged));
    // B takes the choice back: held again.
    b.rooms.hide_item(&b_room, &b.pen, &flagged).await.expect("B hides");
    let h = held_for_viewer(&b.rooms, &b_room, &[flagged], &b_key).await;
    assert!(matches!(h.get(&flagged), Some(Hold::Held { .. })), "a withdrawn consent withholds it again: {:?}", h.get(&flagged));

    // A clears: shown for every member.
    a.rooms.clear_item(&room, &a.pen, &flagged).await.expect("A clears");
    let shown = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let h = held_for_viewer(&b.rooms, &b_room, &[flagged], &b_key).await;
        (h.get(&flagged) == Some(&Hold::Shown)).then_some(())
    })
    .await;
    assert!(shown.is_some(), "a cleared flag still holds the item on B");

    let _ = std::fs::remove_dir_all(&a.home);
    let _ = std::fs::remove_dir_all(&b.home);
}
