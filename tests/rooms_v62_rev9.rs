//! 0.6 rev 9: the asks persist 62.0.0 folded, end to end across nodes, below
//! the HTTP owner gate (`ciris_server::rooms` with each person's own pen).
//!
//! 1. A private room's chat row reaches the member's node and not a
//!    stranger's (persist `ask::audience::may_receive` over the room's
//!    concluded wrap set; rev 10: in a private room the joiner's node is
//!    placed by its room key's in-room owner binding).
//! 2. An inline file: `file:v1` by persist's `file_row`, its bytes kept by
//!    `Engine::put_file_bytes`, read back with the digest checked, on the
//!    author's node and on the member's node.
//! 3. An invitation declined: persist's `decline_invitation` row, carried to
//!    the inviter and held there.
//! 4. The late joiner: a member seated AFTER a row was written receives it
//!    (edge c84d8469 asks again when an identity or membership row lands),
//!    public and private.
//!
//! Every invitation is sealed to the invitee's DEVICE occurrence
//! (`room_binding_xwing_pubkey` on an `identity:occurrence` of the person),
//! introduced by the invitee's signed rows (`RoomsHost::device_rows`).

mod rooms_support;

use std::net::SocketAddr;

use ciris_server::rooms::{self, RoomView};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn addrs(n: usize) -> Vec<SocketAddr> {
    let mut ports: Vec<u16> = Vec::new();
    while ports.len() < n {
        let p = free_port();
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
        .into_iter()
        .map(|p| format!("127.0.0.1:{p}").parse().unwrap())
        .collect()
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

fn text(m: &rooms::Message) -> Option<String> {
    m.inner
        .as_ref()
        .and_then(|v| v.get_text("text"))
        .and_then(|v| v.as_text())
        .map(str::to_owned)
}

/// How many rows of `dimension` naming `room` node `n` holds.
async fn held_in(n: &rooms_support::Node, room: &str, dimension: &str) -> usize {
    let dir = n.engine.federation_directory();
    let Some(fam) = ciris_persist::federation::edition2::emit::family_of_dimension(dimension) else {
        return 0;
    };
    let ids = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &fam)
        .await
        .unwrap_or_default();
    let mut c = 0;
    for id in ids {
        if let Ok(v) = dir.edition2_voices(&id).await {
            if let Some(Ok(r)) = v.first().map(|st| ciris_persist::ask::rows::decode_statement(st)) {
                let p = &r.payload;
                let g = p
                    .get_text("community_id")
                    .or_else(|| p.get_text("group"))
                    .and_then(|x| x.as_text());
                let dim = p
                    .get_text(ciris_persist::federation::envelope::paths::DIMENSION)
                    .and_then(|x| x.as_text());
                if g == Some(room) && dim.is_none_or(|d| d == dimension) {
                    c += 1;
                }
            }
        }
    }
    c
}

/// A founds a private room; B is invited (sealed to B's device occurrence,
/// introduced by B's signed rows), accepts, and is seated on A's roster.
async fn seat_b(a: &rooms_support::Node, b: &rooms_support::Node, name: &str, private: bool) -> RoomView {
    let room = a.rooms.found(&a.pen, name, private).await.expect("found");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    if let Err(r) = a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await {
        panic!("invite: {r:?}; B's notes: {:?}; A's notes: {:?}", b.rooms.notes(), a.rooms.notes());
    }
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "B never held the invitation; A's notes: {:?}", a.rooms.notes());
    b.rooms.answer(&b.pen, &room.group, true).await.expect("accept");
    let seated = rooms_support::until(90, || async {
        // Kernel 0.6: a private room seats B's room key through B's
        // acceptance of A's proposal OF that key, a second mail round.
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    seated.unwrap_or_else(|| panic!("A never seated B; A's notes: {:?}", a.rooms.notes()))
}

/// (1) + (2), PRIVATE room: a chat row and an inline file reach the member
/// node; neither reaches a linked stranger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_room_chat_and_file_reach_the_member_not_a_stranger() {
    chat_and_file_reach_the_member_not_a_stranger(true, [0x91, 0x92, 0x93]).await;
}

/// (1) + (2), PUBLIC room (the roster names persons): the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_room_chat_and_file_reach_the_member_not_a_stranger() {
    chat_and_file_reach_the_member_not_a_stranger(false, [0x81, 0x82, 0x83]).await;
}

async fn chat_and_file_reach_the_member_not_a_stranger(private: bool, seeds: [u8; 3]) {
    let ad = addrs(3);
    let tag = |n: &'static str, p: &'static str| if private { n } else { p };
    let a = rooms_support::node(tag("r9a", "r9pa"), seeds[0], Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node(tag("r9b", "r9pb"), seeds[1], Some((ad[1], vec![ad[0]]))).await;
    let c = rooms_support::node(tag("r9c", "r9pc"), seeds[2], Some((ad[2], vec![ad[0]]))).await;
    assert!(linked(&a, &b).await, "step 0: A and B never linked");
    assert!(linked(&a, &c).await, "step 0: A and C never linked");
    println!("step 0: A-B and A-C linked");

    let room = seat_b(&a, &b, "rev9 chat", private).await;
    println!("step 1: B seated in {}", room.group);

    // Chat: written after B is seated.
    let sent = a
        .rooms
        .send(&room, &a.pen, &rooms::text_inner("hello member"), None)
        .await
        .expect("step 2: send");
    let read = rooms_support::until(120, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        let ms = b.rooms.messages(&v, b.pen.iss()).await.ok()?;
        ms.into_iter()
            .find(|m| m.id == sent.id && text(m).as_deref() == Some("hello member"))
    })
    .await;
    if read.is_none() {
        // Whose layer: persist's audience answer on A for B's node.
        let dir = a.engine.federation_directory();
        let ask = ciris_persist::ask::audience::may_receive(dir.as_ref(), &sent.id, &b.node_key).await;
        let ask_c = ciris_persist::ask::audience::may_receive(dir.as_ref(), &sent.id, &c.node_key).await;
        let wrap = ciris_persist::ask::seats::wrap_set(
            dir.as_ref(),
            &ciris_persist::ask::seats::group_id32(&room.group).unwrap(),
        )
        .await;
        panic!(
            "step 2: the member node B never read A's chat row; B holds chat {} grants {}; on A, \
             may_receive(chat row, B's node) = {ask:?}; (C's node) = {ask_c:?}; wrap_set = {wrap:?}; \
             B's person {}",
            held_in(&b, &room.group, "chat:message:v1").await,
            held_in(&b, &room.group, "key_grant:epoch:v1").await,
            b.pen.iss()
        );
    }
    println!("step 2: B read the chat row");
    // The stranger: linked to A the whole time, never a member.
    let c_chat = held_in(&c, &room.group, "chat:message:v1").await;
    let c_ask = ciris_persist::ask::audience::may_receive(
        a.engine.federation_directory().as_ref(),
        &sent.id,
        &c.node_key,
    )
    .await;
    if private {
        assert_eq!(c_chat, 0, "step 3: the stranger C holds {c_chat} chat row(s) of the private room");
        assert!(
            !matches!(c_ask, Ok(ciris_persist::ask::audience::MayReceive::Yes)),
            "step 3: persist places the private row for the stranger: {c_ask:?}"
        );
    }
    println!("step 3: the stranger C holds {c_chat} chat row(s); may_receive(C) on A = {c_ask:?}");

    // Inline file: put on A, read back on A with the digest checked.
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 7 % 251) as u8).collect();
    let row = a
        .rooms
        .put_file(&room, &a.pen, "note.bin", "application/octet-stream", &data)
        .await
        .expect("step 4: put_file");
    let back = a.rooms.file_bytes(&room, &row).await.expect("step 4: file_bytes on A");
    assert_eq!(back, data, "step 4: A reads its own file's bytes back");
    println!("step 4: A put and read back a {}-byte inline file", data.len());
    // A file past the inline ceiling is refused by its flat token.
    let big = vec![1u8; rooms::MAX_INLINE_BLOB_BYTES + 1];
    let r = a
        .rooms
        .put_file(&room, &a.pen, "big.bin", "application/octet-stream", &big)
        .await
        .expect_err("a chunked file is refused");
    assert_eq!(r.reason, "files_chunked_not_served", "{r:?}");

    // The member node: the row arrives by room delivery; the bytes come over
    // edge's Blobs plane (edge 054c428d serves inline files from persist's
    // `ask::blobs`), sealed; B opens them under the room key, as a client.
    let b_row = rooms_support::until(90, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        b.rooms
            .messages(&v, b.pen.iss())
            .await
            .ok()?
            .into_iter()
            .find(|m| m.id == row)
    })
    .await;
    assert!(b_row.is_some(), "step 5: the member node B never held the file:v1 row");
    println!("step 5: B holds the file:v1 row");
    let b_view = b.rooms.view(&room.group).await.unwrap().unwrap();
    let got = rooms_support::until(90, || async { b.rooms.file_bytes(&b_view, &row).await.ok() }).await;
    if got.as_ref() != Some(&data) {
        let last = b.rooms.file_bytes(&b_view, &row).await;
        // Whose layer: persist's serve answer on A, and the pull's end on B.
        let a_backend = a.engine.sqlite_backend().unwrap().clone();
        let fr = ciris_persist::ask::blobs::file_row_of(a_backend.as_ref(), &row).await;
        let sha = match fr.as_ref().ok().and_then(|f| f.as_ref()).map(|f| f.address.clone()) {
            Some(ciris_persist::ask::blobs::FileAddress::Digest(d)) => Some(d),
            _ => None,
        };
        let serve = match sha {
            Some(sha) => Some(
                ciris_persist::ask::blobs::may_serve(a_backend.as_ref(), &b.node_key, &row, &sha).await,
            ),
            None => None,
        };
        let b_blobs = {
            let m = b.mesh.clone().unwrap();
            let g = m.handle().await;
            g.as_ref().and_then(|h| h.blobs()).expect("B's Files plane")
        };
        let pull = b_blobs.pull(ciris_edge::store_port::RowId(row.0), None).await;
        let end = match pull {
            Ok(p) => format!("{:?}", tokio::time::timeout(std::time::Duration::from_secs(30), p.done()).await),
            Err(e) => format!("pull did not start: {e}"),
        };
        panic!(
            "step 6: the member node B could not read the file's bytes: {last:?}; on A, \
             file_row_of = {fr:?}, may_serve(B's node) = {serve:?}; B's pull ended: {end}"
        );
    }
    println!("step 6: B pulled the sealed blob, digest checked, and opened it");

    // The stranger: never holds the row, and a pull of the blob is refused.
    let c_file = held_in(&c, &room.group, "file:v1").await;
    if private {
        assert_eq!(c_file, 0, "step 7: the stranger C holds {c_file} file row(s) of the private room");
    }
    let c_blobs = {
        let m = c.mesh.clone().unwrap();
        let g = m.handle().await;
        g.as_ref().and_then(|h| h.blobs()).expect("C's Files plane")
    };
    let c_pull = c_blobs
        .pull(ciris_edge::store_port::RowId(row.0), None)
        .await
        .expect("C may ask");
    let c_end = tokio::time::timeout(std::time::Duration::from_secs(20), c_pull.done()).await;
    let c_sha: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&data).into();
    let c_backend = c.engine.sqlite_backend().unwrap().clone();
    let c_has = ciris_persist::ask::blobs::has(c_backend.as_ref(), &[c_sha]).await.unwrap();
    if private {
        assert!(
            !matches!(c_end, Ok(ciris_edge::mesh::wire::blob::PullEnd::Complete { .. })),
            "step 7: the stranger C completed a pull of the private file: {c_end:?}"
        );
    }
    println!("step 7: the stranger C holds no file row and its pull did not complete ({c_end:?}; held {c_has:?})");

    // Withdrawn: the bytes are cut at the next ask.
    a.rooms.retract(&room, &a.pen, &row, false).await.expect("step 8: withdraw the file");
    let cut = a.rooms.file_bytes(&room, &row).await.expect_err("step 8: a withdrawn file's bytes are cut on A");
    assert_eq!(cut.reason, "files.bytes_not_held", "{cut:?}");
    println!("step 8: A's bytes are cut after the withdraw");
    let _ = (
        std::fs::remove_dir_all(&a.home),
        std::fs::remove_dir_all(&b.home),
        std::fs::remove_dir_all(&c.home),
    );
}

/// (3) An invitation declined by a `membership:decline:v1` row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_is_declined_by_a_row() {
    let ad = addrs(2);
    let a = rooms_support::node("r9da", 0x94, Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node("r9db", 0x95, Some((ad[1], vec![ad[0]]))).await;
    assert!(linked(&a, &b).await, "step 0: A and B never linked");
    let room = a.rooms.found(&a.pen, "rev9 decline", true).await.expect("found");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("step 1: invite");
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "step 1: B never held the invitation");
    b.rooms.answer(&b.pen, &room.group, false).await.expect("step 2: decline");
    assert!(
        b.rooms.invitations().await.unwrap().iter().all(|i| i.room != room.group),
        "step 2: the declined invitation is dropped on B"
    );
    assert_eq!(held_in(&b, &room.group, "membership:decline:v1").await, 1, "step 2: B holds its decline row");
    let held = rooms_support::until(90, || async {
        a.rooms.read_mail(&a.pen).await.ok()?;
        a.rooms.notes().into_iter().find(|n| n.starts_with("decline ") && n.contains("held for room"))
    })
    .await;
    assert!(held.is_some(), "step 3: A never held B's decline; A's notes: {:?}", a.rooms.notes());
    assert_eq!(held_in(&a, &room.group, "membership:decline:v1").await, 1, "step 3: A holds B's decline row");
    let v = a.rooms.view(&room.group).await.unwrap().unwrap();
    assert_eq!(v.roster.len(), 1, "step 3: a decline seats nobody");
    println!("step 3: {}", held.unwrap());
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// (4) The late joiner, PUBLIC room: a member seated after a row was written
/// receives it (edge c84d8469 / b438479b asks `may_receive` again when an
/// identity or membership row lands; the server wakes edge after each write).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_joiner_reads_an_earlier_row_public() {
    late_joiner(false, [0x86, 0x87]).await;
}

/// (4) The late joiner, PRIVATE room: as above, the joiner's node placed by
/// its room key's in-room owner binding (persist 1829f8bd).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_joiner_reads_an_earlier_row_private() {
    late_joiner(true, [0x96, 0x97]).await;
}

async fn late_joiner(private: bool, seeds: [u8; 2]) {
    let ad = addrs(2);
    let a = rooms_support::node(if private { "r9la" } else { "r9lpa" }, seeds[0], Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node(if private { "r9lb" } else { "r9lpb" }, seeds[1], Some((ad[1], vec![ad[0]]))).await;
    assert!(linked(&a, &b).await, "step 0: A and B never linked");
    let room = a.rooms.found(&a.pen, "rev9 late", private).await.expect("found");
    let early = a
        .rooms
        .send(&room, &a.pen, &rooms::text_inner("before you came"), None)
        .await
        .expect("send before B is seated");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "B never held the invitation");
    b.rooms.answer(&b.pen, &room.group, true).await.expect("accept");
    let seated = rooms_support::until(90, || async {
        // Kernel 0.6: a private room seats B's room key through B's
        // acceptance of A's proposal OF that key, a second mail round.
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    assert!(seated.is_some(), "A never seated B");
    let read = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let _ = b.rooms.read_mail(&b.pen).await;
        let v = b.rooms.view(&room.group).await.ok()??;
        b.rooms
            .messages(&v, b.pen.iss())
            .await
            .ok()?
            .into_iter()
            .find(|m| m.id == early.id)
    })
    .await;
    let ask = ciris_persist::ask::audience::may_receive(
        a.engine.federation_directory().as_ref(),
        &early.id,
        &b.node_key,
    )
    .await;
    let reask: Vec<(String, u64)> = a
        .mesh
        .as_ref()
        .unwrap()
        .metrics_totals()
        .into_iter()
        .filter(|(k, _)| k.starts_with("mesh_advertise_reask"))
        .collect();
    println!(
        "WITNESS late joiner ({}): may_receive on A (early row, B's node) = {ask:?}; A's reask counters {reask:?}",
        if private { "private" } else { "public" }
    );
    assert!(
        read.is_some(),
        "late joiner ({}): B, seated after the row was written, never received it; B holds chat {}; \
         may_receive on A = {ask:?}; A's reask counters {reask:?}",
        if private { "private" } else { "public" },
        held_in(&b, &room.group, "chat:message:v1").await
    );
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// CC 3.3.6.1: the person's device occurrence on this node carries its
/// room-binding key and reads live (`seats::devices_of`) on its own node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_device_occurrence_is_live_on_its_own_node() {
    let a = rooms_support::node("r9dev", 0x98, None).await;
    let rows = a.rooms.device_rows(&a.pen).await.expect("device rows");
    let dir = a.engine.federation_directory();
    let devs = ciris_persist::ask::seats::devices_of(dir.as_ref(), &a.pen.iss().to_owned(), false, ciris_persist::ask::seats::Reader::Everyone).await;
    println!("{} device rows; devices_of: {devs:?}", rows.len());
    let hist = ciris_persist::ask::seats::devices_of(dir.as_ref(), &a.pen.iss().to_owned(), true, ciris_persist::ask::seats::Reader::Everyone).await;
    println!("devices_of(history): {hist:?}");
    let pk = ciris_persist::ask::seats::person_keys(dir.as_ref(), &a.pen.iss().to_owned()).await;
    println!("person_keys: {pk:?}");
    for st in &rows {
        if let Some(id) = ciris_persist::federation::edition2::names::RowId::of_statement(st) {
            let fam = ciris_persist::federation::edition2::emit::family_of_statement(st).map(|(f, t)| format!("{f}/{t}"));
            let oc = ciris_persist::ask::seats::occurrence_concluded(dir.as_ref(), &id).await;
            let rc = ciris_persist::ask::seats::row_concluded(dir.as_ref(), &id).await;
            let st_ = ciris_persist::federation::edition2::verdict::row_state(dir.as_ref(), &id).await;
            println!("row {} {fam:?}: row_concluded {rc:?} occurrence_concluded {oc:?} row_state {st_:?}", hex::encode(id.0));
        }
    }
    let devs = devs.unwrap_or_else(|e| panic!("devices_of: {e}; notes: {:?}", a.rooms.notes()));
    assert!(
        devs.iter().any(|d| d.room_binding_xwing_pubkey.as_ref().is_some_and(|k| k.len() == 1216)),
        "a live device carries a 1216-byte room_binding_xwing_pubkey: {devs:?}; notes: {:?}",
        a.rooms.notes()
    );
    let _ = std::fs::remove_dir_all(&a.home);
}
