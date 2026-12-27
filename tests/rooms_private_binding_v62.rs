//! 0.6 rev 10: a private room across nodes, the joiner's node seated by the
//! IN-ROOM OWNER BINDING (CC 3.1.3.2 via the kernel; persist 1829f8bd's
//! `may_receive`: a node receives a private room's rows when its key is in the
//! wrap set or a room key in the wrap set owns it in-room).
//!
//! A founds a private room (A's room key owns A's node in-room) and writes a
//! row BEFORE B is invited; B accepts (B's room key owns B's node in-room,
//! carried in the answer with the binding's claim); A seats B's room key; the
//! binding flows run both ways (claim -> challenge -> confirmation); then:
//!
//! 1. B receives the chat rows, the one written before B was seated and one
//!    after;
//! 2. B pulls a private file and opens it under the room key;
//! 3. a linked stranger C gets nothing (no chat row, no file row, its pull
//!    does not complete);
//! 4. a call between A and B gets media through the binding (each side
//!    resolves the other's node only through the binding it opened).
//!
//! Every private-room answer of persist (`may_receive`, `may_serve`) is printed
//! verbatim on a `WITNESS` line.
//!
//! `timeout 1500 cargo test --test rooms_private_binding_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ciris_server::rooms::{self, RoomView};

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

fn text(m: &rooms::Message) -> Option<String> {
    m.inner
        .as_ref()
        .and_then(|v| v.get_text("text"))
        .and_then(|v| v.as_text())
        .map(str::to_owned)
}

fn counters(n: &rooms_support::Node) -> Vec<(String, u64)> {
    n.mesh
        .as_ref()
        .unwrap()
        .metrics_totals()
        .into_iter()
        .filter(|(k, _)| k.starts_with("mesh_advertise_reask"))
        .collect()
}

fn media_counters(n: &rooms_support::Node) -> Vec<(String, u64)> {
    n.mesh
        .as_ref()
        .unwrap()
        .metrics_totals()
        .into_iter()
        .filter(|(k, _)| k.starts_with("mesh_media") || k.starts_with("call_") || k.contains("unsolicited"))
        .collect()
}

async fn may_receive(on: &rooms_support::Node, row: &ciris_persist::federation::edition2::names::RowId, peer: &str) -> String {
    let dir = on.engine.federation_directory();
    format!("{:?}", ciris_persist::ask::audience::may_receive(dir.as_ref(), row, &peer.to_owned()).await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_room_seats_the_joiners_node_by_the_in_room_owner_binding() {
    let ad = addrs(3);
    let a = rooms_support::node("r10a", 0xa1, Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node("r10b", 0xa2, Some((ad[1], vec![ad[0]]))).await;
    let c = rooms_support::node("r10c", 0xa3, Some((ad[2], vec![ad[0]]))).await;
    assert!(linked(&a, &b).await, "step 0: A and B never linked");
    assert!(linked(&a, &c).await, "step 0: A and C never linked");
    println!("step 0: A-B and A-C linked");

    // 1. A founds; a row before B is invited.
    let room = a.rooms.found(&a.pen, "rev10 private", true).await.expect("step 1: found");
    let early = a
        .rooms
        .send(&room, &a.pen, &rooms::text_inner("before you came"), None)
        .await
        .expect("step 1: send before B is seated");
    println!("step 1: room {}; early row {}; A's notes {:?}", room.group, rooms::hex_of(&early.id), a.rooms.notes());

    // 2. B invited, accepts, seated on A.
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("step 2: invite");
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "step 2: B never held the invitation");
    b.rooms.answer(&b.pen, &room.group, true).await.expect("step 2: accept");
    let seated: Option<RoomView> = rooms_support::until(90, || async {
        // Kernel 0.6: a private room seats B's room key through B's
        // acceptance of A's proposal OF that key, a second mail round.
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    let seated = seated.unwrap_or_else(|| panic!("step 2: A never seated B; A's notes {:?}", a.rooms.notes()));
    let a_voice = a.rooms.speaker(&seated, a.pen.iss()).await.unwrap().expect("A's voice");
    let b_voice = seated.roster.iter().find(|k| **k != a_voice).cloned().expect("B's voice");
    println!("step 2: A seats B; A's voice {a_voice}, B's voice {b_voice}");

    // 3. The binding flows both ways.
    let bound = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let _ = b.rooms.read_mail(&b.pen).await;
        let on_a = a.rooms.node_of_room_key(&room.group, &b_voice).await;
        let on_b = b.rooms.node_of_room_key(&room.group, &a_voice).await;
        (on_a.is_some() && on_b.is_some()).then_some((on_a, on_b))
    })
    .await;
    let bindings_a = a.rooms.bindings().all();
    let bindings_b = b.rooms.bindings().all();
    println!("step 3: A opened {bindings_a:?}; B opened {bindings_b:?}");
    let Some((on_a, on_b)) = bound else {
        let on_a = a.rooms.node_of_room_key(&room.group, &b_voice).await;
        let on_b = b.rooms.node_of_room_key(&room.group, &a_voice).await;
        panic!(
            "step 3: the bindings did not resolve both ways (A->B node {on_a:?}, B->A node {on_b:?}); A's notes {:?}; B's notes {:?}",
            a.rooms.notes(),
            b.rooms.notes()
        );
    };
    assert_eq!(on_a.as_deref(), Some(b.node_key.as_str()), "step 3: B's room key reaches B's node on A");
    assert_eq!(on_b.as_deref(), Some(a.node_key.as_str()), "step 3: A's room key reaches A's node on B");
    println!("step 3: A resolves B's room key to B's node; B resolves A's to A's");

    // 4. Chat, after.
    let late = a
        .rooms
        .send(&room, &a.pen, &rooms::text_inner("after you came"), None)
        .await
        .expect("step 4: send after B is seated");
    println!(
        "WITNESS may_receive on A (early row {}, B's node {}): {}",
        rooms::hex_of(&early.id),
        b.node_key,
        may_receive(&a, &early.id, &b.node_key).await
    );
    println!(
        "WITNESS may_receive on A (late row {}, B's node {}): {}",
        rooms::hex_of(&late.id),
        b.node_key,
        may_receive(&a, &late.id, &b.node_key).await
    );
    println!(
        "WITNESS may_receive on A (late row, stranger C's node {}): {}",
        c.node_key,
        may_receive(&a, &late.id, &c.node_key).await
    );
    let wrap = ciris_persist::ask::seats::wrap_set(
        a.engine.federation_directory().as_ref(),
        &ciris_persist::ask::seats::group_id32(&room.group).unwrap(),
    )
    .await;
    println!("WITNESS wrap_set on A: {wrap:?}");
    let read = rooms_support::until(120, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        let ms = b.rooms.messages(&v, b.pen.iss()).await.ok()?;
        let e = ms.iter().any(|m| m.id == early.id && text(m).as_deref() == Some("before you came"));
        let l = ms.iter().any(|m| m.id == late.id && text(m).as_deref() == Some("after you came"));
        (e && l).then_some(())
    })
    .await;
    println!("step 4: reask counters A {:?} B {:?}", counters(&a), counters(&b));
    if read.is_none() {
        let v = b.rooms.view(&room.group).await;
        let ms = match v.as_ref().ok().and_then(|v| v.as_ref()) {
            Some(v) => b.rooms.messages(v, b.pen.iss()).await.map(|ms| ms.iter().map(|m| (rooms::hex_of(&m.id), text(m))).collect::<Vec<_>>()),
            None => Ok(Vec::new()),
        };
        // Whose layer: what B holds, what B's store waits on, what A answers.
        let widening = a
            .rooms
            .notes()
            .into_iter()
            .find_map(|n| n.strip_prefix("widening ").and_then(|r| r.split_whitespace().next()).map(str::to_owned));
        let mut layer = Vec::new();
        for (what, id) in [("early", Some(early.id)), ("late", Some(late.id)), ("widening", widening.as_deref().and_then(rooms::row_of_hex))] {
            let Some(id) = id else { continue };
            let held = b.engine.federation_directory().edition2_voices(&id).await.map(|v| v.len());
            let lacks = ciris_persist::ask::admit::lacks(b.engine.federation_directory().as_ref(), &id).await;
            let concluded = ciris_persist::ask::seats::row_concluded(b.engine.federation_directory().as_ref(), &id).await;
            layer.push(format!(
                "{what} {}: B holds {held:?} statement(s), B row_concluded {concluded:?}, B lacks {lacks:?}; A may_receive(B) {}",
                rooms::hex_of(&id),
                may_receive(&a, &id, &b.node_key).await
            ));
        }
        let gv = ciris_persist::ask::seats::group_view(
            b.engine.federation_directory().as_ref(),
            &ciris_persist::ask::seats::group_id32(&room.group).unwrap(),
        )
        .await;
        let repl = |n: &rooms_support::Node| -> Vec<(String, u64)> {
            n.mesh
                .as_ref()
                .unwrap()
                .metrics_totals()
                .into_iter()
                .filter(|(k, v)| *v > 0 && ["advert", "apply", "replic", "feed", "want", "offer", "refus", "held", "pending", "may_receive"].iter().any(|w| k.contains(w)))
                .collect()
        };
        println!("WITNESS step 4 counters A {:?}", repl(&a));
        println!("WITNESS step 4 counters B {:?}", repl(&b));
        panic!(
            "step 4: B did not read both chat rows; B's view {v:?}; B's messages {ms:?}; layers {layer:#?}; B's group_view {gv:?}; B's notes {:?}",
            b.rooms.notes()
        );
    }
    println!("step 4: B read the row written before it was seated and the one after");

    // 5. A private file: B pulls and opens it under the room key.
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 13 % 251) as u8).collect();
    let frow = a
        .rooms
        .put_file(&room, &a.pen, "secret.bin", "application/octet-stream", &data)
        .await
        .expect("step 5: put_file");
    let a_backend = a.engine.sqlite_backend().unwrap().clone();
    let fr = ciris_persist::ask::blobs::file_row_of(a_backend.as_ref(), &frow).await;
    let sha = match fr.as_ref().ok().and_then(|f| f.as_ref()).map(|f| f.address.clone()) {
        Some(ciris_persist::ask::blobs::FileAddress::Digest(d)) => d,
        other => panic!("step 5: the file row has no digest address: {other:?}"),
    };
    println!(
        "WITNESS may_serve on A (file row {}, B's node): {:?}",
        rooms::hex_of(&frow),
        ciris_persist::ask::blobs::may_serve(a_backend.as_ref(), &b.node_key, &frow, &sha).await
    );
    println!(
        "WITNESS may_serve on A (file row, stranger C's node): {:?}",
        ciris_persist::ask::blobs::may_serve(a_backend.as_ref(), &c.node_key, &frow, &sha).await
    );
    println!("WITNESS may_receive on A (file row, B's node): {}", may_receive(&a, &frow, &b.node_key).await);
    println!("WITNESS may_receive on A (file row, C's node): {}", may_receive(&a, &frow, &c.node_key).await);
    let b_row = rooms_support::until(90, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        b.rooms.messages(&v, b.pen.iss()).await.ok()?.into_iter().find(|m| m.id == frow)
    })
    .await;
    assert!(b_row.is_some(), "step 5: B never held the file:v1 row");
    let b_view = b.rooms.view(&room.group).await.unwrap().unwrap();
    let mut last = None;
    let got = rooms_support::until(90, || async {
        match b.rooms.file_bytes(&b_view, &frow).await {
            Ok(v) => Some(v),
            Err(e) => {
                println!("step 5: B's read waits: {e}");
                None
            }
        }
    })
    .await;
    if got.as_ref() != Some(&data) {
        last = Some(b.rooms.file_bytes(&b_view, &frow).await);
        println!("WITNESS may_receive on B (file row, A's node): {}", may_receive(&b, &frow, &a.node_key).await);
        let b_backend = b.engine.sqlite_backend().unwrap().clone();
        println!(
            "WITNESS on B: file_row_of {:?}; blob held {:?}",
            ciris_persist::ask::blobs::file_row_of(b_backend.as_ref(), &frow).await,
            ciris_persist::ask::blobs::has(b_backend.as_ref(), &[sha]).await
        );
        println!(
            "WITNESS may_serve on B (file row, A's node): {:?}",
            ciris_persist::ask::blobs::may_serve(b_backend.as_ref(), &a.node_key, &frow, &sha).await
        );
        {
            use ciris_edge::store_port::StorePort as _;
            let port = ciris_edge::store_port::persist::PersistStore::new(std::sync::Arc::clone(&b.engine));
            println!(
                "WITNESS edge port on B may_serve_blob(A's node): {:?}; blob_plan {:?}",
                port.may_serve_blob(
                    &ciris_edge::store_port::PeerRef::new(&a.node_key),
                    &ciris_edge::store_port::RowId(frow.0),
                    &ciris_edge::store_port::BlobId(sha)
                )
                .await,
                port.blob_plan(&ciris_edge::store_port::RowId(frow.0)).await
            );
        }
        let blobc = |n: &rooms_support::Node| -> Vec<(String, u64)> {
            n.mesh.as_ref().unwrap().metrics_totals().into_iter().filter(|(k, _)| k.contains("blob")).collect()
        };
        println!("WITNESS blob counters A {:?}", blobc(&a));
        println!("WITNESS blob counters B {:?}", blobc(&b));
        println!("step 5: B's notes {:?}", b.rooms.notes().into_iter().filter(|n| n.starts_with("file ")).collect::<Vec<_>>());
    }
    // Recorded, not fatal here: steps 6 and 7 still run; the test fails at the end.
    let step5 = if got.as_ref() == Some(&data) {
        println!("step 5: B pulled the sealed blob and opened it under the room key ({} bytes)", data.len());
        None
    } else {
        println!("step 5: FAIL: B could not pull and open the private file: {last:?}");
        Some(format!("step 5: B could not pull and open the private file: {last:?}"))
    };

    // 6. The stranger: nothing.
    let c_held = {
        let dir = c.engine.federation_directory();
        let mut n = 0;
        for id in [&early.id, &late.id, &frow] {
            if dir.edition2_voices(id).await.map(|v| !v.is_empty()).unwrap_or(false) {
                n += 1;
            }
        }
        n
    };
    assert_eq!(c_held, 0, "step 6: the stranger C holds {c_held} of the room's rows");
    let c_blobs = {
        let m = c.mesh.clone().unwrap();
        let g = m.handle().await;
        g.as_ref().and_then(|h| h.blobs()).expect("C's Files plane")
    };
    let c_pull = c_blobs.pull(ciris_edge::store_port::RowId(frow.0), None).await.expect("C may ask");
    let c_end = tokio::time::timeout(Duration::from_secs(20), c_pull.done()).await;
    assert!(
        !matches!(c_end, Ok(ciris_edge::mesh::wire::blob::PullEnd::Complete { .. })),
        "step 6: the stranger C completed a pull of the private file: {c_end:?}"
    );
    println!("step 6: the stranger C holds none of the rows; its pull did not complete ({c_end:?})");

    // 7. A call: media through the binding.
    use ciris_server::call_routes::JoinBody;
    let mut b_ring = b.rooms.calls().ring_events();
    let ca = a.rooms.calls();
    let joined = ca
        .join(&room.group, &a.pen, &JoinBody { video: true, relay: Some(false), alert: Some("ring".into()), shows: None, video_people: None }, Vec::new())
        .await
        .unwrap_or_else(|e| panic!("step 7: A could not open the call: {e}"));
    let ja = ca.current(&room.group).expect("A's call");
    let heard = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match b_ring.recv().await {
                Ok(v) if v["type"] == "call_ringing" => return Some(v),
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| panic!("step 7: B never heard the ring; A's notes {:?}", a.rooms.notes()));
    assert_eq!(heard["call_id"], joined["call_id"]);
    assert_eq!(heard["by"]["node"], a.node_key.as_str(), "step 7: B names A's node only through its binding: {heard}");
    println!("step 7: B hears {heard}");
    let cb = b.rooms.calls();
    let bj = cb
        .join(&room.group, &b.pen, &JoinBody { video: true, relay: Some(false), alert: None, shows: None, video_people: None }, Vec::new())
        .await
        .unwrap_or_else(|e| panic!("step 7: B could not join: {e}"));
    assert_eq!(bj["call_id"], joined["call_id"]);
    let pusher = {
        let ca = Arc::clone(&ca);
        let g = room.group.clone();
        tokio::spawn(async move {
            for i in 0..600u32 {
                let mut payload = vec![0xA5u8; 3000];
                payload[..4].copy_from_slice(&i.to_be_bytes());
                let _ = ca.push_frame(&g, 0x01, (0, 0, 0), payload).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };
    let frame = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(f) = cb.next_frame().await {
                return f;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    pusher.abort();
    let f = frame.unwrap_or_else(|_| {
        panic!(
            "step 7: B received no frame within 60 s; A's links {:?}, B's links {:?}; media/call counters A {:?} B {:?}",
            ja.others_linked(),
            cb.current(&room.group).map(|j| j.others_linked()),
            media_counters(&a),
            media_counters(&b)
        )
    });
    assert_eq!(f.publisher, a.node_key);
    println!("step 7: B received a {}-byte frame from A; A's media links {:?}", f.payload.len(), ja.others_linked());
    let _ = ca.leave_room(&room.group, "left").await;
    let _ = cb.leave_room(&room.group, "left").await;
    let _ = (
        std::fs::remove_dir_all(&a.home),
        std::fs::remove_dir_all(&b.home),
        std::fs::remove_dir_all(&c.home),
    );
    if let Some(f) = step5 {
        panic!("{f}");
    }
}
