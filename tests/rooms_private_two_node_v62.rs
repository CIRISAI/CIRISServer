//! 0.6 rev 6: a PRIVATE room across two nodes on loopback, in process.
//!
//! Node A and node B each run edge 47's mesh (B bootstraps to A), each is
//! claimed by its own person. A founds a private room (its founder is a room
//! key of A's person), invites B's person by a sealed envelope (to B's
//! identity thumbprint, sealed to B's room-binding key) that carries A's
//! `membership:proposal:v1` row; B accepts by signing a
//! `membership:acceptance:v1` row naming that proposal under the room key B
//! joins with, and returns it in the sealed answer with that key's record and
//! B's owner binding at the room's scope ("the envelope is transport; the
//! acceptance is a row"); A puts the rows through its door, seats B by a
//! counted widening citing the acceptance, and grants its current epoch key.
//! A sends a text; B reads it through GET /v1/chat/<room>/messages.
//! A removes B; A's next message is under a NEW epoch that B cannot open.
//!
//! Each step that waits on the other node is bounded; a step that does not
//! arrive fails naming the persist or edge read it waits on (the gaps are
//! listed in FSD/SERVER_0_6_REV6_ROOMS_CHAT.md).
//!
//! `timeout 1500 cargo test --test rooms_private_two_node_v62 -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};

use ciris_persist::federation::FederationDirectory as _;
use serde_json::{json, Value};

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

fn body_of<'a>(t: &'a Value, text: &str) -> Option<&'a Value> {
    t["messages"]
        .as_array()?
        .iter()
        .find(|m| m["body"].as_str() == Some(text))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_room_across_two_nodes() {
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a_listen.port() {
        pb = free_port();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("a", 0x51, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("b", 0x52, Some((b_listen, vec![a_listen]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!(
                "claim of node {}: no owner, so the owner-gated room routes cannot be reached. \
                 PERSIST gap G0 (Engine::submit_owner_binding answers VoiceOutcome::Waiting with \
                 an empty reason for the held ownership row): {e}",
                n.name
            );
        }
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());

    // 0. The link: each side attributes the other.
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "step 0: no attributed link between A and B within 120 s");
    println!("step 0: A and B are linked");

    // 1. A founds a private room.
    let (st, room) = a.post("/v1/communities", json!({"name": "two of us", "private": true})).await;
    assert_eq!(st.as_u16(), 201, "step 1 found: {room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    let a_voice = room["my_key_id"].as_str().unwrap().to_owned();
    assert_ne!(a_voice, a.person, "a private room seats a room key, not the person");
    println!("step 1: A founded {id} (A's voice {a_voice})");

    // 2. A invites B's person: a sealed envelope.
    let (st, k) = b.get("/v1/self/device-rows").await;
    assert_eq!(st.as_u16(), 200, "{k}");
    let (st, inv) = a
        .post(
            &format!("/v1/communities/{id}/invites"),
            json!({"key_id": b.person, "introduction": k["rows_hex"]}),
        )
        .await;
    assert_eq!(st.as_u16(), 202, "step 2 invite: {inv}");
    let got = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"]
            .as_array()
            .and_then(|l| l.iter().find(|i| i["group_id"] == json!(id)).cloned())
    })
    .await;
    assert!(
        got.is_some(),
        "step 2: B's inbox never held the invitation (edge mailbox: envelope outcome on A = {:?})",
        a.inbox.outcome(&hex_id(inv["proposal_id"].as_str().unwrap()))
    );
    println!("step 2: B holds the invitation");

    // 3. B accepts: a sealed answer back to A's voice.
    let (st, acc) = b.post(&format!("/v1/self/invites/{id}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "step 3 accept: {acc}");
    let seated = rooms_support::until(90, || async {
        // Kernel 0.6: B's room key accepts A's proposal of it, a second mail
        // round B's inbox route reads.
        let _ = b.get("/v1/self/invites").await;
        let (_, v) = a.get(&format!("/v1/communities/{id}")).await;
        (v["member_count"].as_u64() == Some(2)).then_some(v)
    })
    .await;
    let (_, a_view) = a.get(&format!("/v1/communities/{id}")).await;
    assert!(
        seated.is_some(),
        "step 3: A's roster never seated B's room key (persist seats::group_view roster after the \
         counted widening): {a_view}"
    );
    let b_voice = seated.unwrap()["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["key_id"].as_str().unwrap().to_owned())
        .find(|k| *k != a_voice)
        .unwrap();
    println!("step 3: A seated B's voice {b_voice}");

    // 4. A sends; B reads it.
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "hello B"})).await;
    assert_eq!(st.as_u16(), 200, "step 4 send: {s}");
    assert_eq!(s["fully_readable"], json!(true), "B's room key is wrapped to: {s}");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    let e1 = t["epoch"].as_u64().expect("A's epoch");
    let read = rooms_support::until(120, || async {
        let (st, t) = b.get(&format!("/v1/chat/{id}/messages")).await;
        (st.as_u16() == 200 && body_of(&t, "hello B").is_some()).then_some(t)
    })
    .await;
    let (bst, bt) = b.get(&format!("/v1/chat/{id}/messages")).await;
    assert!(
        read.is_some(),
        "step 4: B never read A's message through GET /v1/chat/<room>/messages ({bst}: {bt}); \
         B holds {} of A's room rows",
        held_room_rows(&b, &id).await
    );
    println!("step 4: B read A's message under epoch {e1}");

    // 5. A removes B. Kernel 0.6 counts a community's removal over the
    // members less the key removed, with at least two voices besides it
    // (seat.rs `removal_floor_met`, COMMUNITY_FLOOR): in a two-member room A
    // alone can never remove B. The route says the change waits (409
    // community.quorum_pending), closes no epoch, and B still reads A.
    let (st, rm) = a.delete(&format!("/v1/communities/{id}/members/{b_voice}")).await;
    assert_eq!(st.as_u16(), 409, "step 5 remove: a lone removal in a two-member majority room waits: {rm}");
    assert!(rm.to_string().contains("community.quorum_pending"), "step 5 remove: {rm}");
    let pend = pending(&a, &id).await;
    assert!(
        pend.contains("leaf: \"removal\"") && pend.contains(&a_voice) && !pend.contains(&b_voice[b_voice.len() - 20..]),
        "step 5: persist pending_of on A names the removal with A's voice alone: {pend}"
    );
    let (_, v) = a.get(&format!("/v1/communities/{id}")).await;
    assert_eq!(v["member_count"].as_u64(), Some(2), "step 5: B stays on A's roster: {v}");
    let (st, s2) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "still two"})).await;
    assert_eq!(st.as_u16(), 200, "step 5 send: {s2}");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    assert_eq!(t["epoch"].as_u64(), Some(e1), "step 5: no epoch closed on a pending removal");
    let read = rooms_support::until(120, || async {
        let (st, t) = b.get(&format!("/v1/chat/{id}/messages")).await;
        (st.as_u16() == 200 && body_of(&t, "still two").is_some()).then_some(())
    })
    .await;
    assert!(read.is_some(), "step 5: B, still seated, reads A's next message");
    println!("step 5: A's lone removal of B waits ({pend}); B still reads A under epoch {e1}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

fn hex_id(s: &str) -> [u8; 16] {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).unwrap_or([0; 16])
}

/// How many statements of the room (any family) node `n` holds.
async fn held_room_rows(n: &rooms_support::Node, room: &str) -> String {
    let dir = n.engine.federation_directory();
    let mut out = Vec::new();
    for dim in ["chat:message:v1", "key_grant:epoch:v1", "membership:widening:v1"] {
        let Some(fam) = ciris_persist::federation::edition2::emit::family_of_dimension(dim) else {
            continue;
        };
        let ids = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &fam)
            .await
            .unwrap_or_default();
        let mut c = 0;
        for id in ids {
            if let Ok(v) = dir.edition2_voices(&id).await {
                if let Some(st) = v.first() {
                    if let Ok(r) = ciris_persist::ask::rows::decode_statement(st) {
                        let p = &r.payload;
                        let g = p
                            .get_text("community_id")
                            .or_else(|| p.get_text("group"))
                            .and_then(|x| x.as_text());
                        if g == Some(room) {
                            c += 1;
                        }
                    }
                }
            }
        }
        out.push(format!("{dim}: {c}"));
    }
    out.join(", ")
}

/// The same flow below the HTTP owner gate (`ciris_server::rooms` with each
/// person's own pen), so the rooms port is tested apart from the ownership
/// gap (G0).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_room_across_two_nodes_below_the_owner_gate() {
    use ciris_server::rooms;
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a_listen.port() {
        pb = free_port();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("la", 0x61, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("lb", 0x62, Some((b_listen, vec![a_listen]))).await;
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "step 0: no attributed link between A and B within 120 s");
    println!("step 0: linked");

    let room = a.rooms.found(&a.pen, "two of us", true).await.expect("step 1: found");
    assert!(room.private);
    let a_voice = a.rooms.speaker(&room, a.pen.iss()).await.unwrap().unwrap();
    assert_eq!(room.roster, vec![a_voice.clone()], "the roster seats A's room key");
    println!("step 1: founded {} (voice {a_voice})", room.group);

    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows (its device occurrence carries the room-binding key)");
    let env = a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("step 2: invite");
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(
        got.is_some(),
        "step 2: B never held the invitation; A's envelope outcome: {:?}",
        a.inbox.outcome(&hex_id(&env))
    );
    println!("step 2: B holds the invitation");

    let ans = b.rooms.answer(&b.pen, &room.group, true).await.expect("step 3: accept");
    let seated = rooms_support::until(90, || async {
        // Kernel 0.6: a private room seats B's room key through B's
        // acceptance of A's proposal OF that key, a second mail round.
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    let now = a.rooms.view(&room.group).await;
    let seated = seated.unwrap_or_else(|| {
        panic!(
            "step 3: A's roster never seated B's room key (persist seats::group_view after the \
             counted widening); A's view now: {now:?}; B's answer outcome on B: {:?}; A's notes: {:?}; \
             A holds {}; persist pending_of: {:?}",
            b.inbox.outcome(&hex_id(&ans)),
            a.rooms.notes(),
            futures_block(held_room_rows(&a, &room.group)),
            futures_block(pending(&a, &room.group))
        )
    });
    let b_voice = seated.roster.iter().find(|k| **k != a_voice).unwrap().clone();
    // The key seated is the room key B accepted with, and the widening that
    // seated it cites B's acceptance row (nothing stands in for it).
    let b_view = b.rooms.view(&room.group).await.ok().flatten().expect("B holds the founding");
    let b_key = b.rooms.speaker(&b_view, b.pen.iss()).await.unwrap().expect("B's room key");
    assert_eq!(b_voice, b_key, "A's roster seats the room key B signed its acceptance with");
    let notes = a.rooms.notes();
    assert!(
        notes.iter().any(|n| n.contains("cites acceptance") && n.contains(&b_key)),
        "the widening cites B's acceptance: {notes:?}"
    );
    println!("step 3: A seated B's voice {b_voice} through B's acceptance row");
    println!("step 3 notes, A: {:?}", a.rooms.notes());
    println!("step 3 notes, B: {:?}", b.rooms.notes());

    let sent = a.rooms.send(&seated, &a.pen, &rooms::text_inner("hello B"), None).await.expect("step 4: send");
    assert!(sent.excluded.is_empty(), "B's key is wrapped to: {:?}", sent.excluded);
    let e1 = a.rooms.current_epoch(&seated, a.pen.iss()).await.unwrap().expect("A's epoch");
    let read = rooms_support::until(120, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        let ms = b.rooms.messages(&v, b.pen.iss()).await.ok()?;
        ms.into_iter().find(|m| m.id == sent.id && text(m).as_deref() == Some("hello B"))
    })
    .await;
    assert!(
        read.is_some(),
        "step 4: B never read A's message; B holds {}",
        held_room_rows(&b, &room.group).await
    );
    println!("step 4: B read A's message under epoch {e1}");

    // 5. A's lone removal of B waits (kernel 0.6: a community's removal is
    // counted over the members less the key removed, two voices besides it).
    let rm = a.rooms.remove(&seated, &a.pen, &b_voice).await;
    let e = rm.expect_err("step 5: a lone removal in a two-member majority room cannot conclude");
    assert!(e.to_string().contains("community.quorum_pending"), "step 5: {e}");
    let pend = pending(&a, &room.group).await;
    assert!(
        pend.contains("leaf: \"removal\"") && pend.contains(&a_voice),
        "step 5: persist pending_of on A names the removal with A's voice: {pend}"
    );
    let after = a.rooms.view(&room.group).await.unwrap().unwrap();
    assert!(after.roster.contains(&b_voice), "step 5: B stays on A's roster: {:?}", after.roster);
    let s2 = a.rooms.send(&after, &a.pen, &rooms::text_inner("still two"), None).await.expect("step 5: send");
    let e2 = a.rooms.current_epoch(&after, a.pen.iss()).await.unwrap().expect("A's epoch");
    assert_eq!(e2, e1, "step 5: no epoch closed on a pending removal");
    let read = rooms_support::until(120, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        b.rooms.messages(&v, b.pen.iss()).await.ok()?.into_iter().find(|m| m.id == s2.id && text(m).as_deref() == Some("still two"))
    })
    .await;
    assert!(read.is_some(), "step 5: B, still seated, reads A's next message");
    println!("step 5: A's lone removal of B waits ({pend}); B still reads A under epoch {e1}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

fn text(m: &ciris_server::rooms::Message) -> Option<String> {
    m.inner
        .as_ref()
        .and_then(|v| v.get_text("text"))
        .and_then(|v| v.as_text())
        .map(str::to_owned)
}

fn futures_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

async fn pending(n: &rooms_support::Node, room: &str) -> String {
    let dir = n.engine.federation_directory();
    let Some(g) = ciris_persist::ask::seats::group_id32(room) else {
        return "no group id".into();
    };
    format!("{:?}", ciris_persist::ask::seats::pending_of(dir.as_ref(), &g).await)
}

/// Rev 13 (F1): can the server seat a THIRD member of a `majority` private
/// room, so that a removal with a majority besides the removed member could
/// exist? Kernel 0.6 counts an admission as a strict majority of the members
/// (the key seated no voice): with {A, B} seated, A's lone widening of C is
/// 1 of 2 and waits for B's voice. The server writes a widening with the
/// inviter's voice only and has no verb for a member's further voice on a
/// pending widening (or removal), so C stays pending. This case asserts
/// that, verbatim from persist's `pending_of`; it flips when a further-voice
/// verb lands, and the three-member removal case is written then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_third_member_of_a_majority_room_waits_on_a_second_voice() {
    let listen: Vec<SocketAddr> = {
        let mut ports: Vec<u16> = Vec::new();
        while ports.len() < 3 {
            let p = free_port();
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
        ports.into_iter().map(|p| format!("127.0.0.1:{p}").parse().unwrap()).collect()
    };
    let a = rooms_support::node("ta", 0x65, Some((listen[0], Vec::new()))).await;
    let b = rooms_support::node("tb", 0x66, Some((listen[1], vec![listen[0]]))).await;
    let c = rooms_support::node("tc", 0x67, Some((listen[2], vec![listen[0]]))).await;
    for (x, y) in [(&a, &b), (&a, &c)] {
        let (mx, my) = (x.mesh.clone().unwrap(), y.mesh.clone().unwrap());
        let ok = rooms_support::until(120, || {
            let (mx, my) = (mx.clone(), my.clone());
            let (xk, yk) = (x.node_key.clone(), y.node_key.clone());
            async move { (mx.knows_peer(&yk) && my.knows_peer(&xk)).then_some(()) }
        })
        .await;
        assert!(ok.is_some(), "step 0: {} and {} never linked", x.name, y.name);
    }
    println!("step 0: A-B and A-C linked");
    let room = a.rooms.found(&a.pen, "three of us", true).await.expect("step 1: found");
    let a_voice = a.rooms.speaker(&room, a.pen.iss()).await.unwrap().unwrap();

    // Seat `j` by the two-round private admission; `want` is A's roster size.
    async fn seat(a: &rooms_support::Node, j: &rooms_support::Node, group: &str, want: usize, secs: u64) -> Option<ciris_server::rooms::RoomView> {
        let view = a.rooms.view(group).await.ok()??;
        let intro = j.rooms.device_rows(&j.pen).await.ok()?;
        a.rooms.invite(&view, &a.pen, j.pen.iss(), &intro).await.ok()?;
        rooms_support::until(90, || async {
            j.rooms.read_mail(&j.pen).await.ok()?;
            j.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == group)
        })
        .await?;
        j.rooms.answer(&j.pen, group, true).await.ok()?;
        rooms_support::until(secs, || async {
            let _ = j.rooms.read_mail(&j.pen).await;
            a.rooms.read_mail(&a.pen).await.ok()?;
            let v = a.rooms.view(group).await.ok()??;
            (v.roster.len() == want).then_some(v)
        })
        .await
    }
    let two = seat(&a, &b, &room.group, 2, 90).await;
    assert!(two.is_some(), "step 2: A never seated B; A's notes {:?}", a.rooms.notes());
    println!("step 2: A seats B (roster of two)");
    let three = seat(&a, &c, &room.group, 3, 60).await;
    let pend = pending(&a, &room.group).await;
    let now = a.rooms.view(&room.group).await.unwrap().unwrap();
    println!("WITNESS A's roster after inviting C: {:?}; persist pending_of on A: {pend}", now.roster);
    println!("WITNESS A's notes {:?}", a.rooms.notes());
    assert!(three.is_none(), "step 3: A seated a third member alone; the three-member removal case can be written: {:?}", now.roster);
    assert_eq!(now.roster.len(), 2, "step 3: the roster stays two");
    assert!(
        pend.contains("leaf: \"widening\"") && pend.contains(&a_voice),
        "step 3: persist pending_of names C's widening with A's voice: {pend}"
    );
    println!("step 3: C's widening waits on a second voice ({pend})");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}
