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

#[allow(unused_imports)]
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

// ─── Rev 14: a second voice on a pending roster change (three nodes) ────────

/// Three linked nodes (B and C bootstrap to A).
async fn three_nodes(tag: [&'static str; 3], seed: u8) -> [rooms_support::Node; 3] {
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
    let a = rooms_support::node(tag[0], seed, Some((listen[0], Vec::new()))).await;
    let b = rooms_support::node(tag[1], seed + 1, Some((listen[1], vec![listen[0]]))).await;
    let c = rooms_support::node(tag[2], seed + 2, Some((listen[2], vec![listen[0]]))).await;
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
    for n in [&a, &b, &c] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    [a, b, c]
}

/// Seat `j` in A's room by the two-round private admission (below the
/// gate); `want` is A's roster size to wait for.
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

/// What `holder` knows of each row `n`'s seat lane waits on for the room.
async fn lacking(n: &rooms_support::Node, holder: &rooms_support::Node, room: &str) -> String {
    let dir = n.engine.federation_directory();
    let Some(g) = ciris_persist::ask::seats::group_id32(room) else {
        return "no group id".into();
    };
    let Err(ciris_persist::ask::seats::AskError::Waiting { lacks, .. }) =
        ciris_persist::ask::seats::pending_of(dir.as_ref(), &g).await
    else {
        return "not waiting".into();
    };
    let hd = holder.engine.federation_directory();
    let mut out = Vec::new();
    for id in lacks {
        let st = hd.edition2_voices(&id).await.ok().and_then(|v| v.into_iter().next());
        let what = st.as_deref().and_then(|st| ciris_persist::ask::rows::decode_statement(st).ok()).map(|r| {
            format!(
                "{} {} dim={:?} iss={} sub={}",
                r.row_type,
                r.family,
                r.payload.get_text("dimension").and_then(|v| v.as_text()).map(str::to_owned),
                r.iss,
                r.sub
            )
        });
        out.push(format!("{}: {}", hex::encode(id.0), what.unwrap_or_else(|| format!("not held on {} either", holder.name))));
    }
    out.join("; ")
}

/// The member's own room key on its own node.
async fn voice_of(n: &rooms_support::Node, group: &str) -> String {
    let v = n.rooms.view(group).await.unwrap().expect("the room is held");
    n.rooms.speaker(&v, n.pen.iss()).await.unwrap().expect("a room key")
}

/// A pending change of `leaf` naming `member` on `n`, over GET /v1/chat/<room>/pending.
async fn pending_on(n: &rooms_support::Node, room: &str, leaf: &str, member: &str, secs: u64) -> Option<Value> {
    rooms_support::until(secs, || async {
        let (st, v) = n.get(&format!("/v1/chat/{room}/pending")).await;
        if st.as_u16() != 200 {
            return None;
        }
        v["pending"]
            .as_array()?
            .iter()
            .find(|p| p["leaf"] == json!(leaf) && p["member"] == json!(member))
            .cloned()
    })
    .await
}

/// Whether `n`'s roster of the room, as its own seat lane reads it, is `want` long
/// and (when given) holds / lacks a key.
async fn roster_on(n: &rooms_support::Node, room: &str) -> Vec<String> {
    let _ = n.rooms.read_mail(&n.pen).await;
    n.rooms.view(room).await.ok().flatten().map(|v| v.roster).unwrap_or_default()
}

// ─── E1/E2 evidence (carry off: CIRIS_TEST_NO_CARRY=1) ──────────────────────

fn no_carry() -> bool {
    std::env::var("CIRIS_TEST_NO_CARRY").is_ok_and(|v| v == "1")
}

/// The row ids of every `key:record` statement about `key` held on `n`.
async fn record_rows(n: &rooms_support::Node, key: &str) -> Vec<ciris_persist::federation::edition2::names::RowId> {
    let dir = n.engine.federation_directory();
    dir.edition2_statements_about("key:record", key)
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|st| ciris_persist::federation::edition2::names::RowId::of_statement(st))
        .collect()
}

/// What `holder` holds of `id`: "type family dim iss sub", or "not held".
async fn what_row(holder: &rooms_support::Node, id: &ciris_persist::federation::edition2::names::RowId) -> String {
    let hd = holder.engine.federation_directory();
    let st = hd.edition2_voices(id).await.ok().and_then(|v| v.into_iter().next());
    st.as_deref()
        .and_then(|st| ciris_persist::ask::rows::decode_statement(st).ok())
        .map(|r| {
            format!(
                "{} {} dim={:?} iss={} sub={}",
                r.row_type,
                r.family,
                r.payload.get_text("dimension").and_then(|v| v.as_text()).map(str::to_owned),
                r.iss,
                r.sub
            )
        })
        .unwrap_or_else(|| format!("not held on {}", holder.name))
}

async fn may_receive_on(on: &rooms_support::Node, id: &ciris_persist::federation::edition2::names::RowId, peer: &str) -> String {
    format!(
        "{:?}",
        ciris_persist::ask::audience::may_receive(on.engine.federation_directory().as_ref(), id, &peer.to_owned()).await
    )
}

async fn lacks_of(n: &rooms_support::Node, room: &str) -> Vec<ciris_persist::federation::edition2::names::RowId> {
    let dir = n.engine.federation_directory();
    let Some(g) = ciris_persist::ask::seats::group_id32(room) else {
        return Vec::new();
    };
    match ciris_persist::ask::seats::pending_of(dir.as_ref(), &g).await {
        Err(ciris_persist::ask::seats::AskError::Waiting { lacks, .. }) => lacks,
        _ => Vec::new(),
    }
}

/// Edge's counters on `n` with the E1/E2 prefixes, by scope (a peer's node
/// key named A/B/C), non-zero only, and the store adapter's counters.
fn counters_by_scope(n: &rooms_support::Node, names: &[(&str, &str)]) -> Vec<String> {
    const PREFIXES: [&str; 5] = ["mesh_repl_withheld", "mesh_repl_reask", "mesh_repl_rows_sent", "store_port_audience_", "mesh_advertise_"];
    let m = n.mesh.as_ref().unwrap();
    let name = |s: &str| {
        let mut s = s.to_owned();
        for (k, who) in names {
            s = s.replace(k, who);
        }
        s
    };
    let mut out: Vec<String> = m
        .metrics_by_scope()
        .into_iter()
        .filter(|(k, _, v)| *v > 0 && PREFIXES.iter().any(|p| k.starts_with(p)))
        .map(|(k, s, v)| format!("{k} [{}] = {v}", name(&s)))
        .collect();
    let sc = m.store_counters();
    out.push(format!(
        "store_port_audience_waits [node] = {}, store_port_audience_lacks [node] = {}",
        sc.store_port_audience_waits, sc.store_port_audience_lacks
    ));
    out
}

/// Print the E1/E2 witnesses at `when`: (a) A's audience answers for the
/// rows B lacks, to B's node; (b) B's (and A's) answer for B's room-key
/// record, to C's node; (c) edge's counters by link; and what each node
/// holds of those rows.
async fn witness_e1e2(when: &str, a: &rooms_support::Node, b: &rooms_support::Node, c: &rooms_support::Node, room: &str, b_voice: &str, c_voice: &str) {
    let names = [(a.node_key.as_str(), "A"), (b.node_key.as_str(), "B"), (c.node_key.as_str(), "C")];
    println!("WITNESS[{when}] carry {}", if no_carry() { "OFF" } else { "ON" });
    println!("WITNESS[{when}] B's pending_of: {}", pending(b, room).await);
    println!("WITNESS[{when}] C's pending_of: {}", pending(c, room).await);
    // (a) the rows B lacks, and C's key:record as A holds it.
    let mut rows = lacks_of(b, room).await;
    for r in record_rows(a, c_voice).await {
        if !rows.contains(&r) {
            rows.push(r);
        }
    }
    for id in &rows {
        println!(
            "WITNESS[{when}] (a) row {} ({}): on A may_receive(row, B's node) = {}; B holds: {}",
            hex::encode(id.0),
            what_row(a, id).await,
            may_receive_on(a, id, &b.node_key).await,
            what_row(b, id).await
        );
    }
    // (b) B's room-key record, to C's node; and C's lacks.
    for id in record_rows(b, b_voice).await {
        println!(
            "WITNESS[{when}] (b) B's key:record {}: on B may_receive(row, C's node) = {}; A holds it: {}; on A may_receive(row, C's node) = {}; C holds: {}",
            hex::encode(id.0),
            may_receive_on(b, &id, &c.node_key).await,
            what_row(a, &id).await,
            may_receive_on(a, &id, &c.node_key).await,
            what_row(c, &id).await
        );
    }
    for id in lacks_of(c, room).await {
        println!(
            "WITNESS[{when}] (b) C lacks {} (as A holds it: {}; as B holds it: {}); on A may_receive(row, C's node) = {}; on B may_receive(row, C's node) = {}",
            hex::encode(id.0),
            what_row(a, &id).await,
            what_row(b, &id).await,
            may_receive_on(a, &id, &c.node_key).await,
            may_receive_on(b, &id, &c.node_key).await
        );
    }
    // (c) edge's counters, by scope.
    for (n, who) in [(a, "A"), (b, "B"), (c, "C")] {
        println!("WITNESS[{when}] (c) {who} links {:?}", n.mesh.as_ref().unwrap().attributed_peers().iter().map(|p| names.iter().find(|(k, _)| k == p).map_or(p.as_str(), |(_, w)| w)).collect::<Vec<_>>());
        for line in counters_by_scope(n, &names) {
            println!("WITNESS[{when}] (c) {who} {line}");
        }
    }
}

/// A founds, seats B, proposes C; B voices C's widening through
/// POST /v1/chat/<room>/pending/<row>/voice; C is seated on all three nodes.
/// Returns the nodes, the room and the three room keys.
async fn three_seated(tag: [&'static str; 3], seed: u8) -> ([rooms_support::Node; 3], String, [String; 3]) {
    let [a, b, c] = three_nodes(tag, seed).await;
    println!("step 0: A-B and A-C linked");
    let room = a.rooms.found(&a.pen, "three of us", true).await.expect("step 1: found");
    let id = room.group.clone();
    let a_voice = voice_of(&a, &id).await;
    let two = seat(&a, &b, &id, 2, 90).await;
    assert!(two.is_some(), "step 2: A never seated B; A's notes {:?}", a.rooms.notes());
    let b_voice = voice_of(&b, &id).await;
    println!("step 2: A seats B ({b_voice})");

    // C's widening is counted over {A, B}: A's voice alone is 1 of 2.
    let three = seat(&a, &c, &id, 3, 45).await;
    assert!(three.is_none(), "step 3: A seated C on its voice alone");
    // C is not seated yet, so C's own seat lane decides no roster for it;
    // C's room key is the member A's pending widening names.
    let (st, al) = a.get(&format!("/v1/chat/{id}/pending")).await;
    assert_eq!(st.as_u16(), 200, "step 3: A's pending list: {al}");
    let c_voice = al["pending"]
        .as_array()
        .and_then(|l| l.iter().find(|p| p["leaf"] == json!("widening")))
        .and_then(|p| p["member"].as_str())
        .unwrap_or_else(|| panic!("step 3: A lists no pending widening: {al}"))
        .to_owned();
    let pend = pending(&a, &id).await;
    assert!(pend.contains("leaf: \"widening\"") && pend.contains(&a_voice), "step 3: A's pending_of: {pend}");
    println!("step 3: C's widening waits on a second voice ({pend})");

    // B's node holds the pending widening and says it waits on B.
    // E1/E2 evidence: the first moment B's seat lane reports its lacks, then
    // at the end of the wait (or on arrival).
    let t0 = std::time::Instant::now();
    let lacked = rooms_support::until(30, || async { (!lacks_of(&b, &id).await.is_empty()).then_some(()) }).await;
    if lacked.is_some() {
        witness_e1e2(&format!("step 4 lacks reported +{} s", t0.elapsed().as_secs()), &a, &b, &c, &id, &b_voice, &c_voice).await;
    }
    let p = pending_on(&b, &id, "widening", &c_voice, 120).await;
    if no_carry() || p.is_none() {
        witness_e1e2(
            &format!("step 4 after the wait +{} s, B listed the widening: {}", t0.elapsed().as_secs(), p.is_some()),
            &a, &b, &c, &id, &b_voice, &c_voice,
        )
        .await;
    }
    let (_, bl) = b.get(&format!("/v1/chat/{id}/pending")).await;
    let p = p.unwrap_or_else(|| {
        panic!(
            "step 4: B's GET /v1/chat/<room>/pending never listed C's widening ({bl}); B's pending_of: {}; B lacks (as A holds them): {}; B holds {}",
            futures_block(pending(&b, &id)),
            futures_block(lacking(&b, &a, &id)),
            futures_block(held_room_rows(&b, &id))
        )
    });
    assert_eq!(p["may_voice"], json!(true), "step 4: the widening waits on B: {p}");
    assert_eq!(p["voiced"], json!(false), "step 4: {p}");
    assert_eq!(bl["waiting_on_you"].as_u64(), Some(1), "step 4: {bl}");
    let row = p["row"].as_str().unwrap().to_owned();
    // C, not seated, is not a member of the room on its own node.
    let (st, cv) = c.get(&format!("/v1/chat/{id}/pending")).await;
    assert_ne!(st.as_u16(), 200, "step 4: C is no member yet: {cv}");
    println!("step 4: B's node lists C's widening {row} as waiting on B; C's own GET: {st} {cv}");

    // B voices it through the route.
    let (st, v) = b.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "step 5: B's voice: {v}; B's notes {:?}", b.rooms.notes());
    assert_eq!(v["concluded"], json!(true), "step 5: B's voice concludes C's widening: {v}");
    let (st, again) = b.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
    assert_eq!(st.as_u16(), 409, "step 5: a concluded change is no longer pending: {again}");
    assert!(again.to_string().contains("community.not_pending"), "step 5: {again}");
    println!("step 5: B voiced {row}; it concluded");
    if no_carry() {
        let t5 = std::time::Instant::now();
        if rooms_support::until(30, || async { (!lacks_of(&c, &id).await.is_empty()).then_some(()) }).await.is_some() {
            witness_e1e2(&format!("step 6 C reports lacks +{} s", t5.elapsed().as_secs()), &a, &b, &c, &id, &b_voice, &c_voice).await;
        }
    }

    for n in [&a, &b, &c] {
        let ok = rooms_support::until(120, || async {
            let r = roster_on(n, &id).await;
            (r.len() == 3 && r.contains(&c_voice)).then_some(())
        })
        .await;
        if ok.is_none() || no_carry() {
            witness_e1e2(&format!("step 6 after the wait on {}, seated: {}", n.name, ok.is_some()), &a, &b, &c, &id, &b_voice, &c_voice).await;
        }
        assert!(
            ok.is_some(),
            "step 6: {}'s roster never seated C: {:?}; its pending_of: {}; it lacks (as A holds them): {}; (as B holds them): {}; notes {:?}; B's carry notes {:?}",
            n.name,
            roster_on(n, &id).await,
            pending(n, &id).await,
            lacking(n, &a, &id).await,
            lacking(n, &b, &id).await,
            n.rooms.notes().into_iter().filter(|x| !x.contains("admitted-row pass refused")).collect::<Vec<_>>(),
            b.rooms.notes().into_iter().filter(|x| x.contains("carry") || x.contains("further voice")).collect::<Vec<_>>()
        );
    }
    println!("step 6: C is seated on A, B and C");
    ([a, b, c], id, [a_voice, b_voice, c_voice])
}

async fn reads(n: &rooms_support::Node, room: &str, text: &str, secs: u64) -> bool {
    rooms_support::until(secs, || async {
        let (st, t) = n.get(&format!("/v1/chat/{room}/messages")).await;
        (st.as_u16() == 200 && body_of(&t, text).is_some()).then_some(())
    })
    .await
    .is_some()
}

/// Rev 14 (1): a third member of a `majority` room is seated on a second
/// member's voice, and reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_third_member_is_seated_on_a_second_voice() {
    let ([a, b, c], id, _) = three_seated(["wa", "wb", "wc"], 0x71).await;
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "hello C"})).await;
    assert_eq!(st.as_u16(), 200, "step 7 send: {s}");
    assert_eq!(s["fully_readable"], json!(true), "step 7: C's room key is wrapped to: {s}");
    for n in [&b, &c] {
        assert!(
            reads(n, &id, "hello C", 120).await,
            "step 7: {} never read A's message; it holds {}; notes {:?}",
            n.name,
            held_room_rows(n, &id).await,
            n.rooms.notes()
        );
    }
    println!("step 7: B and C read A's message");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// Rev 14 (2): A proposes removing C (409, pending); B voices it; the removal
/// concludes; A's node closes its keys when B's voice arrives by replication
/// (the admitted-row hook), so A's next message is under a new epoch C is not
/// granted; A and B read it, C does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_removal_concludes_on_a_second_voice_and_the_epoch_turns() {
    let ([a, b, c], id, [_, b_voice, c_voice]) = three_seated(["xa", "xb", "xc"], 0x75).await;
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "before"})).await;
    assert_eq!(st.as_u16(), 200, "step 7 send: {s}");
    assert!(reads(&c, &id, "before", 120).await, "step 7: C never read A's message before the removal");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    let e1 = t["epoch"].as_u64().expect("A's epoch");
    println!("step 7: C reads A under epoch {e1}");

    // A proposes removing C: counted over {A, B} with the floor of two voices.
    let (st, rm) = a.delete(&format!("/v1/communities/{id}/members/{c_voice}")).await;
    assert_eq!(st.as_u16(), 409, "step 8: A's removal of C waits on B: {rm}");
    assert!(rm.to_string().contains("community.quorum_pending"), "step 8: {rm}");
    let p = pending_on(&b, &id, "removal", &c_voice, 120).await;
    let p = p.unwrap_or_else(|| panic!("step 9: B never listed the removal of C; B's pending_of: {}", futures_block(pending(&b, &id))));
    assert_eq!(p["may_voice"], json!(true), "step 9: {p}");
    let row = p["row"].as_str().unwrap().to_owned();
    // C, the key removed, may not voice its own removal.
    let cp = pending_on(&c, &id, "removal", &c_voice, 120).await;
    if let Some(cp) = &cp {
        assert_eq!(cp["may_voice"], json!(false), "step 9: C may not voice its own removal: {cp}");
        let (st, v) = c.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
        assert_eq!(st.as_u16(), 409, "step 9: {v}");
        assert!(v.to_string().contains("community.subject_may_not_voice"), "step 9: {v}");
    }
    // A already voiced it.
    let (st, v) = a.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
    assert_eq!(st.as_u16(), 409, "step 9: A already voiced: {v}");
    assert!(v.to_string().contains("community.already_voiced"), "step 9: {v}");
    println!("step 9: B lists the removal {row} as waiting on B (C listed it: {})", cp.is_some());

    let (st, v) = b.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "step 10: B's voice: {v}; notes {:?}", b.rooms.notes());
    assert_eq!(v["concluded"], json!(true), "step 10: B's voice concludes the removal: {v}");
    println!("step 10: B's voice concluded the removal");

    // A learns the conclusion by replication (B's voice) and closes its keys.
    let closed = rooms_support::until(120, || async {
        let r = roster_on(&a, &id).await;
        let n = a.rooms.notes();
        (!r.contains(&c_voice) && n.iter().any(|x| x.contains(&format!("removal {row} concluded")))).then_some(())
    })
    .await;
    assert!(
        closed.is_some(),
        "step 11: A never closed its keys on the concluded removal; A's roster {:?}; pending_of {}; notes {:?}",
        roster_on(&a, &id).await,
        pending(&a, &id).await,
        a.rooms.notes()
    );
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "after C"})).await;
    assert_eq!(st.as_u16(), 200, "step 11 send: {s}");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    let e2 = t["epoch"].as_u64().expect("A's new epoch");
    assert!(e2 > e1, "step 11: A's next write mints a new epoch ({e1} -> {e2})");
    println!("step 11: A closed on the replicated conclusion; A writes under epoch {e2}");

    let (st, s) = b.post(&format!("/v1/chat/{id}/messages"), json!({"body": "B after C"})).await;
    assert_eq!(st.as_u16(), 200, "step 12 B send: {s}");
    assert!(reads(&b, &id, "after C", 120).await, "step 12: B never read A's post-removal message");
    assert!(reads(&a, &id, "B after C", 120).await, "step 12: A never read B's post-removal message");
    println!("step 12: A and B read each other after the removal");
    // C: nothing after the removal opens on C's node.
    let leaked = rooms_support::until(30, || async {
        let v = c.rooms.view(&id).await.ok()??;
        let ms = c.rooms.messages(&v, c.pen.iss()).await.ok()?;
        ms.into_iter().find(|m| matches!(text(m).as_deref(), Some("after C" | "B after C")))
    })
    .await;
    assert!(leaked.is_none(), "step 13: C opened a post-removal message: {leaked:?}");
    let (st, cv) = c.get(&format!("/v1/chat/{id}/messages")).await;
    println!("step 13: C opens nothing written after its removal (C's GET: {st}, B's voice {b_voice}); C's view {cv}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}
