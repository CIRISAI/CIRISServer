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

#![recursion_limit = "256"]

mod rooms_support;

use std::net::SocketAddr;

#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use serde_json::{json, Value};

fn body_of<'a>(t: &'a Value, text: &str) -> Option<&'a Value> {
    t["messages"]
        .as_array()?
        .iter()
        .find(|m| m["body"].as_str() == Some(text))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_room_across_two_nodes() {
    let a_listen: SocketAddr = format!("127.0.0.1:{}", rooms_support::free_port()).parse().unwrap();
    let mut pb = rooms_support::free_port();
    while pb == a_listen.port() {
        pb = rooms_support::free_port();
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

    // 2. A invites B's person: a sealed envelope. B is one of A's contacts
    // first (CIRISServer#1072: the room adds only from the adder's contacts;
    // what `POST /v1/contacts` does after recording B's code).
    a.rooms.address_to_contact(&a.pen, &b.person, None).await.expect("A takes B as a contact");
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
    let a_listen: SocketAddr = format!("127.0.0.1:{}", rooms_support::free_port()).parse().unwrap();
    let mut pb = rooms_support::free_port();
    while pb == a_listen.port() {
        pb = rooms_support::free_port();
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
    three_nodes_linked(tag, seed, false).await
}

/// [`three_nodes`]; `all`: C dials B too, so that the two still have a way to each
/// other when A has left the room and its node hands on nothing of it any more.
async fn three_nodes_linked(tag: [&'static str; 3], seed: u8, all: bool) -> [rooms_support::Node; 3] {
    let listen: Vec<SocketAddr> = {
        let mut ports: Vec<u16> = Vec::new();
        while ports.len() < 3 {
            let p = rooms_support::free_port();
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
        ports.into_iter().map(|p| format!("127.0.0.1:{p}").parse().unwrap()).collect()
    };
    let a = rooms_support::node(tag[0], seed, Some((listen[0], Vec::new()))).await;
    let b = rooms_support::node(tag[1], seed + 1, Some((listen[1], vec![listen[0]]))).await;
    let c = rooms_support::node(tag[2], seed + 2, Some((listen[2], if all { vec![listen[0], listen[1]] } else { vec![listen[0]] }))).await;
    let mut pairs = vec![(&a, &b), (&a, &c)];
    if all {
        pairs.push((&b, &c));
    }
    for (x, y) in pairs {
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
    seated(three_nodes(tag, seed).await).await
}

/// The three nodes, seated in one room that A founds.
async fn seated([a, b, c]: [rooms_support::Node; 3]) -> ([rooms_support::Node; 3], String, [String; 3]) {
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
    // A let C in and B's yes decided: A brings it to C, for B may be away by then.
    let told = rooms_support::until(60, || async { (a.rooms.carried_counts().brought == 1).then_some(()) }).await;
    assert!(told.is_some(), "step 6: A never told C that they are in: {:?}", a.rooms.carried_counts());
    assert_eq!(b.rooms.carried_counts().brought, 0, "step 6: B let nobody in");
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
    let ([a, b, c], id, voices) = three_seated(["wa", "wb", "wc"], 0x71).await;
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
    nothing_is_judged_twice([&a, &b, &c], &id).await;
    a_newcomer_can_count_by_what_it_is_sent(&a, &id, &voices).await;
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// CIRISServer#1121: what A sends C once the room let C in is enough for C's own device
/// to count itself in, with nothing else of the room there but what C had before: its
/// invitation (the founding), the members' key records and its own rows. The yeses alone
/// are not: nothing C had says how B came in, and B's yes decided.
async fn a_newcomer_can_count_by_what_it_is_sent(a: &rooms_support::Node, id: &str, voices: &[String; 3]) {
    let dir = a.engine.federation_directory();
    let room = a.rooms.view(id).await.expect("A's room").expect("A holds the room");
    let c = &voices[2];
    let mut had = Vec::new();
    for key in voices {
        had.extend(dir.edition2_statements_about("key:record", key).await.expect("the key records"));
    }
    had.extend(dir.edition2_voices(&room.founding).await.expect("the founding"));
    let sent = a.rooms.sent_to_a_newcomer(c).await;
    let last = ciris_persist::federation::edition2::names::RowId::of_statement(sent.last().expect("something is sent")).expect("a row");
    let yeses = dir.edition2_voices(&last).await.expect("the yeses");
    assert_eq!(yeses.len(), 2, "A's and B's");
    assert!(sent.ends_with(&yeses), "the yeses come last");
    // C's own: what it was proposed by, and its acceptance.
    for st in &sent {
        let r = ciris_persist::ask::rows::decode_statement(st).expect("a statement");
        if r.sub == *c && !yeses.contains(st) {
            had.push(st.clone());
        }
    }
    let gid = ciris_persist::ask::seats::group_id32(id).expect("a room");
    for (seed, tag, brought, is_in) in [(0x7a, "yeses", &yeses, false), (0x7b, "all", &sent, true)] {
        let home = rooms_support::temp_home(&format!("newcomer-{tag}"));
        let dsn = format!("sqlite:///{}", home.join("n.db").display());
        let empty = ciris_persist::prelude::Engine::with_signer(rooms_support::signer_of(seed, tag), &dsn).await.expect("a store");
        for st in had.iter().chain(brought) {
            let _ = empty.put_edition2_statement(st, None).await;
        }
        let d = empty.federation_directory();
        let roster = ciris_persist::ask::seats::group_view(d.as_ref(), &gid).await.expect("the room").roster;
        assert_eq!(roster.iter().any(|k| k == c), is_in, "with the {tag} of {} statements the newcomer reads {roster:?}", brought.len());
        let _ = std::fs::remove_dir_all(&home);
    }
    println!("step 9: a newcomer counts itself in by the {} statements it is sent, and not by the {} yeses", sent.len(), yeses.len());
}

/// CIRISServer#1121: B's yes decided, so B's node sent A all that was said, A's own
/// yes included: A held that and did not put it again. And once its keys are in, a
/// node judges no grant again, whatever else comes. C wrote nothing and has one
/// device, so it never looked for somebody to give a key to; A, who made the key, did.
async fn nothing_is_judged_twice([a, b, c]: [&rooms_support::Node; 3], id: &str) {
    let at_a = a.rooms.carried_counts();
    assert!(at_a.held >= 1, "step 8: A put its own yes again: {at_a:?}");
    let (looked, at_rest) = (c.rooms.carried_counts().keys, a.rooms.carried_counts().keys);
    assert_eq!(looked, 0, "step 8: C looked for somebody to give A's key to");
    assert!(at_rest >= 1, "step 8: A never looked who needs its key");
    let quiet = rooms_support::until(60, || async {
        let was = c.rooms.carried_counts();
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let _ = c.rooms.read_mail(&c.pen).await;
        (c.rooms.carried_counts() == was).then_some(was)
    })
    .await
    .expect("step 8: C's node never came to rest");
    for n in 0..3 {
        let (st, s) = b.post(&format!("/v1/chat/{id}/messages"), json!({ "body": format!("word {n}") })).await;
        assert_eq!(st.as_u16(), 200, "step 8 send: {s}");
        assert!(reads(c, id, &format!("word {n}"), 60).await, "step 8: C never read word {n}");
    }
    let now = c.rooms.carried_counts();
    // B's own key may come with B's first word; A's was in before.
    assert!(now.grants <= quiet.grants + 2, "step 8: old grants were judged again: {quiet:?}, then {now:?}");
    println!("step 8: A was spared {} statements; C judged {} grants for three words", at_a.held, now.grants - quiet.grants);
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

// ─── 0.7.7: a yes alone lets nobody in (`rooms/let_in.rs`) ──────────────────

/// A's node read a yes for the room and let nobody in by it; for half a minute
/// more its roster is `roster`.
async fn lets_nobody_in(a: &rooms_support::Node, others: &[&rooms_support::Node], room: &str, roster: &[String], step: &str) {
    let mut notes: Vec<String> = Vec::new();
    let read = rooms_support::until(120, || async {
        for n in others {
            let _ = n.rooms.read_mail(&n.pen).await;
        }
        let _ = a.rooms.read_mail(&a.pen).await;
        a.rooms.notes().into_iter().find(|n| n.starts_with("answer not acted on") && n.contains("is not let in"))
    })
    .await;
    notes.extend(a.rooms.notes());
    assert!(read.is_some(), "{step}: A's node never read the yes, so this proves nothing; notes {notes:?}");
    println!("{step}: {}", read.unwrap());
    let t0 = std::time::Instant::now();
    while t0.elapsed().as_secs() < 30 {
        for n in others {
            let _ = n.rooms.read_mail(&n.pen).await;
        }
        let mut now = roster_on(a, room).await;
        let mut want = roster.to_vec();
        now.sort();
        want.sort();
        assert_eq!(now, want, "{step}: somebody was let in; notes {:?}", a.rooms.notes());
        // Two are in the room: a wrong row would wait for the second voice, and
        // the roster would not show it.
        let waits = pending(a, room).await;
        assert!(!waits.contains("leaf: \"widening\""), "{step}: A wrote somebody in: {waits}; notes {:?}", a.rooms.notes());
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// C is removed by A and B, and says the yes it was let in by once more: the
/// invitation was answered, and is older than the removal. C stays out.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_removed_member_does_not_come_back_by_an_old_yes() {
    let ([a, b, c], id, [a_voice, b_voice, c_voice]) = three_seated(["oa", "ob", "oc"], 0x91).await;
    let (st, rm) = a.delete(&format!("/v1/communities/{id}/members/{c_voice}")).await;
    assert_eq!(st.as_u16(), 409, "step 7: A's removal of C waits on B: {rm}");
    let p = pending_on(&b, &id, "removal", &c_voice, 120).await.expect("step 7: B never listed the removal of C");
    let row = p["row"].as_str().unwrap().to_owned();
    let (st, v) = b.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
    assert_eq!((st.as_u16(), v["concluded"].clone()), (200, json!(true)), "step 7: {v}");
    let gone = rooms_support::until(120, || async { (!roster_on(&a, &id).await.contains(&c_voice)).then_some(()) }).await;
    assert!(gone.is_some(), "step 7: A never read C removed");
    println!("step 7: C is removed");

    c.rooms.say_yes_for_test(&c.pen, &id, &a_voice).await.expect("step 8: C says yes again");
    lets_nobody_in(&a, &[&b, &c], &id, &[a_voice, b_voice], "step 8").await;
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// Two yeses to one invitation in the same moment (the person opens the chat
/// while this node settles a chat both began): one room key is offered, and it
/// is the one B holds and A lets in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_yeses_at_once_offer_one_room_key() {
    let [a, b] = two_nodes(["y2a", "y2b"], 0x9b).await;
    let room = a.rooms.found(&a.pen, "at once", true).await.expect("found");
    let id = room.group.clone();
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");
    let held = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == id)
    })
    .await;
    assert!(held.is_some(), "B never held the invitation");
    let _ = b.rooms.notes();
    let (one, two) = tokio::join!(b.rooms.answer(&b.pen, &id, true), b.rooms.answer(&b.pen, &id, true));
    one.expect("the first yes");
    two.expect("the second yes");
    let offered: Vec<String> = b
        .rooms
        .notes()
        .into_iter()
        .filter_map(|n| n.strip_prefix("room key ")?.split_once(&format!(" offered for {id}")).map(|(k, _)| k.to_owned()))
        .collect();
    assert_eq!(offered.len(), 2, "both said yes: {offered:?}");
    assert_eq!(offered[0], offered[1], "two room keys were offered for one invitation");
    assert_eq!(voice_of(&b, &id).await, offered[0], "B holds another key than it offered");
    let seated = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let _ = a.rooms.read_mail(&a.pen).await;
        roster_on(&a, &id).await.contains(&offered[0]).then_some(())
    })
    .await;
    assert!(seated.is_some(), "A never let B in; notes {:?}", a.rooms.notes());
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// B's yes reaches A twice, in two envelopes: it is one answer. A proposes B's
/// key once and lets it in once. (A yes that a mail node held is sent again
/// until something comes of it, `rooms/held.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_yes_twice_is_one_answer() {
    let [a, b] = two_nodes(["twa", "twb"], 0x99).await;
    let room = a.rooms.found(&a.pen, "twice", true).await.expect("found");
    let id = room.group.clone();
    let a_voice = voice_of(&a, &id).await;
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");
    let held = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == id)
    })
    .await;
    assert!(held.is_some(), "B never held the invitation");
    b.rooms.answer(&b.pen, &id, true).await.expect("B says yes");
    b.rooms.say_yes_for_test(&b.pen, &id, &a_voice).await.expect("the same yes in a second envelope");

    // A's notes are kept as they come (the host keeps only its last 64).
    let mut seen: Vec<String> = Vec::new();
    let mut seated_for = 0;
    for _ in 0..150 {
        let _ = b.rooms.read_mail(&b.pen).await;
        let _ = a.rooms.read_mail(&a.pen).await;
        for n in a.rooms.notes() {
            if !seen.contains(&n) {
                seen.push(n);
            }
        }
        // A while longer after the seat: a late copy must change nothing.
        seated_for += usize::from(roster_on(&a, &id).await.len() == 2);
        if seated_for > 20 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(seated_for > 0, "A never let B in; notes {seen:?}");
    let b_voice = voice_of(&b, &id).await;
    let proposed: std::collections::BTreeSet<&str> = seen
        .iter()
        .filter_map(|n| n.strip_prefix("proposal ")?.split_once(&format!(" of room key {b_voice} ")).map(|(row, _)| row))
        .collect();
    assert_eq!(proposed.len(), 1, "one yes, one proposal: {proposed:?}");
    let widened = seen.iter().filter(|n| n.starts_with("widening ") && n.contains(" put (cites acceptance ")).count();
    assert_eq!(widened, 1, "B is let in once: {seen:?}");
    assert_eq!(roster_on(&a, &id).await.len(), 2);
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// C was never invited and knows the room: its id, its founding and A's key in
/// it. C's yes lets nobody in.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn somebody_who_only_knows_the_room_is_not_let_in() {
    let [a, b, c] = three_nodes(["ka", "kb", "kc"], 0x95).await;
    let room = a.rooms.found(&a.pen, "not for C", true).await.expect("found");
    let id = room.group.clone();
    let a_voice = voice_of(&a, &id).await;
    assert!(seat(&a, &b, &id, 2, 90).await.is_some(), "A never seated B; notes {:?}", a.rooms.notes());
    let b_voice = voice_of(&b, &id).await;
    // Everything A's room key signed, in C's store.
    let (from, to) = (a.engine.federation_directory(), &c.engine);
    let ids = ciris_persist::ask::rows::rows_by_signer(from.as_ref(), &a_voice).await.expect("A's rows");
    for _ in 0..2 {
        for id in &ids {
            for st in from.edition2_voices(id).await.expect("the statements") {
                let _ = to.put_edition2_statement(&st, None).await;
            }
        }
    }
    c.rooms.say_yes_for_test(&c.pen, &id, &a_voice).await.expect("C says yes");
    lets_nobody_in(&a, &[&b, &c], &id, &[a_voice, b_voice], "C's yes").await;
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

// ─── 0.7.7: a person can always leave a room (CIRISServer#1071, #1072) ──────

/// Two linked nodes (B bootstraps to A), each claimed.
async fn two_nodes(tag: [&'static str; 2], seed: u8) -> [rooms_support::Node; 2] {
    let pa = rooms_support::free_port();
    let mut pb = rooms_support::free_port();
    while pb == pa {
        pb = rooms_support::free_port();
    }
    let (la, lb): (SocketAddr, SocketAddr) = (format!("127.0.0.1:{pa}").parse().unwrap(), format!("127.0.0.1:{pb}").parse().unwrap());
    let a = rooms_support::node(tag[0], seed, Some((la, Vec::new()))).await;
    let b = rooms_support::node(tag[1], seed + 1, Some((lb, vec![la]))).await;
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let ok = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(ok.is_some(), "step 0: A and B never linked");
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    [a, b]
}

/// The epochs of `minter`'s mints that `n` holds a concluding grant of to
/// `voice` (persist `key_grants::concluded_grants_to`).
async fn grant_epochs(n: &rooms_support::Node, voice: &str, minter: &str) -> Vec<u64> {
    let dir = n.engine.federation_directory();
    let held = ciris_persist::ask::key_grants::concluded_grants_to(dir.as_ref(), &voice.to_owned()).await.unwrap_or_default();
    let mut out = Vec::new();
    for (row, _) in held {
        let Ok(ciris_persist::ask::rows::Loaded::Row(r)) = ciris_persist::ask::rows::load_row(dir.as_ref(), &row).await else {
            continue;
        };
        let Some(p) = r.payload.as_ref() else { continue };
        if p.get_text("minter").and_then(|v| v.as_text()) == Some(minter) {
            if let Some(e) = p.get_text("epoch").and_then(|v| v.as_u64()) {
                out.push(e);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether `n`'s own room list (GET /v1/communities) shows the room.
async fn lists(n: &rooms_support::Node, room: &str) -> bool {
    let (_, v) = n.get("/v1/communities").await;
    v["communities"].as_array().is_some_and(|l| l.iter().any(|c| c["community_id"] == json!(room)))
}

/// The member count `n` reads for the room over its route.
async fn count_on(n: &rooms_support::Node, room: &str) -> Option<u64> {
    let (st, v) = n.get(&format!("/v1/communities/{room}")).await;
    (st.as_u16() == 200).then(|| v["member_count"].as_u64()).flatten()
}

/// Whether anything `writer` posted as `text` opens on `n`'s node, read below
/// the gate (the leaver's route answers `community.left` whatever it holds).
async fn opens_on(n: &rooms_support::Node, room: &str, text_: &str, secs: u64) -> bool {
    rooms_support::until(secs, || async {
        let _ = n.rooms.read_mail(&n.pen).await;
        let v = n.rooms.view(room).await.ok()??;
        let ms = n.rooms.messages(&v, n.pen.iss()).await.ok()?;
        ms.into_iter().find(|m| text(m).as_deref() == Some(text_))
    })
    .await
    .is_some()
}

/// What every leave proves on the leaver: 200, the room gone from the list,
/// the room's routes answering `community.left`, and a second leave the same.
async fn left_on(n: &rooms_support::Node, room: &str, step: &str) -> Value {
    assert!(lists(n, room).await, "{step}: {} lists the room before leaving", n.name);
    let (st, l) = n.post(&format!("/v1/communities/{room}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{step}: the leave answers success: {l}");
    assert!(!lists(n, room).await, "{step}: {}'s list no longer shows the room", n.name);
    let (st, t) = n.get(&format!("/v1/chat/{room}/messages")).await;
    assert_eq!((st.as_u16(), t["reason_id"].clone()), (404, json!("community.left")), "{step}: a read after leaving: {t}");
    let (st, again) = n.post(&format!("/v1/communities/{room}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{step}: a repeated leave: {again}");
    l
}

/// A member of a room of three leaves: the resignation is signed at once by
/// the room key, the others read the member gone, the next message is not
/// the leaver's to open, and A's new invitation brings the person back under
/// a NEW room key only once they accept it (CC 3.1.3.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_member_of_three_leaves_and_is_invited_back() {
    let ([a, b, c], id, [a_voice, b_voice, _]) = three_seated(["la", "lb", "lc"], 0x79).await;
    // An epoch of A's that B holds and that rotates out at B's leave.
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "before B left"})).await;
    assert_eq!(st.as_u16(), 200, "step 6b send: {s}");
    assert!(reads(&b, &id, "before B left", 120).await, "step 6b: B never read A's message before leaving");
    let (_, t) = a.get(&format!("/v1/chat/{id}/messages")).await;
    let e_before = t["epoch"].as_u64().expect("A's epoch before the leave");
    let l = left_on(&b, &id, "step 7").await;
    assert_eq!(l["state"], json!("left"), "step 7: B's room key signs the resignation at once: {l}");
    assert!(l["attestation_id"].is_string(), "step 7: {l}");
    println!("step 7: B left ({l})");

    for n in [&a, &c] {
        let gone = rooms_support::until(120, || async {
            let r = roster_on(n, &id).await;
            (r.len() == 2 && !r.contains(&b_voice)).then_some(())
        })
        .await;
        assert!(gone.is_some(), "step 8: {} never read B gone: {:?}; notes {:?}", n.name, roster_on(n, &id).await, n.rooms.notes());
    }
    println!("step 8: A and C read B gone");

    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "after B left"})).await;
    assert_eq!(st.as_u16(), 200, "step 9 send: {s}");
    assert!(reads(&c, &id, "after B left", 120).await, "step 9: C never read A's message");
    assert!(!opens_on(&b, &id, "after B left", 30).await, "step 9: B's node opened a message written after B left");
    println!("step 9: A's next message opens on C, not on B's node");

    // Invited back: a NEW invitation, and no room until B accepts it.
    let view = a.rooms.view(&id).await.unwrap().expect("A holds the room");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&view, &a.pen, b.pen.iss(), &intro).await.expect("step 10: A invites B again");
    let held = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == id)
    })
    .await;
    assert!(held.is_some(), "step 10: B never held the new invitation; B's notes {:?}", b.rooms.notes());
    assert!(!lists(&b, &id).await, "step 10: an invitation is no rejoin: the room is not B's until B accepts");
    b.rooms.answer(&b.pen, &id, true).await.expect("step 11: B accepts");
    let back = rooms_support::until(240, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let (_, p) = c.get(&format!("/v1/chat/{id}/pending")).await;
        for p in p["pending"].as_array().cloned().unwrap_or_default() {
            if p["leaf"] == json!("widening") && p["may_voice"] == json!(true) {
                let row = p["row"].as_str().unwrap_or_default().to_owned();
                let _ = c.post(&format!("/v1/chat/{id}/pending/{row}/voice"), json!({})).await;
            }
        }
        let r = roster_on(&a, &id).await;
        (r.len() == 3).then_some(r)
    })
    .await;
    let r = match back {
        Some(r) => r,
        None => panic!("step 11: A never seated B again: {:?}; A's notes {:?}", roster_on(&a, &id).await, a.rooms.notes()),
    };
    assert!(!r.contains(&b_voice), "step 11: the room key that left is never seated again (CC 3.1.3.2): {r:?}");
    let seen = rooms_support::until(120, || async { lists(&b, &id).await.then_some(()) }).await;
    assert!(seen.is_some(), "step 11: B's list never showed the room again after accepting");
    let b_new = voice_of(&b, &id).await;
    assert_ne!(b_new, b_voice, "step 11: B is back under a new room key");
    println!("step 11: B is back under a new room key");

    // Round 4, CC 4.4.3.16: one who comes back is a new member, granted the
    // current epoch only. B reads what is written after the return; B's new
    // key is never granted the epoch of A's that rotated out at the leave.
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "after B came back"})).await;
    assert_eq!(st.as_u16(), 200, "step 12 send: {s}");
    assert!(reads(&b, &id, "after B came back", 120).await, "step 12: B never read A's message after the return");
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    let granted = grant_epochs(&a, &b_new, &a_voice).await;
    assert!(
        !granted.contains(&e_before),
        "step 12: A granted B's new key its epoch {e_before}, which rotated out when B left (granted: {granted:?})"
    );
    println!("step 12: B reads after the return; A's grants of its own epochs to B's new key: {granted:?} (not {e_before})");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// 0.7.13: a member's leaving reaches a node that is away, without the leaver's
/// last message. It counts there at once: the leaver is out, and the first thing the
/// node writes when it is back is under a key the leaver has not. The message comes
/// with the node's catching up.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_leaving_that_came_alone_counts_at_once() {
    use std::time::{Duration, Instant};
    let ([a, b, c], id, [_, _, c_voice]) = three_seated(["ra", "rb", "rc"], 0xa1).await;
    let (st, s) = b.post(&format!("/v1/chat/{id}/messages"), json!({"body": "all three are here"})).await;
    assert_eq!(st.as_u16(), 200, "step 7 send: {s}");
    assert!(reads(&c, &id, "all three are here", 120).await, "step 7: C never read B's message");
    let to_a = vec![a.mesh.as_ref().unwrap().listen().expect("A listens")];

    // B is away. C says a last thing and leaves.
    b.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    let (st, s) = c.post(&format!("/v1/chat/{id}/messages"), json!({"body": "that was it"})).await;
    assert_eq!(st.as_u16(), 200, "step 8 send: {s}");
    assert!(reads(&a, &id, "that was it", 120).await, "step 8: A never read C's last message");
    let l = left_on(&c, &id, "step 8").await;
    let row = ciris_persist::federation::edition2::names::RowId(
        hex::decode(l["attestation_id"].as_str().expect("the row of the leaving")).unwrap().try_into().unwrap(),
    );
    async fn gone(n: &rooms_support::Node, id: &str) -> Option<Vec<String>> {
        let r = roster_on(n, id).await;
        (r.len() == 2).then_some(r)
    }
    let r = rooms_support::until(120, || gone(&a, &id)).await.expect("step 8: A never read C gone");
    assert!(!r.contains(&c_voice), "step 8: {r:?}");

    // The leaving alone comes to B.
    let said = a.engine.federation_directory().edition2_voices(&row).await.expect("A's store").remove(0);
    b.engine.put_edition2_statement(&said, None).await.expect("step 9: B's store takes the leaving");
    let r = roster_on(&b, &id).await;
    assert!(r.len() == 2 && !r.contains(&c_voice), "step 9: C is still in for B, who holds the leaving: {r:?}");
    let (_, t) = b.get(&format!("/v1/chat/{id}/messages")).await;
    assert!(body_of(&t, "that was it").is_none(), "step 9: B holds C's last message already: {t}");
    println!("step 9: C is out for B by the leaving alone");

    // B is back, and the first thing B does is to write.
    let back = Instant::now();
    let b = b.started_again(format!("127.0.0.1:{}", rooms_support::free_port()).parse().unwrap(), to_a).await;
    let (st, s) = b.post(&format!("/v1/chat/{id}/messages"), json!({"body": "after C left"})).await;
    assert_eq!(st.as_u16(), 200, "step 10 send: {s}");
    assert!(reads(&b, &id, "that was it", 60).await, "step 10: C's last message never came to B; notes {:?}", b.rooms.notes());
    println!("step 10: B reads C's last message {:?} after its start", back.elapsed());
    assert!(reads(&a, &id, "after C left", 60).await, "step 10: A never read what B wrote first");
    println!("step 10: A reads what B wrote first, {:?} after B's start", back.elapsed());
    assert!(!opens_on(&c, &id, "after C left", 30).await, "step 11: C's node opened a message written after C left");
    println!("step 11: and it does not open on C's node");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

async fn moderating(n: &rooms_support::Node, room: &str) -> Value {
    // A node that holds a change and not yet all it names says so (503,
    // `community.undecided`); it is asked again, and has to decide in the end.
    let began = std::time::Instant::now();
    loop {
        let (st, v) = n.get(&format!("/v1/communities/{room}/moderators")).await;
        if st.as_u16() == 200 {
            if began.elapsed().as_millis() > 500 {
                println!("{} decided the room after {:?}", n.name, began.elapsed());
            }
            return v;
        }
        assert!(st.as_u16() == 503 && began.elapsed().as_secs() < 60, "{} after {:?}: {st} {v}", n.name, began.elapsed());
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// **A group has a second moderator, and says when it has none** (CIRISServer#1111,
/// CC 4.5.13). Nobody is kept from leaving; the one who moderates alone can read
/// beforehand that the group is locked then, and name another first.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_group_goes_on_with_its_second_moderator_and_is_locked_without_one() {
    let ([a, b, c], id, [a_voice, b_voice, c_voice]) = seated(three_nodes_linked(["ma", "mb", "mc"], 0x7c, true).await).await;
    // No node has a mail loop here. B and C learn whose key the other's is by a few
    // passes of it, as running nodes do all the time.
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "hello from C" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let met = rooms_support::until(120, || async {
        for n in [&a, &b, &c] {
            let _ = n.rooms.read_mail(&n.pen).await;
        }
        reads(&b, &id, "hello from C", 0).await.then_some(())
    })
    .await;
    assert!(met.is_some(), "B never read C before the founder left; B's notes {:?}", b.rooms.notes());
    let m = moderating(&a, &id).await;
    assert_eq!((&m["moderators"], &m["i_moderate"], &m["locks_when_i_leave"]), (&json!([a_voice]), &json!(true), &json!(true)), "{m}");
    let offers = format!("/v1/communities/{id}/moderators");
    let (st, v) = b.post(&offers, json!({ "key_id": c_voice })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (403, &json!("community.not_a_moderator")), "{v}");
    let (st, v) = a.post(&offers, json!({ "key_id": b.person })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (404, &json!("community.not_a_member")), "a member is named by their key in the room: {v}");
    let (st, offer) = a.post(&offers, json!({ "key_id": b_voice })).await;
    assert_eq!(st.as_u16(), 200, "{offer}");
    let (st, v) = a.post(&offers, json!({ "key_id": b_voice })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.offered_already")), "{v}");

    // An offer is no seat before it is accepted, and only by whom it is for.
    let seen = rooms_support::until(120, || async {
        moderating(&b, &id).await["offers"].as_array()?.iter().find(|o| o["to_me"] == json!(true)).cloned()
    })
    .await
    .expect("B hears of it");
    assert_eq!((&seen["accepted"], &seen["offered_by"]), (&json!(false), &json!([a_voice])), "{seen}");
    let accept = format!("{offers}/{}/accept", seen["attestation_id"].as_str().unwrap());
    let (st, v) = c.post(&accept, json!({})).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (404, &json!("community.no_such_offer")), "{v}");
    assert_eq!(moderating(&b, &id).await["i_moderate"], json!(false));
    let (st, v) = b.post(&accept, json!({})).await;
    assert_eq!((st.as_u16(), &v["i_moderate"]), (200, &json!(true)), "one moderator's offer is enough: {v}");
    for n in [&a, &c] {
        let two = rooms_support::until(120, || async { (moderating(n, &id).await["moderators"].as_array()?.len() == 2).then_some(()) }).await;
        assert!(two.is_some(), "{} never read the second moderator: {}", n.name, moderating(n, &id).await);
    }
    assert_eq!(moderating(&a, &id).await["locks_when_i_leave"], json!(false));

    // A removes what C wrote, C appeals, and B, the other moderator, brings it back.
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "not as it sounds" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let item = v["attestation_id"].as_str().expect("its id").to_owned();
    let on_item = |rest: &str| format!("/v1/chat/{id}/items/{item}/{rest}");
    let all_read = |what: &'static str, there: bool| {
        let (nodes, id) = ([&a, &b, &c], id.clone());
        async move {
            for n in nodes {
                let so = rooms_support::until(120, || async {
                    let _ = n.rooms.read_mail(&n.pen).await;
                    (reads(n, &id, "not as it sounds", 0).await == there).then_some(())
                })
                .await;
                assert!(so.is_some(), "{}: {what}; notes {:?}", n.name, n.rooms.notes());
            }
        }
    };
    all_read("C's message is there", true).await;
    let (st, v) = a.post(&on_item("remove"), json!({ "why": "insulting" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    all_read("it is removed", false).await;
    let (st, v) = c.post(&on_item("appeal"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let waits = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.waits_for_word(b.pen.iss()).await.ok()?.into_iter().find(|w| w.what == "appeal")
    })
    .await
    .expect("B is asked");
    assert_eq!(waits.item.as_ref(), Some(&item), "{waits:?}");
    let (st, v) = a.post(&on_item("appeal/decide"), json!({ "bring_back": false })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (403, &json!("moderation.not_yours_to_decide")), "who removed it doesn't decide: {v}");
    let (st, v) = b.post(&on_item("appeal/decide"), json!({ "bring_back": true })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    all_read("B brought it back", true).await;
    let (_, v) = c.get(&on_item("moderation")).await;
    assert_eq!(v["acts"][0]["appeal"]["outcome"], json!("reversed"), "{v}");

    // The founder leaves, and the group goes on.
    let (st, l) = a.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{l}");
    for n in [&b, &c] {
        let gone = rooms_support::until(120, || async { (roster_on(n, &id).await.len() == 2).then_some(()) }).await;
        assert!(gone.is_some(), "{} never read A gone", n.name);
        let (_, row) = n.get(&format!("/v1/communities/{id}")).await;
        assert_eq!((&row["locked"], &row["duty_holders"]["moderate"]), (&json!(false), &json!([b_voice])), "{}: {row}", n.name);
    }
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "still here" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    // Neither node has a mail loop here: C's key for B goes with C's next pass.
    let read = rooms_support::until(120, || async {
        for n in [&c, &b] {
            let _ = n.rooms.read_mail(&n.pen).await;
        }
        reads(&b, &id, "still here", 0).await.then_some(())
    })
    .await;
    assert!(read.is_some(), "B never read what C wrote; B's notes {:?}", b.rooms.notes());

    // The last moderator leaves all the same: what is there stays readable, and
    // nothing new is taken.
    assert_eq!(moderating(&b, &id).await["locks_when_i_leave"], json!(true));
    let (st, l) = b.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "nobody is kept from leaving: {l}");
    let locked = rooms_support::until(120, || async {
        let (_, row) = c.get(&format!("/v1/communities/{id}")).await;
        (row["locked"] == json!(true)).then_some(())
    })
    .await;
    assert!(locked.is_some(), "C never read that nobody moderates: {}", moderating(&c, &id).await);
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "hello?" })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.locked")), "{v}");
    let (st, v) = c.post(&format!("/v1/communities/{id}/members"), json!({ "key_id": b.person })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.locked_no_invitations")), "{v}");
    assert!(reads(&c, &id, "still here", 5).await, "it stays readable");
    // Who is left chooses. Alone, C needs nobody else, and writes again.
    let e = voted(&c, &id, &[&c_voice]).await;
    assert_eq!((&e["over"], &e["i_won"]), (&json!(true), &json!(true)), "{e}");
    let (st, v) = c.post(&format!("/v1/communities/{id}/election/accept"), json!({ "adult": true })).await;
    assert_eq!((st.as_u16(), &v["i_moderate"]), (200, &json!(true)), "{v}\n{}", rooms_support::acceptances(&c, &id).await);
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "alone" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let (st, l) = c.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{l}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// `n` votes, and how the vote stands for it then.
async fn voted(n: &rooms_support::Node, room: &str, ranks: &[&String]) -> Value {
    let (st, v) = n.post(&format!("/v1/communities/{room}/election/vote"), json!({ "ranks": ranks })).await;
    assert_eq!(st.as_u16(), 200, "{} votes: {v}", n.name);
    assert_eq!(v["election"]["my_ranks"], json!(ranks), "{}: {v}", n.name);
    v["election"].clone()
}

/// The vote of `room` as `n` reads it, once `ok` holds.
async fn vote_on(n: &rooms_support::Node, room: &str, what: &str, ok: impl Fn(&Value) -> bool) -> Value {
    let got = rooms_support::until(120, || async {
        let _ = n.rooms.read_mail(&n.pen).await;
        let (_, v) = n.get(&format!("/v1/communities/{room}/election")).await;
        ok(&v["election"]).then(|| v["election"].clone())
    })
    .await;
    match got {
        Some(v) => v,
        None => panic!("{} never read that {what}: {:?}", n.name, n.get(&format!("/v1/communities/{room}/election")).await),
    }
}

/// What waits for the word of `n`'s person.
async fn asked(n: &rooms_support::Node) -> Vec<String> {
    n.rooms.waits_for_word(n.pen.iss()).await.expect("what waits").into_iter().map(|w| w.what).collect()
}

/// **A group without a moderator chooses one, and takes the duty back** (CC 4.5.13;
/// CIRISServer#1183): the moderator stops and stays a member, the three vote, the winner
/// says yes, and the other two take the duty from them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_group_chooses_its_moderator_and_takes_the_duty_back() {
    let ([a, b, c], id, [a_voice, b_voice, c_voice]) = seated(three_nodes_linked(["ea", "eb", "ec"], 0x8c, true).await).await;
    let of = |rest: &str| format!("/v1/communities/{id}/{rest}");
    let (st, v) = a.post(&of("election/vote"), json!({ "ranks": [b_voice] })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.has_a_moderator")), "{v}");
    let (st, v) = b.post(&of("moderators/lay-down"), json!({})).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (403, &json!("community.not_a_moderator")), "{v}");
    let (st, v) = a.post(&of("moderators/lay-down"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{v}");

    // It is locked though its founder is still in it, and each is asked to vote.
    for n in [&a, &b, &c] {
        let e = vote_on(n, &id, "there is a vote", |e| e.is_object()).await;
        assert_eq!((e["voters"].as_u64(), e["needed"].as_u64(), &e["over"]), (Some(3), Some(2), &json!(false)), "{}: {e}", n.name);
        assert_eq!(roster_on(n, &id).await.len(), 3, "{}: A stays a member", n.name);
        assert_eq!(asked(n).await, ["moderator_vote"], "{}", n.name);
    }
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "hello?" })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.locked")), "{v}");
    let (st, v) = a.post(&of("election/vote"), json!({ "ranks": [b_voice, b_voice] })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (400, &json!("community.ranks_malformed")), "{v}");
    let (st, v) = a.post(&of("election/vote"), json!({ "ranks": [a.person] })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.not_a_candidate")), "a member is named by their key in the room: {v}");

    // A thinks again: one vote at any time. C's second choice decides.
    voted(&a, &id, &[&c_voice]).await;
    voted(&a, &id, &[&a_voice, &b_voice]).await;
    voted(&b, &id, &[&b_voice]).await;
    vote_on(&c, &id, "two voted", |e| e["voted"].as_array().is_some_and(|v| v.len() == 2)).await;
    let (st, v) = c.post(&of("election/decline"), json!({})).await;
    assert_eq!((st.as_u16(), &v["election"]["i_declined"]), (200, &json!(true)), "{v}");
    voted(&c, &id, &[&b_voice, &a_voice]).await;
    let e = vote_on(&b, &id, "B won", |e| e["i_won"] == json!(true)).await;
    assert_eq!((&e["over"], &e["leads"]), (&json!(true), &json!(b_voice)), "{e}");
    assert_eq!(asked(&b).await, ["moderator_won"]);
    let (st, v) = a.post(&of("election/accept"), json!({ "adult": true })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.not_elected")), "{v}");
    let (st, v) = b.post(&of("election/accept"), json!({ "adult": false })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (403, &json!("community.moderator_not_an_adult")), "{v}");
    let (st, v) = b.post(&of("election/accept"), json!({ "adult": true })).await;
    assert_eq!((st.as_u16(), &v["i_moderate"]), (200, &json!(true)), "{v}");
    for n in [&a, &b, &c] {
        vote_on(n, &id, "the vote is over", Value::is_null).await;
        assert_eq!(moderating(n, &id).await["moderators"], json!([b_voice]), "{}", n.name);
        assert!(asked(n).await.is_empty(), "{}", n.name);
    }
    let (st, v) = c.post(&format!("/v1/chat/{id}/messages"), json!({ "body": "here again" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    // B removes it, and holds a second duty with that.
    let said = v["attestation_id"].as_str().expect("its id").to_owned();
    for n in [&a, &b] {
        let there = rooms_support::until(120, || async {
            let _ = n.rooms.read_mail(&n.pen).await;
            reads(n, &id, "here again", 0).await.then_some(())
        })
        .await;
        assert!(there.is_some(), "{} never had it", n.name);
    }
    let (st, v) = b.post(&format!("/v1/chat/{id}/items/{said}/remove"), json!({ "why": "insulting" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    for n in [&a, &b, &c] {
        let two = rooms_support::until(120, || async {
            let _ = n.rooms.read_mail(&n.pen).await;
            let (_, row) = n.get(&format!("/v1/communities/{id}")).await;
            (row["duty_holders"]["takedown"] == json!([b_voice])).then_some(())
        })
        .await;
        assert!(two.is_some(), "{} never read B's second duty", n.name);
    }

    // The others take the duty from B: one of them is not enough.
    let take = of(&format!("moderators/{b_voice}/recall"));
    let (st, v) = b.post(&take, json!({})).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.recall_yourself")), "{v}");
    let (st, v) = a.post(&of(&format!("moderators/{c_voice}/recall")), json!({})).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (409, &json!("community.does_not_moderate")), "{v}");
    let (st, v) = a.post(&take, json!({})).await;
    assert_eq!((st.as_u16(), &v["done"]), (200, &json!(false)), "{v}");
    let heard = rooms_support::until(120, || async {
        let _ = c.rooms.read_mail(&c.pen).await;
        moderating(&c, &id).await["recalls"].as_array()?.first().cloned()
    })
    .await
    .expect("C hears of it");
    assert_eq!((&heard["key_id"], &heard["agreed"], &heard["i_agreed"]), (&json!(b_voice), &json!([a_voice]), &json!(false)), "{heard}");
    assert_eq!(asked(&c).await, ["moderator_recall"]);
    let (st, v) = c.post(&take, json!({})).await;
    assert_eq!((st.as_u16(), &v["done"]), (200, &json!(true)), "{v}");
    for n in [&a, &b, &c] {
        vote_on(n, &id, "there is a vote again", |e| e.is_object()).await;
    }
    // Both duties are gone, and whom they choose now moderates.
    for n in [&a, &b] {
        voted(n, &id, &[&c_voice]).await;
    }
    vote_on(&c, &id, "two voted", |e| e["voted"].as_array().is_some_and(|v| v.len() == 2)).await;
    let e = voted(&c, &id, &[&c_voice]).await;
    assert_eq!(e["i_won"], json!(true), "{e}");
    let (st, v) = c.post(&of("election/accept"), json!({ "adult": true })).await;
    assert_eq!((st.as_u16(), &v["i_moderate"]), (200, &json!(true)), "{v}\n{}", rooms_support::acceptances(&c, &id).await);
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// Everybody hangs up, one calls again and another answers, so the ring stops for the
/// third. Who presses only then comes into that call, and not back into the one that
/// everybody has left (CIRISServer#935).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn who_presses_after_the_ring_was_answered_joins_that_call() {
    use ciris_server::call_routes::JoinBody;
    /// The call that rings at `n`.
    async fn rings(n: &rooms_support::Node) -> Option<String> {
        let (_, v) = n.get("/v1/calls/ringing").await;
        v["ringing"].as_array()?.first()?["call_id"].as_str().map(str::to_owned)
    }
    let ([a, b, c], id, voices) = seated(three_nodes_linked(["ka", "kb", "kc"], 0xa4, true).await).await;
    // Who let them in knows their devices; the two hear of each other in the call.
    let known = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        for v in &voices[1..] {
            a.rooms.node_of_room_key(&id, v).await?;
        }
        Some(())
    })
    .await;
    assert!(known.is_some(), "A never knew their devices; notes {:?}", a.rooms.notes());
    let press = |n: &rooms_support::Node| {
        let (calls, pen, id, name) = (n.rooms.calls(), n.pen.clone(), id.clone(), n.name);
        async move {
            let b = JoinBody { video: false, relay: Some(false), alert: Some("ring".into()), shows: None, video_people: None };
            let v = calls.join(&id, &pen, &b, Vec::new()).await.unwrap_or_else(|e| panic!("{name} pressed call: {e}"));
            v["call_id"].as_str().expect("a call id").to_owned()
        }
    };
    let all_in = |call: String, step: &'static str| {
        let of = [&a, &b, &c].map(|n| (n.rooms.calls(), n.name));
        let id = id.clone();
        async move {
            let ok = rooms_support::until(120, || async {
                of.iter()
                    .all(|(calls, _)| calls.current(&id).is_some_and(|j| hex::encode(j.call_id()) == call && j.others_present().len() == 2))
                    .then_some(())
            })
            .await;
            let now: Vec<_> = of.iter().map(|(calls, n)| (*n, calls.current(&id).map(|j| (hex::encode(&j.call_id()[..6]), j.others_present().len())))).collect();
            assert!(ok.is_some(), "{step}: not all in {call}: {now:?}");
        }
    };

    let first = press(&a).await;
    for n in [&b, &c] {
        assert_eq!(press(n).await, first, "{}", n.name);
    }
    all_in(first.clone(), "the first call").await;
    // C first, while the others are still in it: to C's device that call may go on.
    let hung_up = std::time::Instant::now();
    for n in [&c, &b, &a] {
        assert!(n.rooms.calls().leave_room(&id, "left").await.is_some(), "{} was in no call", n.name);
    }

    let second = press(&a).await;
    assert_ne!(second, first, "everybody has left the first call");
    for n in [&b, &c] {
        let rang = rooms_support::until(20, || async { rings(n).await.filter(|r| *r == second) }).await;
        assert!(rang.is_some(), "{} never rang for the second call", n.name);
    }
    assert_eq!(press(&b).await, second, "B answers");
    let quiet = rooms_support::until(10, || async { rings(&c).await.is_none().then_some(()) }).await;
    assert!(quiet.is_some(), "the ring never stopped at C");
    // As long as a press would count as a coming back into the first call.
    assert!(hung_up.elapsed() < std::time::Duration::from_secs(20), "too slow to prove anything: {:?}", hung_up.elapsed());
    assert_eq!(press(&c).await, second, "C comes into the call that is on");
    all_in(second.clone(), "the second call").await;

    // They hang up before anybody heard anybody, A first, and A calls again: that rings.
    let hang_up = || {
        let of = [&a, &b, &c].map(|n| n.rooms.calls());
        let id = id.clone();
        async move {
            for calls in &of {
                let _ = calls.leave_room(&id, "left").await;
            }
        }
    };
    hang_up().await;
    let short = press(&a).await;
    assert_ne!(short, second, "everybody has left the second call");
    for n in [&b, &c] {
        let rang = rooms_support::until(20, || async { rings(n).await.filter(|r| *r == short) }).await;
        assert!(rang.is_some(), "{} never rang for the short call", n.name);
    }
    for n in [&b, &c] {
        assert_eq!(press(n).await, short, "{}", n.name);
    }
    hang_up().await;
    let again = press(&a).await;
    assert_ne!(again, short, "everybody has left the short call");
    for n in [&b, &c] {
        let rang = rooms_support::until(20, || async { rings(n).await.filter(|r| *r == again) }).await;
        assert!(rang.is_some(), "{} never rang when A called again", n.name);
    }
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// The store takes the rows that close a day of a vote (CIRISVerify#461). While it doesn't,
/// a vote ends only once everybody voted; `true` with the Verify that reads them.
const A_DAY_CAN_END: bool = false;

/// Two of three vote for B, and the third says nothing: after a day B is asked all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_vote_is_over_after_a_day() {
    const HOUR: i64 = 3_600_000;
    let ([a, b, c], id, [_, b_voice, _]) = seated(three_nodes_linked(["da", "db", "dc"], 0x9c, true).await).await;
    let (st, v) = a.post(&format!("/v1/communities/{id}/moderators/lay-down"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    voted(&a, &id, &[&b_voice]).await;
    vote_on(&b, &id, "A voted", |e| e["voted"].as_array().is_some_and(|v| v.len() == 1)).await;
    let e = voted(&b, &id, &[&b_voice]).await;
    assert_eq!((&e["over"], &e["leads"]), (&json!(false), &json!(b_voice)), "C can still vote: {e}");
    let now = chrono::Utc::now().timestamp_millis();
    let began = a.rooms.settle_elections(&a.pen, now).await.expect("A counts a day");
    assert_eq!(began, usize::from(A_DAY_CAN_END), "the store takes these rows now: the constant goes");
    if A_DAY_CAN_END {
        let e = vote_on(&b, &id, "a day is counted", |e| e["ends_at_ms"].is_i64()).await;
        assert!((now + 23 * HOUR..=now + 25 * HOUR).contains(&e["ends_at_ms"].as_i64().unwrap()), "{e}");
        assert_eq!(b.rooms.settle_elections(&b.pen, now).await.expect("B"), 0, "one device counts");
        assert_eq!(a.rooms.settle_elections(&a.pen, now + 23 * HOUR).await.expect("A"), 0, "it is not over");
        assert_eq!(a.rooms.settle_elections(&a.pen, now + 25 * HOUR).await.expect("A"), 1, "it is over");
        vote_on(&b, &id, "B won", |e| e["i_won"] == json!(true)).await;
        let (st, v) = b.post(&format!("/v1/communities/{id}/election/accept"), json!({ "adult": true })).await;
        assert_eq!((st.as_u16(), &v["i_moderate"]), (200, &json!(true)), "{v}");
    }
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home), std::fs::remove_dir_all(&c.home));
}

/// A opens a chat of two with B's person (POST /v1/chat, introduced).
async fn open_chat(a: &rooms_support::Node, b: &rooms_support::Node) -> (axum::http::StatusCode, Value) {
    let (_, k) = b.get("/v1/self/device-rows").await;
    a.post("/v1/chat", json!({"key_id": b.person, "introduction": k["rows_hex"]})).await
}

/// `b` holds the invitation to `id` in its inbox route and accepts it.
async fn accept_on(b: &rooms_support::Node, id: &str) {
    let held = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array().and_then(|l| l.iter().find(|i| i["group_id"] == json!(id)).cloned())
    })
    .await;
    assert!(held.is_some(), "{} never held the invitation to {id}; notes {:?}", b.name, b.rooms.notes());
    let (st, acc) = b.post(&format!("/v1/self/invites/{id}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "accept: {acc}");
}

/// One side of a chat of two leaves; the other reads one member; the next
/// message is not the leaver's; opening the chat again invites the leaver
/// anew, and the chat is theirs again only once they accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_side_of_a_pair_leaves_and_is_invited_back() {
    let [a, b] = two_nodes(["pla", "plb"], 0x7b).await;
    let (st, chat) = open_chat(&a, &b).await;
    assert_eq!(st.as_u16(), 200, "step 1 open: {chat}");
    let id = chat["community_id"].as_str().unwrap().to_owned();
    accept_on(&b, &id).await;
    let two = rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        (count_on(&a, &id).await == Some(2)).then_some(())
    })
    .await;
    assert!(two.is_some(), "step 2: A never seated B; notes {:?}", a.rooms.notes());
    let seen = rooms_support::until(120, || async { lists(&b, &id).await.then_some(()) }).await;
    assert!(seen.is_some(), "step 2: B never listed the chat");
    println!("step 2: the pair is seated");

    let l = left_on(&b, &id, "step 3").await;
    assert_eq!(l["state"], json!("left"), "step 3: {l}");
    let one = rooms_support::until(120, || async { (count_on(&a, &id).await == Some(1)).then_some(()) }).await;
    assert!(one.is_some(), "step 4: A never read B gone; A's notes {:?}", a.rooms.notes());
    let (st, s) = a.post(&format!("/v1/chat/{id}/messages"), json!({"body": "after the leave"})).await;
    assert_eq!(st.as_u16(), 200, "step 5 send: {s}");
    assert!(!opens_on(&b, &id, "after the leave", 30).await, "step 5: B's node opened a message written after B left");
    println!("step 5: A reads one member; A's next message does not open on B's node");

    // A opens the chat again: an invitation, not a rejoin.
    let (st, again) = open_chat(&a, &b).await;
    assert_eq!(st.as_u16(), 200, "step 6 open again: {again}");
    assert_eq!(again["community_id"], json!(id), "step 6: A's pair room is the same room: {again}");
    assert!(again["invitation_id"].is_string(), "step 6: the invitation left: {again}");
    assert!(!lists(&b, &id).await, "step 6: the chat is not B's again until B accepts");
    accept_on(&b, &id).await;
    let two = rooms_support::until(180, || async {
        let _ = b.get("/v1/self/invites").await;
        (count_on(&a, &id).await == Some(2)).then_some(())
    })
    .await;
    assert!(two.is_some(), "step 7: A never seated B again; notes {:?} / {:?}", a.rooms.notes(), b.rooms.notes());
    let back = rooms_support::until(120, || async {
        let (st, v) = b.get(&format!("/v1/communities/{id}")).await;
        (st.as_u16() == 200 && v["is_pair_room"] == json!(true)).then_some(())
    })
    .await;
    assert!(back.is_some(), "step 7: B never read the chat as its pair chat again");
    println!("step 7: B accepted the new invitation and is back in the chat");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// A room still being seated (the invitation accepted, the seat not settled)
/// is left at once: never answered 409 `community.seating`; B's key takes no
/// part in the room after that, and A ends with B not seated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_while_the_seat_is_confirmed_takes_effect_at_once() {
    let [a, b] = two_nodes(["sla", "slb"], 0x7e).await;
    let room = a.rooms.found(&a.pen, "seating", true).await.expect("found");
    let id = room.group.clone();
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");
    let held = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == id)
    })
    .await;
    assert!(held.is_some(), "B never held the invitation");
    b.rooms.answer(&b.pen, &id, true).await.expect("accept");
    // At once: no mail read in between, so the seat is not settled.
    let (st, l) = b.post(&format!("/v1/communities/{id}/leave"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "a leave while seating: {l}");
    assert!(matches!(l["state"].as_str(), Some("left" | "left_here")), "{l}");
    assert!(!lists(&b, &id).await, "gone from B's list at once");
    let (st, t) = b.post(&format!("/v1/chat/{id}/messages"), json!({"body": "x"})).await;
    assert_eq!((st.as_u16(), t["reason_id"].clone()), (404, json!("community.left")), "never community.seating: {t}");
    // Both nodes read their mail for a while: B's key accepts no proposal,
    // and a seat that concluded anyway is resigned.
    let t0 = std::time::Instant::now();
    while t0.elapsed().as_secs() < 60 {
        let _ = b.rooms.read_mail(&b.pen).await;
        let _ = a.rooms.read_mail(&a.pen).await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    let settled = rooms_support::until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let r = roster_on(&a, &id).await;
        (r.len() == 1).then_some(())
    })
    .await;
    assert!(settled.is_some(), "A's roster still seats a key of B's after B left: {:?}; B's notes {:?}", roster_on(&a, &id).await, b.rooms.notes());
    assert!(!lists(&b, &id).await, "the room never came back to B's list");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// CIRISServer#1072 across two nodes: an add of a non-contact is 403
/// `community.not_a_contact`; a person whose node holds the room (its
/// founding, carried by the invitation) but who is not in it reads 403
/// `chat.not_a_member` (the app's CSD-091 card: "you're no longer in this
/// room"); an add of a member already seated is 409 `community.already_member`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_names_its_refusals_and_a_non_member_is_told() {
    let [a, b] = two_nodes(["ra", "rb"], 0x6d).await;
    let (st, room) = a.post("/v1/communities", json!({"name": "contacts only", "private": true})).await;
    assert_eq!(st.as_u16(), 201, "{room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    let (_, k) = b.get("/v1/self/device-rows").await;
    let members = format!("/v1/communities/{id}/members");
    let body = json!({"key_id": b.person, "introduction": k["rows_hex"]});
    let (st, v) = a.post(&members, body.clone()).await;
    assert_eq!((st.as_u16(), v["reason_id"].clone()), (403, json!("community.not_a_contact")), "{v}");

    a.rooms.address_to_contact(&a.pen, &b.person, None).await.expect("A takes B as a contact");
    let (st, v) = a.post(&members, body.clone()).await;
    assert_eq!(st.as_u16(), 202, "a contact is invited: {v}");
    let held = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array().and_then(|l| l.iter().find(|i| i["group_id"] == json!(id)).cloned())
    })
    .await;
    assert!(held.is_some(), "B never held the invitation");
    let holds = rooms_support::until(60, || async { b.rooms.view(&id).await.ok().flatten() }).await;
    assert!(holds.is_some(), "B's node never presented the room from the invitation's founding");
    let (st, t) = b.get(&format!("/v1/chat/{id}/messages")).await;
    assert_eq!((st.as_u16(), t["reason_id"].clone()), (403, json!("chat.not_a_member")), "{t}");
    assert_eq!(
        t["error"],
        json!("You are not a member of this conversation, so this device can't show it to you."),
        "the client's English: {t}"
    );

    let (st, acc) = b.post(&format!("/v1/self/invites/{id}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{acc}");
    // A knows B is in the room once B's binding is opened on A's node.
    let known = rooms_support::until(180, || async {
        let _ = b.get("/v1/self/invites").await;
        let (st, v) = a.get(&format!("/v1/communities/{id}")).await;
        let found = st.as_u16() == 200
            && v["members"].as_array().is_some_and(|l| l.iter().any(|m| m["person"] == json!(b.person)));
        found.then_some(())
    })
    .await;
    assert!(known.is_some(), "A never named B behind a seated key; A's notes {:?}", a.rooms.notes());
    let (st, v) = a.post(&members, body).await;
    assert_eq!((st.as_u16(), v["reason_id"].clone()), (409, json!("community.already_member")), "{v}");
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The one invitation `a` lists as sent for `room`, with its state.
async fn sent_on(a: &rooms_support::Node, room: &str) -> Value {
    let (st, v) = a.get(&format!("/v1/communities/{room}/invites")).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let l = v["invites"].as_array().expect("invites").clone();
    assert!(l.len() <= 1, "one person was invited, so one row: {v}");
    l.into_iter().next().unwrap_or(Value::Null)
}

/// `sent_on` until its state is `want`, both nodes reading their mail.
async fn sent_becomes(a: &rooms_support::Node, b: &rooms_support::Node, room: &str, want: &str) -> Value {
    let got = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let _ = a.rooms.read_mail(&a.pen).await;
        let v = sent_on(a, room).await;
        (v["state"] == json!(want)).then_some(v)
    })
    .await;
    match got {
        Some(v) => v,
        None => panic!("A's invitation never became {want}: {}; A's notes {:?}", sent_on(a, room).await, a.rooms.notes()),
    }
}

/// 0.7.9 (CIRISServer#1109, CSD-106): whoever invites sees what became of it,
/// the invited person sees who invites, and after a no a NEW invitation to the
/// group is shown (CC 3.1.3.2: "Asking again is a new proposal"). Through 0.7.8
/// the list was empty, a group's invitation named only a room key, and a
/// declined inviter's later proposals were dropped unseen. In a chat of two
/// they still are (`rooms::leave::tests`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_is_told_and_a_new_invitation_is_shown() {
    let [a, b] = two_nodes(["da", "db"], 0x6a).await;
    let room = a.rooms.found(&a.pen, "declined", true).await.expect("found");
    let id = room.group.clone();
    assert!(sent_on(&a, &id).await.is_null(), "nobody is invited yet");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");
    let first = sent_on(&a, &id).await;
    assert_eq!(first["state"], json!("pending"), "{first}");
    assert_eq!(first["invitee_key_id"], json!(b.person), "{first}");
    assert_eq!(first["proposer_key_id"], json!(a.person), "{first}");
    assert!(first["expires_at"].as_str() > first["proposed_at"].as_str(), "{first}");

    // B is told who invites once it is proven to be from them: it takes a node
    // that is known to be A's. Before that it is a claim, said apart.
    let listed = || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        let _ = a.rooms.read_mail(&a.pen).await;
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array()?.iter().find(|i| i["group_id"] == json!(id)).cloned()
    };
    let claim = rooms_support::until(90, &listed).await.expect("B lists the invitation");
    assert_eq!(claim["claims_to_be"], json!(a.person), "{claim}");
    assert!(claim["inviter_proven"].is_null() && claim["inviter_person"].is_null(), "named before the proof: {claim}");
    ciris_server::auth::ownership::promote_owner_binding_to_federation(&a.engine, a.pen.signer(), &a.node_key)
        .await
        .expect("A announces its node");
    let named = rooms_support::until(120, || async {
        let row = listed().await?;
        (row["inviter_proven"] == json!(true)).then_some(row)
    })
    .await;
    assert!(named.is_some(), "never proven to be from A: {:?}; B's notes {:?}", listed().await, b.rooms.notes());
    assert_eq!(named.unwrap()["inviter_person"], json!(a.person));

    let (st, d) = b.post(&format!("/v1/self/invites/{id}/decline"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "decline: {d}");
    assert!(b.rooms.invitations().await.unwrap().iter().all(|i| i.room != id), "the declined invitation is gone");
    let no = sent_becomes(&a, &b, &id, "declined").await;
    assert_eq!(no["proposal_id"], first["proposal_id"], "{no}");

    // A asks again: a NEW proposal, and it takes the place of the first.
    let view = a.rooms.view(&id).await.unwrap().expect("A holds the room");
    a.rooms.invite(&view, &a.pen, b.pen.iss(), &intro).await.expect("the second invitation leaves");
    let second = sent_on(&a, &id).await;
    assert_eq!(second["state"], json!("pending"), "{second}");
    assert_ne!(second["proposal_id"], first["proposal_id"], "{second}");
    let again = rooms_support::until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == id)
    })
    .await;
    assert!(again.is_some(), "a new invitation after a no was not shown; B's notes {:?}", b.rooms.notes());
    let (st, acc) = b.post(&format!("/v1/self/invites/{id}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "{acc}");
    sent_becomes(&a, &b, &id, "joined").await;
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}
