//! 0.6: POST /v1/chat opens ONE two-person room per pair across two nodes.
//!
//! A opens a chat with B without B's introduction: the room is held and the
//! answer names why the invitation did not leave (or it left). A opens again
//! with the introduction: the SAME room, re-invited. B's inbox shows a pair
//! room naming A. B opens a chat with A: that accepts A's invitation (the
//! same room); a third open by A answers already_member, no send.
//!
//! `timeout 1500 cargo test --test chat_pair_two_node_v62 -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};

#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use serde_json::json;

/// One at a time. Each test boots two nodes in THIS process, and a node
/// keeps process-wide state (its owner-seed location, its wire identity, the
/// current mesh): two tests overlapping answered 403
/// `community.author_signer_unavailable` ("Key not found: mldsa65.seed")
/// on whichever lost the race. A production process is one node.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// Both announce their nodes, as the first-run wizard does, and each comes to
/// read whose the other's is (0.7.7: an invitation's claim is proven first).
async fn both_announced(a: &rooms_support::Node, b: &rooms_support::Node) {
    for n in [a, b] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .unwrap_or_else(|e| panic!("{} announces its node: {e}", n.name));
    }
    for (at, of) in [(a, b), (b, a)] {
        let known = rooms_support::until(90, || async {
            let dir = at.engine.federation_directory();
            let owner = ciris_server::auth::ownership::owner_of(dir.as_ref(), &of.node_key).await.ok().flatten();
            (owner.as_deref() == Some(of.person.as_str())).then_some(())
        })
        .await;
        assert!(known.is_some(), "{} never read whose node {}'s is", at.name, of.name);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_pair_room_per_person() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a_listen.port() {
        pb = free_port();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("a", 0x61, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("b", 0x62, Some((b_listen, vec![a_listen]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "step 0: no attributed link between A and B within 120 s");
    both_announced(&a, &b).await;

    // 0. A chat with oneself is refused, dry or not.
    for dry in [true, false] {
        let (st, me) = a.post("/v1/chat", json!({"key_id": a.person, "dry_run": dry})).await;
        assert_eq!(st.as_u16(), 400, "step 0 self: {me}");
        let (st, me) = a.post("/v1/chat", json!({"key_id": a.node_key, "dry_run": dry})).await;
        assert_eq!(st.as_u16(), 400, "step 0 own node: {me}");
    }
    // 0. A dry run writes nothing and says it would found.
    let (st, dry) = a.post("/v1/chat", json!({"key_id": b.person, "dry_run": true})).await;
    assert_eq!(st.as_u16(), 200, "step 0: {dry}");
    assert_eq!(dry["state"], json!("would_found"), "step 0: {dry}");
    assert!(dry["community_id"].is_null(), "step 0: {dry}");

    // 1. A opens a chat with B, no introduction.
    let (st, first) = a.post("/v1/chat", json!({"key_id": b.person})).await;
    assert_eq!(st.as_u16(), 200, "step 1: {first}");
    assert_eq!(first["freshly_created"], json!(true), "step 1: {first}");
    let room = first["community_id"].as_str().unwrap().to_owned();
    // Exactly one of: the invitation left, or the answer says why it didn't.
    let left = !first["invitation_id"].is_null();
    let refused = &first["invitation_refused"];
    assert!(
        left != !refused.is_null(),
        "step 1: invitation_id and invitation_refused must be exactly one: {first}"
    );
    if !left {
        assert!(refused["reason_id"].as_str().is_some_and(|r| !r.is_empty()), "step 1: {first}");
    }
    println!("step 1: room {room}; invitation left={left} refused={refused}");

    // 2. A opens again, with B's introduction: the SAME room, re-invited.
    let (st, k) = b.get("/v1/self/device-rows").await;
    assert_eq!(st.as_u16(), 200, "{k}");
    let (st, second) = a
        .post("/v1/chat", json!({"key_id": b.person, "introduction": k["rows_hex"]}))
        .await;
    assert_eq!(st.as_u16(), 200, "step 2: {second}");
    assert_eq!(second["community_id"], json!(room), "step 2: a second open founded another room: {second}");
    assert_eq!(second["freshly_created"], json!(false), "step 2: {second}");
    assert!(!second["invitation_id"].is_null(), "step 2: the re-invitation did not leave: {second}");
    println!("step 2: same room, re-invited");

    // 3. B's inbox: a pair room naming A.
    let got = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"]
            .as_array()
            .and_then(|l| l.iter().find(|i| i["group_id"] == json!(room)).cloned())
    })
    .await
    .expect("step 3: B's inbox never held the invitation");
    assert_eq!(got["is_pair_room"], json!(true), "step 3: {got}");
    assert_eq!(got["claims_to_be"], json!(a.person), "step 3: {got}");
    println!("step 3: B holds a pair invitation from A");

    // 4. B presses "open chat" on A: that accepts A's invitation (no second
    // room); once seated, a third open by A sends nothing.
    let (st, dry) = b.post("/v1/chat", json!({"key_id": a.person, "dry_run": true})).await;
    assert_eq!(st.as_u16(), 200, "step 4 dry: {dry}");
    assert_eq!(dry["state"], json!("would_accept"), "step 4 dry: {dry}");
    assert_eq!(dry["community_id"], json!(room), "step 4 dry: {dry}");
    let (st, acc) = b.post("/v1/chat", json!({"key_id": a.person})).await;
    assert_eq!(st.as_u16(), 200, "step 4 B opens: {acc}");
    assert_eq!(acc["state"], json!("accepted"), "step 4: B's open must accept A's invitation: {acc}");
    assert_eq!(acc["community_id"], json!(room), "step 4: {acc}");
    let seated = rooms_support::until(90, || async {
        let _ = b.get("/v1/self/invites").await;
        let (_, v) = a.get(&format!("/v1/communities/{room}")).await;
        (v["member_count"].as_u64() == Some(2)).then_some(())
    })
    .await;
    assert!(seated.is_some(), "step 4: A never seated B");
    let (_, dry) = a.post("/v1/chat", json!({"key_id": b.person, "dry_run": true})).await;
    assert_eq!(dry["state"], json!("already_member"), "step 4 dry: {dry}");
    let (st, third) = a.post("/v1/chat", json!({"key_id": b.person})).await;
    assert_eq!(st.as_u16(), 200, "step 4: {third}");
    assert_eq!(third["community_id"], json!(room), "step 4: {third}");
    assert_eq!(third["already_member"], json!(true), "step 4: {third}");
    assert!(third["invitation_id"].is_null() && third["invitation_refused"].is_null(), "step 4: {third}");
    println!("step 4: a third open answers already_member");

    // 5. The room row names the pair on both sides, and the pair is never
    // widened: a third person would read the chat.
    for (who, n, other) in [("A", &a, &b.person), ("B", &b, &a.person)] {
        let (st, row) = n.get(&format!("/v1/communities/{}", room)).await;
        assert_eq!(st.as_u16(), 200, "step 5 {who}: {row}");
        let row = if row.get("community_id").is_some() { row } else { row["data"].clone() };
        assert_eq!(row["is_pair_room"], json!(true), "step 5 {who}: {row}");
        assert_eq!(row["is_notes_room"], json!(false), "a chat is no notes room: {row}");
        assert_eq!(row["chat_with"], json!(other), "step 5 {who}: {row}");
    }
    let (st, wide) = a
        .post(
            &format!("/v1/communities/{}/members", room),
            json!({"key_id": "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
        )
        .await;
    assert_eq!(st.as_u16(), 409, "step 5: {wide}");
    assert_eq!(wide["reason_id"], json!("community.pair_room_fixed"), "step 5: {wide}");
    println!("step 5: the pair room names its contact and refuses a third member");

    // 6. Each reads what the other said, with its body (Client 12-05 F4: B
    // listed A's message with body null, unopened_reason malformed_body).
    for (who, from, to, text) in [("A→B", &a, &b, "hello pair B"), ("B→A", &b, &a, "hello pair A")] {
        let (st, s) = from.post(&format!("/v1/chat/{room}/messages"), json!({"body": text})).await;
        assert_eq!(st.as_u16(), 200, "step 6 {who} send: {s}");
        // The sender's own words name the sender (author_person), beside
        // the room key (author).
        let (_, mine) = from.get(&format!("/v1/chat/{room}/messages")).await;
        let own = mine["messages"].as_array().and_then(|l| l.iter().find(|m| m["body"].as_str() == Some(text)).cloned());
        let own = own.unwrap_or_else(|| panic!("step 6 {who}: the sender does not read its own words: {mine}"));
        assert_eq!(own["author_person"], json!(from.person), "step 6 {who}: {own}");
        assert_ne!(own["author"], own["author_person"], "step 6 {who}: the room key is not the person: {own}");
        let read = rooms_support::until(90, || async {
            let (st, t) = to.get(&format!("/v1/chat/{room}/messages")).await;
            (st.as_u16() == 200
                && t["messages"].as_array().is_some_and(|l| l.iter().any(|m| m["body"].as_str() == Some(text))))
            .then_some(())
        })
        .await;
        let (_, t) = to.get(&format!("/v1/chat/{room}/messages")).await;
        if read.is_none() {
            // Why: persist serves a room row's disclosures to a peer node
            // owned in-room by an audience room key (`may_receive`), and the
            // receiver keeps them from such a sender.
            let id = s["attestation_id"].as_str().or_else(|| s["id"].as_str()).unwrap_or_default().to_owned();
            let rid = hex::decode(&id)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .map(ciris_persist::federation::edition2::names::RowId);
            let mut why = format!("sent {s}; row {id}");
            if let Some(rid) = rid {
                for (label, on, peer) in [("sender serves receiver", from, &to.node_key), ("receiver keeps from sender", to, &from.node_key)] {
                    let mr = ciris_persist::ask::audience::may_receive(on.engine.federation_directory().as_ref(), &rid, peer).await;
                    let opened = on.engine.row_payload_opened(&rid).await.map(|o| {
                        o.map(|v| {
                            let b = v.get_text("body").cloned();
                            let mut s = format!("{b:?}");
                            s.truncate(400);
                            s
                        })
                    });
                    why.push_str(&format!("\n  {label}: may_receive({}) = {mr:?}; opened here = {opened:?}", peer));
                }
            }
            panic!("step 6 {who}: the reader never opened the body: {t}\n{why}");
        }
    }
    println!("step 6: each reads the other's words");
}

/// Both people open the chat at once (each with the other's introduction),
/// so each node founds its own room before the other's invitation lands.
/// The lower room id wins on both sides (`settle_pair_races`): both end
/// `already_member` of ONE room, and the losing invitation shows
/// `superseded`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_open_at_once_settle_on_one_room() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a_listen.port() {
        pb = free_port();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("a", 0x71, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("b", 0x72, Some((b_listen, vec![a_listen]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "no attributed link between A and B within 120 s");
    both_announced(&a, &b).await;
    let (_, ka) = a.get("/v1/self/device-rows").await;
    let (_, kb) = b.get("/v1/self/device-rows").await;

    let (ra, rb) = tokio::join!(
        a.post("/v1/chat", json!({"key_id": b.person, "introduction": kb["rows_hex"]})),
        b.post("/v1/chat", json!({"key_id": a.person, "introduction": ka["rows_hex"]})),
    );
    assert_eq!(ra.0.as_u16(), 200, "A opens: {}", ra.1);
    assert_eq!(rb.0.as_u16(), 200, "B opens: {}", rb.1);
    println!("A: {} ({:?})  B: {} ({:?})", ra.1["community_id"], ra.1.get("state"), rb.1["community_id"], rb.1.get("state"));

    let one = rooms_support::until(120, || async {
        let _ = a.get("/v1/self/invites").await;
        let _ = b.get("/v1/self/invites").await;
        let (_, da) = a.post("/v1/chat", json!({"key_id": b.person, "dry_run": true})).await;
        let (_, db) = b.post("/v1/chat", json!({"key_id": a.person, "dry_run": true})).await;
        (da["state"] == json!("already_member")
            && db["state"] == json!("already_member")
            && da["community_id"] == db["community_id"])
            .then(|| da["community_id"].clone())
    })
    .await;
    assert!(one.is_some(), "the two opens never settled on one seated room");
    let room = one.unwrap();
    if ra.1["community_id"] != rb.1["community_id"] {
        let lower = std::cmp::min(ra.1["community_id"].as_str().unwrap(), rb.1["community_id"].as_str().unwrap());
        assert_eq!(room, json!(lower), "the kept room must be the lower id");
        println!("raced: two rooms founded, settled on the lower {lower}");
        // Neither room list shows the losing room.
        let higher = std::cmp::max(ra.1["community_id"].as_str().unwrap(), rb.1["community_id"].as_str().unwrap()).to_owned();
        for n in [&a, &b] {
            let (_, l) = n.get("/v1/communities").await;
            let ids: Vec<&str> = l["communities"].as_array().unwrap().iter().filter_map(|c| c["community_id"].as_str().or_else(|| c["id"].as_str())).collect();
            assert!(!ids.contains(&higher.as_str()), "{}: the losing room is still listed: {l}", n.name);
        }
    } else {
        println!("no race this run: one open accepted the other's invitation");
    }
}

/// CIRISServer#921: an invite needs no by-hand introduction. B added A as a
/// contact (A's code), which addresses B's owner binding and device
/// occurrence to A's person (CC 6.1.9; persist's `may_receive` serves an
/// addressed row to that person's nodes). A's invite then asks B's node for
/// B's rows (edge `fetch_person`) and the invitation leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_finds_the_invitees_rows_without_an_introduction() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a_listen.port() {
        pb = free_port();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("a921", 0x63, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("b921", 0x64, Some((b_listen, vec![a_listen]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "no attributed link between A and B within 120 s");

    // A has announced its node, as the first-run wizard does (the owner
    // binding at federation): B's node can then read that A's node is A's,
    // which is how persist decides an addressed row may be served to it.
    ciris_server::auth::ownership::promote_owner_binding_to_federation(&a.engine, a.pen.signer(), &a.node_key)
        .await
        .expect("A announces its node");
    let knows = rooms_support::until(90, || async {
        let dir = b.engine.federation_directory();
        (ciris_server::auth::ownership::owner_of(dir.as_ref(), &a.node_key).await.ok().flatten().as_deref()
            == Some(a.person.as_str()))
        .then_some(())
    })
    .await;
    assert!(knows.is_some(), "B's node never read that A's node is A's (the announced owner binding did not arrive)");

    // B takes A as a contact: what `POST /v1/contacts` does with B's pen
    // after recording the code (`RoomsHost::address_to_contact`). The route
    // itself is not driven here: two nodes in one test process share the
    // process's current mesh, so A's `GET /v1/self/contact-code` would name
    // B's node. The route is covered by the two-app run.
    assert!(b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("B addresses its device rows to A"));
    assert!(!b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("again"), "once per contact");

    let (st, first) = a.post("/v1/chat", json!({"key_id": b.person})).await;
    assert_eq!(st.as_u16(), 200, "{first}");
    assert!(!first["invitation_id"].is_null(), "#921: the invitation must leave with no introduction: {first}");
    let room = first["community_id"].as_str().unwrap().to_owned();

    // B accepts from the INBOX (not through "open chat"): the room is B's
    // pair chat with A all the same, and B's own "open chat" founds no
    // second room (Client 12-05: the invitee read is_pair_room false).
    let held = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array().and_then(|l| l.iter().find(|i| i["group_id"] == json!(room)).cloned())
    })
    .await
    .expect("B's inbox never held the invitation");
    assert!(held["expires_at"].is_string(), "the inbox entry says when its proposal closes: {held}");
    let (st, acc) = b.post(&format!("/v1/self/invites/{room}/accept"), json!({})).await;
    assert_eq!(st.as_u16(), 200, "B accepts from the inbox: {acc}");
    let seated = rooms_support::until(90, || async {
        let _ = a.get("/v1/self/invites").await;
        let (st, v) = b.get(&format!("/v1/communities/{room}")).await;
        let v = if v.get("community_id").is_some() { v } else { v["data"].clone() };
        (st.as_u16() == 200 && v["member_count"].as_u64() == Some(2)).then_some(v)
    })
    .await
    .expect("B never read the room with two members");
    assert_eq!(seated["is_pair_room"], json!(true), "B's side: {seated}");
    assert_eq!(seated["chat_with"], json!(a.person), "B's side: {seated}");
    let members = seated["members"].as_array().expect("members");
    assert_eq!(members.iter().filter(|m| m["is_me"] == json!(true)).count(), 1, "{seated}");
    let (st, dry) = b.post("/v1/chat", json!({"key_id": a.person, "dry_run": true})).await;
    assert_eq!(st.as_u16(), 200, "{dry}");
    assert_eq!(dry["state"], json!("already_member"), "B's open chat founds no second room: {dry}");
    assert_eq!(dry["community_id"], json!(room), "{dry}");

    // CIRISServer#956 (CC 2.6.8): B ends A as a contact, as
    // `DELETE /v1/contacts/{A}` does with B's pen. The binding addressed to A
    // is no longer live on B's node, the end is read, and adding A again
    // writes the rows again (the mark that they were addressed is cleared).
    let dir = b.engine.federation_directory();
    let to_a = |cs: Vec<ciris_persist::ask::person::Contact>| cs.into_iter().filter(|c| c.contact == a.person).count();
    let before = ciris_persist::ask::person::contacts_of(dir.as_ref(), &b.person).await.expect("B's contacts");
    assert_eq!(to_a(before), 1, "B's node holds one live binding addressed to A");
    let ended = b.rooms.end_contact(&b.pen, &a.person).await.expect("B ends the contact");
    assert!(ended >= 1, "at least the addressed binding is ended: {ended}");
    let after = ciris_persist::ask::person::contacts_of(dir.as_ref(), &b.person).await.expect("B's contacts");
    assert_eq!(to_a(after), 0, "no live binding addressed to A after the end");
    let ends = b.rooms.contact_ends(&b.person).await.expect("the ends are read");
    assert!(ends.latest.contains_key(&a.person), "the end of the binding to A is read: {ends:?}");
    assert!(
        b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("again"),
        "adding A again writes the rows again"
    );
    let again = ciris_persist::ask::person::contacts_of(dir.as_ref(), &b.person).await.expect("B's contacts");
    assert_eq!(to_a(again), 1, "A is B's contact again");
}

/// The withdrawn rows of B's node that end a binding of it (`withdraws`
/// rows whose `sub` is the node), by row id.
async fn withdrawals_about(n: &rooms_support::Node, node: &str) -> Vec<ciris_persist::federation::edition2::names::RowId> {
    use ciris_persist::ask::rows::{load_row, rows_about, Loaded};
    let dir = n.engine.federation_directory();
    let mut out = Vec::new();
    for id in rows_about(dir.as_ref(), node).await.unwrap_or_default() {
        if let Ok(Loaded::Row(r)) = load_row(dir.as_ref(), &id).await {
            if r.row_type == "withdraws" {
                out.push(id);
            }
        }
    }
    out
}

/// CIRISServer#956 round 2 (persist 63.3.1, CC 2.6.7, CC 2.4.1.1): removing
/// a contact is the WITHDRAWAL of each owner binding addressed to it. It
/// carries the binding's `for_key_id`, so it reaches the person's own nodes
/// and the contact's node, and nobody else.
///
/// Three nodes: A (the contact), B (the person who removes A), C (a stranger
/// linked to A). B addresses its rows to A and A holds B's binding; B ends
/// A; A stops reading B as a person who addressed it; C never holds the
/// withdrawal. Then an end written the old way (the owner's revocation, by a
/// test build of 0.7.7) is still read as an end: persist's `contact_ends`
/// lists both kinds. Adding A again works after each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_contact_ends_at_the_contact_and_no_stranger_gets_it() {
    use ciris_persist::ask::person::EndedBy;
    let _serial = ONE_AT_A_TIME.lock().await;
    let a_listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut ports = vec![a_listen.port()];
    let mut next = || loop {
        let p = free_port();
        if !ports.contains(&p) {
            ports.push(p);
            return p;
        }
    };
    let b_listen: SocketAddr = format!("127.0.0.1:{}", next()).parse().unwrap();
    let c_listen: SocketAddr = format!("127.0.0.1:{}", next()).parse().unwrap();
    let a = rooms_support::node("a956", 0x71, Some((a_listen, Vec::new()))).await;
    let b = rooms_support::node("b956", 0x72, Some((b_listen, vec![a_listen]))).await;
    let c = rooms_support::node("c956", 0x73, Some((c_listen, vec![a_listen]))).await;
    for n in [&a, &b, &c] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
    }
    let (ma, mb, mc) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap(), c.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb, mc) = (ma.clone(), mb.clone(), mc.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak) && mc.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "A, B and C did not link within 120 s");
    // Both nodes are announced, as the first-run wizard does (and the
    // harness's `codes` stage). A's announce is what this setup needs: B's
    // node serves a row addressed to A only to a node it reads as A's
    // (persist `may_receive`: the peer node's one live owner is a key in the
    // row's audience), and it reads A's node as A's from A's owner binding
    // at `federation`. B's announce lets A read B's node as B's.
    for n in [&a, &b] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .unwrap_or_else(|e| panic!("{} announces its node: {e}", n.name));
    }
    let knows = rooms_support::until(90, || async {
        let (da, db) = (a.engine.federation_directory(), b.engine.federation_directory());
        let a_is_as = ciris_server::auth::ownership::owner_of(db.as_ref(), &a.node_key).await.ok().flatten().as_deref()
            == Some(a.person.as_str());
        let b_is_bs = ciris_server::auth::ownership::owner_of(da.as_ref(), &b.node_key).await.ok().flatten().as_deref()
            == Some(b.person.as_str());
        (a_is_as && b_is_bs).then_some(())
    })
    .await;
    assert!(knows.is_some(), "A and B never read each other's node as its person's (the announced bindings did not arrive)");

    // B takes A as a contact; A holds B's binding addressed to it.
    assert!(b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("B addresses its rows to A"));
    let addressed_to_a = |n: &rooms_support::Node| {
        let (rooms, me, who) = (n.rooms.clone(), a.person.clone(), b.person.clone());
        async move { rooms.inbound_contact_bindings(&me).await.map(|v| v.iter().any(|(r, ..)| *r == who)).unwrap_or(false) }
    };
    let held = rooms_support::until(90, || async {
        let _ = a.rooms.fetch_person_rows(&b.person).await;
        addressed_to_a(&a).await.then_some(())
    })
    .await;
    assert!(held.is_some(), "A never held B's binding addressed to A");

    // B removes A: a withdrawal, carrying A as its addressee.
    let ended = b.rooms.end_contact(&b.pen, &a.person).await.expect("B ends the contact");
    assert!(ended >= 1, "at least the addressed binding is withdrawn: {ended}");
    let withdrawn = withdrawals_about(&b, &b.node_key).await;
    assert!(!withdrawn.is_empty(), "B's node holds the withdrawal of its binding");
    let ends = b.engine.contact_ends(&b.person).await.expect("B's ends");
    assert!(
        ends.ends.iter().any(|e| e.contact == a.person && e.how == EndedBy::Withdrawal),
        "persist reads the removal as a withdrawal: {ends:?}"
    );

    // The contact's node stops reading B as someone who addressed it.
    let gone = rooms_support::until(90, || async {
        let _ = a.rooms.fetch_person_rows(&b.person).await;
        (!addressed_to_a(&a).await).then_some(())
    })
    .await;
    assert!(gone.is_some(), "A still reads B's binding addressed to it as live after the withdrawal");
    for id in &withdrawn {
        assert!(
            !a.engine.federation_directory().edition2_voices(id).await.unwrap_or_default().is_empty(),
            "the contact's node holds the withdrawal {id:?}"
        );
    }
    // The stranger never gets it (persist's door refuses an addressed row to
    // a third node: `federation_addressed_not_recipient`).
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    for id in &withdrawn {
        assert!(
            c.engine.federation_directory().edition2_voices(id).await.unwrap_or_default().is_empty(),
            "a stranger's node holds the withdrawal {id:?}"
        );
    }

    // Adding A again works: the rows are written again and A is B's contact.
    assert!(b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("again"), "adding A again writes the rows");
    let dir = b.engine.federation_directory();
    let live: Vec<_> = ciris_persist::ask::person::contacts_of(dir.as_ref(), &b.person)
        .await
        .expect("B's contacts")
        .into_iter()
        .filter(|x| x.contact == a.person)
        .collect();
    assert_eq!(live.len(), 1, "A is B's contact again: {live:?}");

    // The owner's revocation of a binding ends a DEVICE (Start over signs it,
    // `owner_binding_ends`), not a contact: persist lists it among the ends,
    // and this server leaves it out of "when did the person remove them", or
    // resetting one device would drop the contacts on every other.
    let bound = &live[0];
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let d = ciris_persist::ask::produce::revoke_owner_binding(
        &b.pen.pen,
        &ciris_persist::ask::produce::KeyRevocation {
            revoked_key: &bound.node,
            revoked_after_ms: None,
            placement: ciris_persist::ask::produce::GrantPlacement::Federation,
            cites: &[],
            trusted_through: &[],
            asserted_at_ms: now,
        },
        &bound.binding.0,
    )
    .expect("revocation draft");
    let st = b.pen.sign(&d).await.expect("B signs");
    b.engine.put_edition2_statement(&st, None).await.expect("kept");
    let ends = b.engine.contact_ends(&b.person).await.expect("B's ends");
    let kinds: Vec<EndedBy> = ends.ends.iter().filter(|e| e.contact == a.person).map(|e| e.how).collect();
    assert!(kinds.contains(&EndedBy::Withdrawal) && kinds.contains(&EndedBy::Revocation), "both kinds are ends: {ends:?}");
    let read = b.rooms.contact_ends(&b.person).await.expect("read");
    assert!(
        read.latest.get(&a.person).is_some_and(|t| *t < now),
        "the latest removal is the withdrawal before it, not the device's end at {now}: {:?}",
        read.latest
    );
    // And adding again still works after such an end (the removal route
    // clears the addressed mark; done here as it does).
    b.rooms.set_contacts_removed(&b.person, std::slice::from_ref(&a.person), true).await.expect("removed");
    b.rooms.set_contacts_removed(&b.person, std::slice::from_ref(&a.person), false).await.expect("added again");
    assert!(b.rooms.address_to_contact(&b.pen, &a.person, None).await.expect("again"), "adding A again after a revocation");
}
