//! A call across two nodes on loopback, in process, on real persist stores
//! and edge's call wire, shaping OFF.
//!
//! `a_call_across_two_nodes_below_the_owner_gate`: the server's call code end
//! to end (`ciris_server::call_routes::Calls` with each person's own pen,
//! below the HTTP owner gate). A founds a private room and seats B as the
//! rooms code allows (invitation, accepted answer, A's widening); A opens a
//! call (edge `CallWire::join`, which founds the call's own MLS group, the
//! `chat:call:v1` call row, the ring as a sealed RoomBody envelope to B's
//! room key); B hears `call_ringing`; B joins and is let into the group; A
//! publishes video and B opens it, so B holds the group's key; A ends.
//!
//! The media keys come from the call's group only (0.7.2): no test port can
//! stand in for them, so a wire-only run with fixed keys is edge's own test.
//!
//! `timeout 1500 cargo test --test calls_two_node_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ciris_persist::federation::FederationDirectory as _;

fn two_addrs() -> (SocketAddr, SocketAddr) {
    let at = rooms_support::addrs(2);
    (at[0], at[1])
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

/// (1) The server's call code end to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_across_two_nodes_below_the_owner_gate() {
    use ciris_server::call_routes::JoinBody;
    let (al, bl) = two_addrs();
    let a = rooms_support::node("ca", 0x71, Some((al, Vec::new()))).await;
    let b = rooms_support::node("cb", 0x72, Some((bl, vec![al]))).await;
    assert!(linked(&a, &b).await, "step 0: no attributed link between A and B within 120 s");
    println!("step 0: linked");

    // 1. A founds a private room; B is invited and accepts.
    let room = a.rooms.found(&a.pen, "call room", true).await.expect("step 1: found");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows (its device occurrence carries the room-binding key)");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("step 1: invite");
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "step 1: B never held the invitation");
    b.rooms.answer(&b.pen, &room.group, true).await.expect("step 1: accept");
    let seated = rooms_support::until(45, || async {
        // Kernel 0.6: a private room seats B's room key through B's
        // acceptance of A's proposal OF that key, a second mail round.
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    let b_view_raw = b.rooms.view(&room.group).await;
    let founding_on_b = b
        .engine
        .federation_directory()
        .edition2_voices(&room.founding)
        .await
        .map(|v| v.len());
    let b_view_said = format!("{b_view_raw:?}");
    println!("step 1: B's view: {b_view_said}; B holds the founding statement: {founding_on_b:?}");
    let b_view = b_view_raw.ok().flatten();
    let b_voice = match &b_view {
        Some(v) => b.rooms.voice_kem(v, b.pen.iss()).await.map(|(k, _)| k),
        None => None,
    };
    println!(
        "step 1: room {}; A's roster seats B: {}; B's voice {:?}; B's view of the roster: {:?}",
        room.group,
        seated.as_ref().is_some_and(|v| v.roster.len() == 2),
        b_voice,
        b_view.as_ref().map(|v| v.roster.clone())
    );

    // 1b. Rev 10: the room-binding flows run both ways (claim, challenge,
    // confirmation over the mailbox); each node resolves the other's room
    // key to its node only through the binding it opened and the room key's
    // in-room owner binding.
    let seated = seated.unwrap_or_else(|| panic!("step 1: A never seated B; A's notes {:?}", a.rooms.notes()));
    let a_voice = a.rooms.speaker(&seated, a.pen.iss()).await.unwrap().expect("A's voice");
    let b_on_roster = seated.roster.iter().find(|k| **k != a_voice).cloned().expect("B's voice on A's roster");
    let bound = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let _ = b.rooms.read_mail(&b.pen).await;
        let on_a = a.rooms.node_of_room_key(&room.group, &b_on_roster).await?;
        let on_b = b.rooms.node_of_room_key(&room.group, &a_voice).await?;
        Some((on_a, on_b))
    })
    .await;
    let (on_a, on_b) = bound.unwrap_or_else(|| {
        panic!("step 1b: the bindings did not resolve both ways; A's notes {:?}; B's notes {:?}", a.rooms.notes(), b.rooms.notes())
    });
    assert_eq!(on_a, b.node_key, "step 1b: B's room key reaches B's node on A");
    assert_eq!(on_b, a.node_key, "step 1b: A's room key reaches A's node on B");
    println!("step 1b: bindings opened both ways");

    // 2. A opens the call: edge join, the call row, the ring to the roster.
    let mut b_ring = b.rooms.calls().ring_events();
    let ca = a.rooms.calls();
    let joined = ca
        .join(
            &room.group,
            &a.pen,
            &JoinBody {
                video: true,
                relay: Some(false),
                alert: Some("ring".into()),
                shows: None,
                video_people: None,
            },
            Vec::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("step 2: A could not open the call: {e}"));
    let ja = ca.current(&room.group).expect("A's call");
    println!(
        "step 2: A opened call {} (call row {:?}, state {})",
        joined["call_id"], ja.call_row(), joined["state"]
    );
    assert!(ja.call_row().is_some(), "step 2: the chat:call:v1 call row was not written");
    let rows = ca.recent_calls(&room.group).await;
    assert!(
        rows.iter().any(|r| r["call_id"] == joined["call_id"] && r["alert"] == "ring"),
        "step 2: A reads its own call row with alert ring: {rows:?}"
    );

    // 3. B hears the ring.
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
    .flatten();
    let heard = heard.unwrap_or_else(|| {
        panic!(
            "step 3: B never heard the ring (the sealed RoomBody to B's voice {b_voice:?}). B reads \
             the room as {b_view_said} (a ring is opened only under a voice of a room B can read, \
             from a voice on its roster); A's notes: {:?}",
            a.rooms.notes()
        )
    });
    assert_eq!(heard["call_id"], joined["call_id"]);
    assert_eq!(heard["by"]["person"], heard["by"]["member"], "step 3: a ring names its person (the member key, as 0.5's call_frames_v1)");
    println!("step 3: B hears call_ringing {heard}");

    // 4. B joins.
    let cb = b.rooms.calls();
    let bj = cb
        .join(
            &room.group,
            &b.pen,
            &JoinBody {
                video: true,
                relay: Some(false),
                alert: None,
                shows: Some(serde_json::json!([{ "codec": "h264", "max_height": 2160 }, { "codec": "av1", "max_height": 720 }])),
                video_people: Some(4),
            },
            Vec::new(),
        )
        .await;
    let bj = match bj {
        Ok(v) => v,
        Err(e) => {
            let _ = ca.leave_room(&room.group, "left").await;
            panic!(
                "step 4: B could not join: {e}. B's view of the roster {:?}",
                b_view.map(|v| v.roster),
            );
        }
    };
    assert_eq!(bj["call_id"], joined["call_id"], "B joined A's call");
    println!("step 4: B joined");

    // 5. A publishes video; B receives a frame of it. The media link goes
    // only to the node reached through the binding A opened (step 1b).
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
    let got = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(f) = cb.next_frame().await {
                return f;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    pusher.abort();
    let f = got.unwrap_or_else(|_| {
        panic!(
            "step 5: B received no frame within 60 s (let into the call's group? A seats {:?}, B seats {:?}); A's links {:?}, B's links {:?}; A counts {:?}; B counts {:?}; A call wire {:?}; B call wire {:?}",
            futures_block(a.rooms.seated_keys(&room.group)),
            futures_block(b.rooms.seated_keys(&room.group)),
            ja.others_linked(),
            cb.current(&room.group).map(|j| j.others_linked()),
            watched(&a),
            watched(&b),
            futures_block(ca.call_counters()),
            futures_block(cb.call_counters()),
        )
    });
    assert_eq!(f.publisher, a.node_key);
    assert_eq!(f.payload.len(), 3000);
    println!("step 5: B received a {}-byte video frame from A", f.payload.len());

    // 5a. What everybody can show (CIRISServer#1127). A's app said nothing, as
    // one before 0.8.1; B's said it at joining. Then A's says it, too.
    async fn limits(c: &ciris_server::call_routes::Calls, room: &str, silent: u64, shows: serde_json::Value) -> serde_json::Value {
        let mut last = serde_json::Value::Null;
        let found = tokio::time::timeout(Duration::from_secs(30), async {
            while let Some(v) = c.next_event(room).await {
                if v["type"] == "video_limits" {
                    last = v;
                    if last["silent"] == silent && last["shows"] == shows {
                        return true;
                    }
                }
            }
            false
        })
        .await;
        assert_eq!(found, Ok(true), "step 5a: awaited silent {silent}, shows {shows}; the last one said {last}");
        last
    }
    let both = serde_json::json!([{ "codec": "h264", "max_height": 2160 }, { "codec": "av1", "max_height": 720 }]);
    let on_a = limits(&ca, &room.group, 0, both).await;
    assert!(on_a["path"].is_string() && on_a["frame_budget_bytes"].is_u64(), "step 5a: {on_a}");
    println!("step 5a: A reads {on_a}");
    let jb = cb.current(&room.group).expect("B's call");
    assert!(!ca.app_shows_now(&ja, &serde_json::json!("h264")), "no list");
    assert!(ca.app_shows_now(&ja, &serde_json::json!([{ "codec": "av1", "max_height": 360 }])));
    let on_b = limits(&cb, &room.group, 0, serde_json::json!([{ "codec": "av1", "max_height": 360 }])).await;
    println!("step 5a: B reads {on_b}");
    assert!(cb.app_shows_now(&jb, &serde_json::json!([])), "B's app can show nothing any more");
    limits(&ca, &room.group, 0, serde_json::json!([])).await;

    // 5b (0.6 rev 20). The call's counters reach the OTLP export the client's
    // call "?" panel reads (`GET /v1/node/telemetry/otlp/metrics`). Read on
    // B, the receiver: a healthy sender counts almost nothing in the call's
    // own counts (edge 47.5); the receiver counts the frames it delivered.
    let otlp = ciris_server::telemetry_otlp::export(b.mesh.as_deref(), &b.node_key, &[]);
    let edge = &otlp["resourceMetrics"][0]["scopeMetrics"][0];
    assert_eq!(edge["scope"]["name"], "ciris-edge");
    let named = |n: &str| {
        edge["metrics"]
            .as_array()
            .and_then(|m| m.iter().find(|x| x["name"] == n).cloned())
    };
    let live = named("ciris.edge.call.live").unwrap_or_else(|| panic!("step 5b: no live-call counters on the receiver; B call_counters {:?}; B wire {:?}", futures_block(cb.call_counters()), b.mesh.as_ref().map(|m| m.call_counts())));
    let points = live["sum"]["dataPoints"].as_array().cloned().unwrap_or_default();
    assert!(
        points.iter().any(|p| p["asInt"].as_str().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) > 0),
        "step 5b: the live call's counters are all zero: {live}"
    );
    // The call wire's own counters (`CallWire::counts`) may be empty on a
    // clean call; an empty family is absent, never a zero.
    println!("step 5b: call-wire counters present: {}", named("ciris.edge.call.wire").is_some());
    println!(
        "step 5b: OTLP carries {} live-call counters, e.g. {}",
        points.len(),
        points.first().map(|p| p["attributes"][0]["value"]["stringValue"].to_string()).unwrap_or_default()
    );

    // 5c. The numbers a measuring run reads (`GET /v1/chat/{room}/call/numbers`):
    // each side has one link, to the other; B's stream is A's, with the frames it got.
    // Edge takes them once a second.
    async fn taken(c: &ciris_server::call_routes::Calls, there: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        for _ in 0..75 {
            let v = c.numbers().await.expect("step 5c: the mesh runs");
            if v["legs"].as_array().is_some_and(|l| !l.is_empty()) && v["streams"].as_array().is_some_and(|l| l.iter().any(&there)) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        c.numbers().await.expect("step 5c: the mesh runs")
    }
    // The first second that has a stream may have only one's own, or one without a frame.
    let is_from_a = |s: &serde_json::Value| s["own"] == false && s["publisher"] == *a.node_key;
    let at_b = taken(&cb, |s| is_from_a(s) && s["frames"].as_u64() > Some(0)).await;
    let at_a = taken(&ca, |s| s["own"] == true).await;
    println!("step 5c: B's numbers {at_b}");
    for (v, other) in [(&at_a, &b.node_key), (&at_b, &a.node_key)] {
        let legs = v["legs"].as_array().expect("legs");
        assert_eq!(legs.len(), 1, "step 5c: {v}");
        assert_eq!(legs[0]["member"], **other, "step 5c: {v}");
    }
    let from_a = at_b["streams"].as_array().expect("streams").iter().find(|s| is_from_a(s)).cloned();
    let from_a = from_a.unwrap_or_else(|| panic!("step 5c: no stream of A's at B: {at_b}"));
    assert!(from_a["frames"].as_u64() > Some(0) && from_a["bytes"].as_u64() >= Some(3000), "step 5c: {from_a}");
    assert!(at_a["streams"].as_array().expect("streams").iter().any(|s| s["own"] == true), "step 5c: {at_a}");

    // 5d. B's app shows A no more and hears them still (CIRISEdge#1322): no picture comes
    // over the network. `next_frame` is what came, before the app's socket leaves
    // anything out. Then B's app shows A again.
    let pusher = {
        let (ca, g) = (Arc::clone(&ca), room.group.clone());
        tokio::spawn(async move {
            for i in 0..3_000u32 {
                let _ = ca.push_frame(&g, 0x01, (0, 0, 0), vec![0xA5u8; 3000]).await;
                let _ = ca.push_frame(&g, 0xFF, (0, 0, 0), i.to_be_bytes().repeat(20)).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    // How many pictures and sounds of A came in so long.
    async fn came(c: &ciris_server::call_routes::Calls, secs: u64) -> (usize, usize) {
        let (mut pictures, mut sounds) = (0, 0);
        let _ = tokio::time::timeout(Duration::from_secs(secs), async {
            loop {
                match c.next_frame().await {
                    Some(f) if f.codec_id == 0xFF => sounds += 1,
                    Some(_) => pictures += 1,
                    None => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await;
        (pictures, sounds)
    }
    let (pictures, sounds) = came(&cb, 5).await;
    assert!(pictures > 0 && sounds > 0, "step 5d: before: {pictures} pictures, {sounds} sounds");
    let layers = format!("/v1/chat/{}/call/layers", room.group);
    let (st, v) = b.post(&layers, serde_json::json!({ "member": "nobody-here", "policy": "audio_only" })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (404, &serde_json::json!("call.no_such_member")), "step 5d: {v}");
    let (st, v) = b.post(&layers, serde_json::json!({ "member": a.node_key, "policy": "audio_only" })).await;
    assert_eq!((st.as_u16(), &v["devices"]), (200, &serde_json::json!(1)), "step 5d: {v}");
    came(&cb, 4).await; // what was under way, and the ask itself
    let (pictures, sounds) = came(&cb, 5).await;
    println!("step 5d: with sound only: {pictures} pictures, {sounds} sounds in 5 s");
    assert!(pictures == 0 && sounds > 20, "step 5d: with sound only: {pictures} pictures, {sounds} sounds");
    // The whole grid at once: nobody is named, so nothing is left out.
    let (st, v) = b.post(&layers, serde_json::json!({ "members": [] })).await;
    assert_eq!((st.as_u16(), &v["others"]), (200, &serde_json::Value::Null), "step 5d: {v}");
    let mut back = (0, 0);
    for _ in 0..10 {
        back = came(&cb, 2).await;
        if back.0 > 0 {
            break;
        }
    }
    pusher.abort();
    assert!(back.0 > 0, "step 5d: the picture never came back: {back:?}");

    // 6. A ends; B hears the stream end.
    ca.leave_room(&room.group, "left").await.expect("A was in the call");
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(v) = cb.next_event(&room.group).await {
            if v["type"] == "stream_ended" || v["type"] == "attendee_left" {
                return Some(v);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    println!("step 6: A ended; B saw {ended:?}");
    assert!(ended.is_some(), "step 6: B never saw A's stream end");
    let _ = cb.leave_room(&room.group, "left").await;

    // 7. A rings again; B declines busy. B's answer says `declined: true`
    // (0.5's shape), and A's call events carry a `declined` naming B's person.
    let mut b_ring = cb.ring_events();
    let again = ca
        .join(&room.group, &a.pen, &JoinBody { video: false, relay: Some(false), alert: Some("ring".into()), shows: None, video_people: None }, Vec::new())
        .await
        .unwrap_or_else(|e| panic!("step 7: A could not open the second call: {e}"));
    let rang = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match b_ring.recv().await {
                Ok(v) if v["type"] == "call_ringing" && v["call_id"] == again["call_id"] => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(rang, "step 7: B never heard the second ring");
    let said = cb.decline(&room.group, &b.pen, "busy").await.expect("step 7: B had a ring to decline");
    assert_eq!(said["declined"], true, "step 7: the decline answer: {said}");
    assert_eq!(said["reason"], "busy");
    assert_eq!(said["caller_told"], true, "step 7: the caller was not told: {said}");
    let told = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(v) = ca.next_event(&room.group).await {
            if v["type"] == "declined" {
                return Some(v);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
    .expect("step 7: A never heard B's decline");
    assert_eq!(told["reason"], "busy");
    assert_eq!(told["person"], told["member"], "step 7: the declined event names B's person: {told}");
    assert!(told["person"].is_string(), "step 7: person is null: {told}");
    println!("step 7: B declined busy; A heard {told}");
    let _ = ca.leave_room(&room.group, "left").await;
    let _ = (std::fs::remove_dir_all(&a.home), std::fs::remove_dir_all(&b.home));
}

/// The edge counters a call failure is read by: media and call counters, the
/// re-ask, blob candidate and unsolicited-row counters (rev 12).
fn watched(n: &rooms_support::Node) -> Vec<(String, u64)> {
    n.mesh
        .as_ref()
        .map(|m| m.metrics_totals())
        .unwrap_or_default()
        .into_iter()
        .filter(|(k, _)| {
            k.starts_with("call")
                || k.contains("mls")
                || k.contains("media")
                || k.starts_with("mesh_advertise_reask")
                || k.starts_with("blob_wire_candidate")
                || k == "mesh_row_unsolicited"
        })
        .collect()
}

fn futures_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}
