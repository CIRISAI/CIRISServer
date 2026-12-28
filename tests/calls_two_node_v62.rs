//! 0.6 rev 7: a call across two nodes on loopback, in process, on real
//! persist stores, edge 47's call wire, shaping OFF.
//!
//! 1. `a_call_across_two_nodes_below_the_owner_gate`: the server's call code
//!    end to end (`ciris_server::call_routes::Calls` with each person's own
//!    pen, below the HTTP owner gate). A founds a private room and seats B as
//!    the rooms code allows (invitation, accepted answer, A's widening); A
//!    opens a call (edge `CallWire::join`, the `chat:call:v1` call row, the
//!    ring as a sealed RoomBody envelope to B's room key); B hears
//!    `call_ringing`; B joins; A publishes video and B receives it; A ends.
//!    Rev 10: the room-binding flows run both ways first (step 1b); each
//!    side reaches the other's node only through the binding it opened and
//!    the room key's in-room owner binding (CC 2.6.1.11); no ring stand-in.
//!    Each step that waits on persist or edge names the read it waits on.
//! 2. `media_across_two_nodes_on_the_call_wire`: A <-> B media through
//!    edge's call wire on the real link, with both nodes' membership
//!    satisfied by the test's ports (`MeshStart.call_ports`: a membership
//!    answer naming both nodes, and fixed stream keys). This isolates the
//!    wire from the persist gaps that stop (1).
//!
//! `timeout 1500 cargo test --test calls_two_node_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ciris_edge::call::auth::{CodecMap, CodecToken, Framing, StreamKind};
use ciris_edge::call::core::{CallEvent, Roster, RosterMember};
use ciris_edge::call::keys::{CallKeys, StreamDek};
use ciris_edge::call::send::MediaFrame;
use ciris_edge::call::types::{CallId, CodecClass, KeyName, Layer, LayerPolicy, RoomRef, StreamId};
use ciris_edge::mesh::wire::call::{JoinOutcome, JoinSpec, MemberVerdict, RoomMembers, WireEvent};
use ciris_edge::store_port::{PeerRef, PortError};
use ciris_persist::federation::FederationDirectory as _;
use sha2::Digest as _;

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

fn two_addrs() -> (SocketAddr, SocketAddr) {
    let a: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == a.port() {
        pb = free_port();
    }
    (a, format!("127.0.0.1:{pb}").parse().unwrap())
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
    if got.is_err() || std::env::var_os("CALLS_WITNESS").is_some() {
        witness_f2(&a, &b, &room.group, &a_voice, &b_on_roster, &seated).await;
    }
    let f = got.unwrap_or_else(|_| {
        panic!(
            "step 5: B received no frame within 60 s; A's links {:?}, B's links {:?}; A counts {:?}; B counts {:?}; A call wire {:?}; B call wire {:?}",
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

    // 5b (0.6 rev 20). The call's counters reach the OTLP export the client's
    // call "?" panel reads (`GET /v1/node/telemetry/otlp/metrics`).
    let otlp = ciris_server::telemetry_otlp::export(a.mesh.as_deref(), &a.node_key, &[]);
    let edge = &otlp["resourceMetrics"][0]["scopeMetrics"][0];
    assert_eq!(edge["scope"]["name"], "ciris-edge");
    let named = |n: &str| {
        edge["metrics"]
            .as_array()
            .and_then(|m| m.iter().find(|x| x["name"] == n).cloned())
    };
    let live = named("ciris.edge.call.live").unwrap_or_else(|| panic!("step 5b: no live-call counters in {otlp}"));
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
        .join(&room.group, &a.pen, &JoinBody { video: false, relay: Some(false), alert: Some("ring".into()) }, Vec::new())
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

// ─── (2) the wire alone ──────────────────────────────────────────────────────

/// Both nodes are members (the test's word), with the keys their own
/// records hold.
#[derive(Default)]
struct BothMembers {
    keys: Mutex<BTreeMap<String, Vec<u8>>>,
}

#[async_trait]
impl RoomMembers for BothMembers {
    async fn room_member(&self, _room: &RoomRef, peer: &PeerRef) -> Result<MemberVerdict, PortError> {
        match self.keys.lock().unwrap().get(&*peer.0) {
            Some(k) => Ok(MemberVerdict::Member {
                key: k.clone(),
                roster_version: 1,
            }),
            None => Ok(MemberVerdict::Waiting),
        }
    }
}

/// Fixed stream keys: SHA-256 over a shared seed, the room, the minter, the
/// epoch and the stream. A test double, not the room store's derivation.
struct SeedKeys;

impl CallKeys for SeedKeys {
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek> {
        let mut h = sha2::Sha256::new();
        h.update(b"calls-two-node-test");
        h.update(key.room.as_bytes());
        h.update(key.minter.0.as_bytes());
        h.update(key.epoch.to_be_bytes());
        h.update(stream.0);
        Some(StreamDek::new(h.finalize().into()))
    }
    fn holds(&self, _key: &KeyName) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn media_across_two_nodes_on_the_call_wire() {
    let members = Arc::new(BothMembers::default());
    let ports = ciris_server::call_wire::CallPorts {
        members: Arc::clone(&members) as Arc<dyn RoomMembers>,
        keys: Arc::new(SeedKeys),
    };
    let (al, bl) = two_addrs();
    let a = rooms_support::node_with("wa", 0x81, Some((al, Vec::new())), Some(ports.clone())).await;
    let b = rooms_support::node_with("wb", 0x82, Some((bl, vec![al])), Some(ports)).await;
    assert!(linked(&a, &b).await, "step 0: no attributed link between A and B within 120 s");
    println!("step 0: linked");

    let mut roster = Roster {
        version: 1,
        members: Vec::new(),
    };
    for n in [&a, &b] {
        let k = ciris_server::call_wire::node_key(&n.engine, &n.node_key)
            .await
            .expect("the node's own key:record");
        members.keys.lock().unwrap().insert(n.node_key.clone(), k.as_bytes().to_vec());
        roster.members.push(RosterMember {
            peer: PeerRef::new(&n.node_key),
            thumbprint: ciris_verify_core::edition2::identity_ref_thumbprint(&n.node_key).unwrap(),
            key: Box::new(k),
        });
    }
    let room: RoomRef = Arc::from("calls-two-node-room");
    let call_id = CallId([9; 32]);
    let attendees = vec![PeerRef::new(&a.node_key), PeerRef::new(&b.node_key)];
    let wa = a.mesh.as_ref().unwrap().handle().await.as_ref().unwrap().call().cloned().expect("A's call wire");
    let wb = b.mesh.as_ref().unwrap().handle().await.as_ref().unwrap().call().cloned().expect("B's call wire");
    for (w, n) in [(&wa, &a), (&wb, &b)] {
        let spec = JoinSpec {
            room: Arc::clone(&room),
            call_id,
            key: KeyName {
                room: Arc::clone(&room),
                minter: PeerRef::new(&n.node_key),
                epoch: 1,
            },
            roster: roster.clone(),
            attendees: attendees.clone(),
            relay: false,
            layers: LayerPolicy::UNCAPPED,
        };
        let out = w.join(spec).await.unwrap_or_else(|e| panic!("step 1: {} join: {e} ({})", n.name, e.token()));
        assert_eq!(out, JoinOutcome::Started, "step 1: {} join", n.name);
    }
    println!("step 1: both joined");

    let codecs = CodecMap::new([CodecToken::Av1, CodecToken::H264, CodecToken::Opus]).unwrap();
    let stream = wa
        .publish_track(codecs, Framing::Fragments, StreamKind::Media)
        .await
        .expect("step 2: A publishes a video track");
    println!("step 2: A published {stream}");

    let pusher = {
        let wa = wa.clone();
        tokio::spawn(async move {
            for i in 0..1200u32 {
                let mut bytes = vec![0x5Au8; 6000];
                bytes[..4].copy_from_slice(&i.to_be_bytes());
                let _ = wa.push_media(
                    stream,
                    MediaFrame {
                        codec: CodecClass::Svc,
                        layer: Layer::BASE,
                        bytes,
                        capture_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
                    },
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    let mut frames = 0usize;
    let got = tokio::time::timeout(Duration::from_secs(90), async {
        while let Some(f) = wb.next_call_frame().await {
            assert_eq!(f.publisher.0.as_ref(), a.node_key.as_str());
            assert_eq!(f.stream, stream);
            assert_eq!(f.bytes.len(), 6000, "the frame is reassembled whole");
            frames += 1;
            if frames >= 20 {
                return;
            }
        }
    })
    .await;
    pusher.abort();
    let counts = |n: &rooms_support::Node| -> Vec<(String, u64)> {
        n.mesh
            .as_ref()
            .unwrap()
            .metrics_totals()
            .into_iter()
            .filter(|(k, _)| k.contains("call") || k.contains("media"))
            .collect()
    };
    assert!(
        got.is_ok(),
        "step 3: B received {frames} frames in 90 s; A counts {:?}; B counts {:?}; A wire {:?}",
        counts(&a),
        counts(&b),
        wa.counts()
    );
    println!("step 3: B received {frames} whole 6000-byte video frames from A");

    // Drain what B heard during the media, so the end is not behind it.
    while let Some(e) = wb.try_call_event().await {
        println!("step 3: B event {e:?}");
    }
    // As the server's leave does: end_call alone (edge 323e7598 delivers
    // the signed end before releasing the links).
    wa.end_call().expect("step 4: A ends");
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(e) = wb.next_call_event().await {
            println!("step 4: B event {e:?}");
            match e {
                WireEvent::Call { event: CallEvent::TrackEnded { stream: s, leave, .. }, .. } if s == stream => return Some(leave),
                WireEvent::Call { event: CallEvent::AttendeeLost { .. }, .. } => return Some(false),
                _ => {}
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    println!("step 4: A ended; B saw A's stream end (leave = {ended:?})");
    assert!(ended.is_some(), "step 4: B never saw A's stream end");
    let _ = wb.end_call();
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

/// Rev 13 (F2): what each layer holds when B decodes no frame of A's (on
/// failure, or with `CALLS_WITNESS` set). Store reads, not edge's answers.
async fn witness_f2(
    a: &rooms_support::Node,
    b: &rooms_support::Node,
    group: &str,
    a_voice: &str,
    b_voice: &str,
    seated: &ciris_server::rooms::RoomView,
) {
    use ciris_persist::ask::{audience, rows, seats};
    use ciris_persist::federation::edition2::emit::family_of_dimension;
    let fam = family_of_dimension("key_grant:epoch:v1").expect("the key_grant family");
    let a_epoch = a.rooms.ensure_key(seated, &a.pen).await;
    println!("WITNESS A's current epoch (A's voice {a_voice}): {a_epoch:?}");
    // The grants about B's voice, on each store.
    let grants = |n: &rooms_support::Node| {
        let fam = fam.clone();
        let dir = n.engine.federation_directory();
        let b_voice = b_voice.to_owned();
        async move {
            let ids = rows::rows_about_in_family(dir.as_ref(), &fam, &b_voice).await;
            let mut out = Vec::new();
            for id in ids.as_deref().unwrap_or(&[]) {
                let st = dir.edition2_voices(id).await.ok().and_then(|v| v.into_iter().next());
                let said = st.as_deref().and_then(|s| rows::decode_statement(s).ok()).map(|r| {
                    let p = &r.payload;
                    (
                        r.iss.clone(),
                        p.get_text("community").and_then(|v| v.as_text()).map(str::to_owned),
                        p.get_text("minter").and_then(|v| v.as_text()).map(str::to_owned),
                        p.get_text("epoch").and_then(|v| v.as_u64()),
                    )
                });
                out.push((*id, said));
            }
            (ids.map(|v| v.len()), out)
        }
    };
    let (na, on_a) = grants(a).await;
    let (nb, on_b) = grants(b).await;
    println!("WITNESS (a) grants about B's voice held on A: {na:?}");
    for (id, said) in &on_a {
        println!("WITNESS (a)   on A {} (iss, community, minter, epoch) {said:?}", ciris_server::rooms::hex_of(id));
    }
    println!("WITNESS (a) grants about B's voice held on B: {nb:?}");
    for (id, said) in &on_b {
        println!("WITNESS (a)   on B {} (iss, community, minter, epoch) {said:?}", ciris_server::rooms::hex_of(id));
    }
    // Edge's room-key store on B (what `VoiceKeys::holds` reads).
    if let Ok(e) = &a_epoch {
        let name = ciris_edge::rooms::keys::KeyName {
            room: ciris_edge::rooms::keys::RoomId(group.to_owned()),
            minter: a_voice.to_owned(),
            epoch: *e,
        };
        let held = {
            let g = b.mesh.as_ref().unwrap().handle().await;
            g.as_ref().and_then(|h| h.rooms()).map(|r| r.store().holds(&name))
        };
        println!("WITNESS (a) B's edge room-key store holds A's epoch {e} key: {held:?}");
    }
    // (b) A's audience answer for each grant row, to B's node.
    for (id, _) in &on_a {
        println!(
            "WITNESS (b) may_receive on A ({}, B's node {}): {:?}",
            ciris_server::rooms::hex_of(id),
            b.node_key,
            audience::may_receive(a.engine.federation_directory().as_ref(), id, &b.node_key.clone()).await
        );
    }
    // (c) edge's replication counters.
    let repl = |n: &rooms_support::Node| -> Vec<(String, u64)> {
        n.mesh
            .as_ref()
            .unwrap()
            .metrics_totals()
            .into_iter()
            .filter(|(k, _)| k.starts_with("mesh_repl_withheld") || k.starts_with("mesh_repl_reask") || k.starts_with("mesh_advertise_reask_"))
            .collect()
    };
    println!("WITNESS (c) A {:?}", repl(a));
    println!("WITNESS (c) B {:?}", repl(b));
    // (d) each node's roster view.
    let gid = seats::group_id32(group).unwrap();
    for (n, who) in [(a, "A"), (b, "B")] {
        let dir = n.engine.federation_directory();
        println!("WITNESS (d) group_view on {who}: {:?}", seats::group_view(dir.as_ref(), &gid).await);
        println!("WITNESS (d) wrap_set on {who}: {:?}", seats::wrap_set(dir.as_ref(), &gid).await);
    }
    // (e) on B: the widening that seated B and the acceptance it cites.
    let notes = a.rooms.notes();
    for n in notes.iter().filter(|n| n.starts_with("widening ")) {
        let mut w = n.split_whitespace();
        let wid = w.nth(1).and_then(ciris_server::rooms::row_of_hex);
        let acc = n
            .split("cites acceptance ")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(ciris_server::rooms::row_of_hex);
        for (what, id) in [("widening", wid), ("acceptance", acc)] {
            let Some(id) = id else { continue };
            for (node, who) in [(a, "A"), (b, "B")] {
                let dir = node.engine.federation_directory();
                println!(
                    "WITNESS (e) {what} {} on {who}: held {:?} statement(s), row_concluded {:?}, lacks {:?}",
                    ciris_server::rooms::hex_of(&id),
                    dir.edition2_voices(&id).await.map(|v| v.len()),
                    seats::row_concluded(dir.as_ref(), &id).await,
                    ciris_persist::ask::admit::lacks(dir.as_ref(), &id).await
                );
            }
            println!(
                "WITNESS (e) may_receive on A ({what}, B's node): {:?}",
                audience::may_receive(a.engine.federation_directory().as_ref(), &id, &b.node_key.clone()).await
            );
        }
    }
    println!("WITNESS A's notes {:?}", a.rooms.notes());
}
