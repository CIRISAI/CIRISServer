//! 0.6 rev 16 — **files between shaped nodes** (edge v47.0.0).
//!
//! Two nodes in process (`rooms_support`), each mesh started under a first-run
//! shaping choice (class `server`), a public and a private room, B seated in
//! each. The shaping each mesh runs under is printed and checked
//! (`MeshRuntime::shaping`, edge's `ShapingPolicy`; the start log carries it as
//! `shaping=` beside `announced=`).
//!
//! 1. `an_offering_pair_carries_files_both_sizes` — both `offering`. A puts a
//!    3,000-byte file and a 200 KiB file in each room; B pulls each.
//!    **EXPECTED FAIL on edge v47.0.0: "edge bulk sender lands in 47.0.1"** —
//!    blob frames have no path on a shaped pair and rows over 64 KiB are
//!    refused. The panic carries every pull's last refusal and the meshes'
//!    counters. Edge 47.0.1 makes it pass (the proof edge wants before tagging).
//! 2. `shaped_only_refuses_a_file_over_64_kib_up_front` — A `offering`, B
//!    `shaped_only`. An upload over 64 KiB on B, and B's pull of A's 200 KiB
//!    file, are refused before anything is sent, with edge's own token
//!    `mesh_shape_file_too_large` (edge `TOKEN_FILE_TOO_LARGE`) passed through
//!    flat, status 413. Passes now.
//! 3. `shaped_only_pulls_and_uploads_end_by_name` — both `shaped_only`. The
//!    shaped tier carries ROWS only: a small file will reach a shaped_only node
//!    inside a row (the 64 KiB bound), a form not built yet (CC, persist). So
//!    A's 3,000-byte upload is kept locally and its 100 KiB upload is refused
//!    (`mesh_shape_file_too_large`); B's pull of the small file ends at once by
//!    the shaper's blob-frame refusal (`rooms::SHAPED_BLOB_FRAME_REFUSED`, a
//!    PLACEHOLDER until edge 47.0.1 sends its exact string), delivering no
//!    bytes. Passes now.
//!
//! `cargo test --test files_shaped_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::SocketAddr;

use ciris_edge::mesh::shape::book::ShapingPosition;
use ciris_server::rooms::RoomView;
use ciris_server::setup_options::{NodeClass, SetupChoices, ShapingChoice};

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

fn choices(p: ShapingPosition) -> Option<(SetupChoices, NodeClass)> {
    Some((
        SetupChoices {
            announce: true,
            shaping: ShapingChoice::One(p),
            relay: true,
            anonymous: false,
        },
        NodeClass::Server,
    ))
}

async fn pair(
    names: [&'static str; 2],
    seeds: [u8; 2],
    pos: [ShapingPosition; 2],
) -> (rooms_support::Node, rooms_support::Node) {
    let ad = addrs(2);
    let a = rooms_support::node_full(names[0], seeds[0], Some((ad[0], Vec::new())), None, choices(pos[0])).await;
    let b = rooms_support::node_full(names[1], seeds[1], Some((ad[1], vec![ad[0]])), None, choices(pos[1])).await;
    for (n, p) in [(&a, pos[0]), (&b, pos[1])] {
        let m = n.mesh.clone().expect("mesh");
        let policy = m.shaping().cloned();
        println!("{}: started shaping={p:?}; policy {policy:?}", n.name);
        assert!(policy.is_some(), "{}: the mesh started with no shaping policy", n.name);
        let big = m.check_file_size(200 * 1024);
        match p {
            ShapingPosition::ShapedOnly => assert_eq!(big, Err("mesh_shape_file_too_large"), "{}", n.name),
            _ => assert_eq!(big, Ok(()), "{}", n.name),
        }
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
    let linked = rooms_support::until(120, || {
        let (ma, mb, ak, bk) = (ma.clone(), mb.clone(), ak.clone(), bk.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "A and B never linked");
    (a, b)
}

async fn seat_b(a: &rooms_support::Node, b: &rooms_support::Node, name: &str, private: bool) -> RoomView {
    let room = a.rooms.found(&a.pen, name, private).await.expect("found");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");
    let got = rooms_support::until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "B never held the invitation ({name}); A's notes: {:?}", a.rooms.notes());
    b.rooms.answer(&b.pen, &room.group, true).await.expect("accept");
    let seated = rooms_support::until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    seated.unwrap_or_else(|| panic!("A never seated B in {name}; A's notes: {:?}", a.rooms.notes()))
}

fn data(len: usize, salt: u32) -> Vec<u8> {
    (0..len as u32).map(|i| ((i * 7 + salt) % 251) as u8).collect()
}

/// B's pull of `row`: `Ok(bytes)` or the last refusal, waiting up to `secs`.
async fn pull(b: &rooms_support::Node, room: &RoomView, row: &ciris_persist::federation::edition2::names::RowId, secs: u64) -> Result<Vec<u8>, String> {
    let held = rooms_support::until(90, || async {
        let v = b.rooms.view(&room.group).await.ok()??;
        b.rooms.messages(&v, b.pen.iss()).await.ok()?.into_iter().find(|m| m.id == *row)
    })
    .await;
    if held.is_none() {
        return Err("the file:v1 row never reached B".to_owned());
    }
    let view = b.rooms.view(&room.group).await.unwrap().unwrap();
    let t0 = std::time::Instant::now();
    loop {
        match b.rooms.file_bytes(&view, row).await {
            Ok(bytes) => return Ok(bytes),
            Err(r) if t0.elapsed().as_secs() >= secs => return Err(format!("{} ({}): {}", r.reason, r.status, r.detail)),
            Err(r) if r.status == 413 => return Err(format!("{} ({}): {}", r.reason, r.status, r.detail)),
            Err(_) => tokio::time::sleep(std::time::Duration::from_secs(2)).await,
        }
    }
}

fn counters(n: &rooms_support::Node) -> Vec<(String, u64)> {
    n.mesh
        .as_ref()
        .map(|m| {
            m.metrics_totals()
                .into_iter()
                .filter(|(k, _)| ["blob", "shape", "shaped", "bulk", "file", "frame_refused", "too_large"].iter().any(|w| k.contains(w)))
                .collect()
        })
        .unwrap_or_default()
}

/// EXPECTED FAIL on edge v47.0.0: edge bulk sender lands in 47.0.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[should_panic(expected = "shaped-pair file leg")]
async fn an_offering_pair_carries_files_both_sizes() {
    let (a, b) = pair(["fsoa", "fsob"], [0x61, 0x62], [ShapingPosition::Offering, ShapingPosition::Offering]).await;
    let mut failures = Vec::new();
    for private in [false, true] {
        let room = seat_b(&a, &b, if private { "shaped private" } else { "shaped public" }, private).await;
        for (label, len) in [("3000 B", 3000usize), ("200 KiB", 200 * 1024)] {
            let bytes = data(len, u32::from(private) * 13 + len as u32 % 7);
            let what = format!("{} room, {label}", if private { "private" } else { "public" });
            let row = match a.rooms.put_file(&room, &a.pen, "f.bin", "application/octet-stream", &bytes).await {
                Ok(r) => r,
                Err(r) => {
                    failures.push(format!("{what}: A's upload refused: {r}"));
                    continue;
                }
            };
            match pull(&b, &room, &row, 60).await {
                Ok(got) if got == bytes => println!("{what}: B pulled it"),
                Ok(got) => failures.push(format!("{what}: B read {} bytes that differ", got.len())),
                Err(e) => failures.push(format!("{what}: {e}")),
            }
        }
    }
    println!("A counters {:?}", counters(&a));
    println!("B counters {:?}", counters(&b));
    for f in &failures {
        println!("FAIL {f}");
    }
    assert!(
        failures.is_empty(),
        "shaped-pair file leg (offering/offering): {} of 4 transfers failed: {failures:?}; A counters {:?}; B counters {:?}",
        failures.len(),
        counters(&a),
        counters(&b)
    );
}

/// Passes on edge v47.0.0: the server refuses up front, by edge's token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shaped_only_refuses_a_file_over_64_kib_up_front() {
    let (a, b) = pair(["fsra", "fsrb"], [0x63, 0x64], [ShapingPosition::Offering, ShapingPosition::ShapedOnly]).await;
    let room = seat_b(&a, &b, "shaped refuse", false).await;
    let big = data(200 * 1024, 3);
    // An upload over 64 KiB on the shaped_only node: refused before anything.
    let b_view = b.rooms.view(&room.group).await.unwrap().unwrap();
    let up = b.rooms.put_file(&b_view, &b.pen, "big.bin", "application/octet-stream", &big).await;
    let r = up.expect_err("an upload over 64 KiB on a shaped_only node is refused");
    println!("B's upload of 200 KiB: {r}");
    assert_eq!((r.status, r.reason), (413, "mesh_shape_file_too_large"), "{r}");
    // 64 KiB exactly is allowed (refused only past it).
    let edge = data(64 * 1024, 5);
    if let Err(r) = b.rooms.put_file(&b_view, &b.pen, "edge.bin", "application/octet-stream", &edge).await {
        assert_ne!(r.reason, "mesh_shape_file_too_large", "64 KiB must not be refused as too large: {r}");
    }
    // B's pull of A's 200 KiB file: refused before any pull.
    let row = a.rooms.put_file(&room, &a.pen, "big.bin", "application/octet-stream", &big).await.expect("A (offering) keeps a 200 KiB file");
    let t0 = std::time::Instant::now();
    let got = pull(&b, &room, &row, 30).await;
    println!("B's pull of A's 200 KiB file: {got:?} after {:?}", t0.elapsed());
    let e = got.expect_err("B (shaped_only) must not receive a 200 KiB file");
    assert!(e.starts_with("mesh_shape_file_too_large (413)"), "{e}");
    println!("B counters {:?}", counters(&b));
}

/// Passes on edge v47.0.0: on a shaped_only pair every pull and upload ends
/// by name, quickly, and delivers no bytes it should not (the shaped tier
/// carries rows only; a small file inside a row is not built yet).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shaped_only_pulls_and_uploads_end_by_name() {
    let (a, b) = pair(["fssa", "fssb"], [0x65, 0x66], [ShapingPosition::ShapedOnly, ShapingPosition::ShapedOnly]).await;
    let room = seat_b(&a, &b, "shaped small", false).await;
    // Uploads: a small one is kept locally (the row is written), a large one
    // is refused by edge's token. Each ends at once.
    let small = data(3000, 9);
    let t0 = std::time::Instant::now();
    let row = a.rooms.put_file(&room, &a.pen, "small.bin", "application/octet-stream", &small).await.expect("a 3000-byte file is kept on its author's node");
    let big = a.rooms.put_file(&room, &a.pen, "big.bin", "application/octet-stream", &data(100 * 1024, 1)).await;
    let r = big.expect_err("100 KiB upload on shaped_only");
    assert_eq!((r.status, r.reason), (413, "mesh_shape_file_too_large"), "{r}");
    assert!(t0.elapsed().as_secs() < 10, "uploads took {:?}", t0.elapsed());
    println!("A: 3000 B kept locally; 100 KiB refused: {r}");
    // The author reads its own small file back (held here: no pull).
    let mine = a.rooms.file_bytes(&room, &row).await.expect("A reads its own file");
    assert_eq!(mine, small);
    // B's pull of the small file ends by name, quickly, with no bytes.
    let t0 = std::time::Instant::now();
    let got = pull(&b, &room, &row, 30).await;
    let took = t0.elapsed();
    println!("B's pull of a 3000-byte file on a shaped_only pair: {got:?} after {took:?}");
    let e = got.expect_err("no file bytes cross a shaped link (rows only)");
    assert!(
        e.starts_with(&format!("{} (409)", ciris_server::rooms::SHAPED_BLOB_FRAME_REFUSED)),
        "the pull must end by the shaper's name: {e}"
    );
    println!("A counters {:?}", counters(&a));
    println!("B counters {:?}", counters(&b));
}
