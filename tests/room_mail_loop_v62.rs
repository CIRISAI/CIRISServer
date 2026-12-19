//! 0.6 rev 11: the room mail loop advances the private-room flows with NO
//! route read and no `read_mail` call from the test.
//!
//! A and B each run `room_mail::spawn` with the production pen source (the
//! node's owner binding opens the person's pen from the home's seed dir). A
//! founds a private room and invites B; then the test only WATCHES:
//!
//! 1. B holds the invitation (the loop read B's mailbox);
//! 2. B accepts; A seats B (the loop read A's mailbox and acted on the answer);
//! 3. the binding opens both ways (claim -> challenge -> confirmation, each
//!    flow read by the other side's loop): A resolves B's room key to B's
//!    node and B resolves A's to A's;
//! 4. both loops stop within a bound when told to.
//!
//! `timeout 900 cargo test --test room_mail_loop_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::SocketAddr;
use std::time::Duration;

use ciris_server::room_mail::{self, PenSource};
use ciris_server::rooms::RoomView;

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

#[test]
fn the_poll_never_runs_tighter_than_two_seconds_and_backs_off_when_idle() {
    use ciris_server::rooms::MailPass;
    let mut d = room_mail::MIN_POLL;
    for _ in 0..10 {
        d = room_mail::next_delay(d, Some(MailPass::default()));
        assert!(d >= room_mail::MIN_POLL);
    }
    assert_eq!(d, room_mail::MAX_IDLE_POLL, "idle backs off to the idle cap");
    let w = room_mail::next_delay(room_mail::MAX_IDLE_POLL, Some(MailPass { read: 0, waiting: 1 }));
    assert_eq!(w, room_mail::MAX_WAITING_POLL, "an open claim polls at most every 8 s");
    let r = room_mail::next_delay(room_mail::MAX_IDLE_POLL, Some(MailPass { read: 1, waiting: 0 }));
    assert_eq!(r, room_mail::MIN_POLL, "mail read: back to the 2 s floor");
    assert_eq!(room_mail::next_delay(Duration::ZERO, None), room_mail::MIN_POLL);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_binding_opens_both_ways_with_no_read() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("warn,ciris_server::room_mail=info,ciris_server::rooms=info"))
        .with_test_writer()
        .try_init();
    let ad = addrs(2);
    let a = rooms_support::node("r11a", 0xb1, Some((ad[0], Vec::new()))).await;
    let b = rooms_support::node("r11b", 0xb2, Some((ad[1], vec![ad[0]]))).await;
    assert!(a.claimed.is_ok(), "A claimed: {:?}", a.claimed);
    assert!(b.claimed.is_ok(), "B claimed: {:?}", b.claimed);
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "step 0: A and B never linked");
    println!("step 0: A-B linked");

    let (a_tx, a_rx) = tokio::sync::watch::channel(false);
    let (b_tx, b_rx) = tokio::sync::watch::channel(false);
    let a_loop = room_mail::spawn(
        a.rooms.clone(),
        PenSource::OwnedNode { node_key: a.node_key.clone(), seed_dir: a.home.join("user_seeds") },
        a_rx,
    );
    let b_loop = room_mail::spawn(
        b.rooms.clone(),
        PenSource::OwnedNode { node_key: b.node_key.clone(), seed_dir: b.home.join("user_seeds") },
        b_rx,
    );

    // A founds and invites (A's own writes; nobody reads mail by hand).
    let room = a.rooms.found(&a.pen, "rev11 mail loop", true).await.expect("found");
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    a.rooms.invite(&room, &a.pen, b.pen.iss(), &intro).await.expect("invite");

    // 1. B's loop reads the invitation.
    let got = rooms_support::until(120, || async {
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(
        got.is_some(),
        "step 1: B's loop never held the invitation; B's notes {:?}; A's notes {:?}",
        b.rooms.notes(),
        a.rooms.notes()
    );
    println!("step 1: B holds the invitation (read by B's loop)");

    // 2. B accepts; A's loop acts on the answer.
    b.rooms.answer(&b.pen, &room.group, true).await.expect("accept");
    let seated: Option<RoomView> = rooms_support::until(120, || async {
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await;
    let seated = seated.unwrap_or_else(|| panic!("step 2: A's loop never seated B; A's notes {:?}", a.rooms.notes()));
    let a_voice = a.rooms.speaker(&seated, a.pen.iss()).await.unwrap().expect("A's voice");
    let b_voice = seated.roster.iter().find(|k| **k != a_voice).cloned().expect("B's voice");
    println!("step 2: A seats B (A's loop); A's voice {a_voice}, B's voice {b_voice}");

    // 3. The binding both ways, by the loops alone.
    let t0 = std::time::Instant::now();
    let bound = rooms_support::until(180, || async {
        let on_a = a.rooms.node_of_room_key(&room.group, &b_voice).await;
        let on_b = b.rooms.node_of_room_key(&room.group, &a_voice).await;
        (on_a.is_some() && on_b.is_some()).then_some((on_a, on_b))
    })
    .await;
    let Some((on_a, on_b)) = bound else {
        panic!(
            "step 3: the bindings did not open both ways by the loops; A opened {:?}, B opened {:?}; A's notes {:?}; B's notes {:?}",
            a.rooms.bindings().all(),
            b.rooms.bindings().all(),
            a.rooms.notes(),
            b.rooms.notes()
        );
    };
    assert_eq!(on_a.as_deref(), Some(b.node_key.as_str()), "step 3: B's room key reaches B's node on A");
    assert_eq!(on_b.as_deref(), Some(a.node_key.as_str()), "step 3: A's room key reaches A's node on B");
    println!("step 3: both bindings opened by the loops in {:?}", t0.elapsed());

    // 4. The loops stop within a bound.
    let _ = a_tx.send(true);
    let _ = b_tx.send(true);
    let t1 = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(10), a_loop).await.expect("step 4: A's loop stops").unwrap();
    tokio::time::timeout(Duration::from_secs(10), b_loop).await.expect("step 4: B's loop stops").unwrap();
    println!("step 4: both loops stopped in {:?}", t1.elapsed());
}
