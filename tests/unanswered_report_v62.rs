//! A report that nobody in the room answers (CC 4.5.13; CIRISServer#665): after 48 hours
//! the message is taken away on every device, and 30 days later it is deleted.
//!
//! A program of its own, with one test: it moves the clock by which Persist reads, and
//! that clock is the whole program's.

#![recursion_limit = "256"]

mod rooms_support;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use ciris_persist::host::clock::{self, Clock, SystemClock};
use ciris_server::rooms;
use rooms_support::{pair, reports, text_on};

/// The system's clock, so many days ahead.
#[derive(Default)]
struct Days(AtomicI64);

impl Clock for Days {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        SystemClock.now() + chrono::Duration::days(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> std::time::Duration {
        SystemClock.monotonic()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_nobody_answers_for_is_taken_away() {
    let days = Arc::new(Days::default());
    clock::install(days.clone());
    let to = |n: i64| {
        days.0.store(n, Ordering::SeqCst);
        clock::now().timestamp_millis()
    };
    let (a, b, on_a, on_b) = pair().await;
    let m = a.rooms.send(&on_a, &a.pen, &rooms::text_inner("nobody speaks up for this"), None).await.expect("send").id;
    let other = a.rooms.send(&on_a, &a.pen, &rooms::text_inner("and this is fine"), None).await.expect("send").id;
    assert!(text_on(&b, &on_b, &m).await && text_on(&b, &on_b, &other).await, "B never had the messages");
    let report = rooms::hex_of(&b.rooms.flag_item(&on_b, &b.pen, &m, "reported").await.expect("B reports"));
    reports(&a, &on_a, |r| r.reports.len() == 1).await;
    let both = [(&a, &on_a), (&b, &on_b)];
    let shown = |n: &rooms_support::Node, room: &rooms::RoomView| {
        let (rooms, room, me) = (n.rooms.clone(), room.clone(), n.pen.iss().to_owned());
        async move {
            let all = format!("{:?}", rooms.messages(&room, &me).await.expect("read"));
            (all.contains("nobody speaks up"), all.contains("and this is fine"))
        }
    };

    // Today each device only says since when it counts, and says it once.
    for (n, room) in both {
        let mut over = BTreeMap::new();
        assert_eq!(n.rooms.settle_reports(&n.pen, &mut over, to(0)).await.expect("count"), 1, "its own start");
        assert_eq!(n.rooms.settle_reports(&n.pen, &mut over, to(0)).await.expect("count"), 0, "a second time");
        assert!(n.engine.federation_directory().purge_execution(&report).await.expect("read").is_none(), "too early");
        assert_eq!(shown(n, room).await, (true, true), "{}: still there", n.name);
    }
    // Three days on it is taken away, and the other message is not.
    for (n, room) in both {
        n.rooms.settle_reports(&n.pen, &mut BTreeMap::new(), to(3)).await.expect("count");
        let e = n.engine.federation_directory().purge_execution(&report).await.expect("read").expect("taken away on this device");
        assert!(e.finalized_at.is_none(), "deleted for good only after 30 days: {e:?}");
        assert_eq!(shown(n, room).await, (false, true), "{}: taken away", n.name);
    }
    // And after the 30 days it is deleted.
    for (n, room) in both {
        n.rooms.settle_reports(&n.pen, &mut BTreeMap::new(), to(40)).await.expect("count");
        let e = n.engine.federation_directory().purge_execution(&report).await.expect("read").expect("still written down");
        assert!(e.finalized_at.is_some(), "{e:?}");
        assert_eq!(shown(n, room).await, (false, true), "{}: deleted", n.name);
    }
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
