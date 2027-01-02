//! What the members of a private room decide about what is in it (CC 4.5.13;
//! CIRISServer#665, #873), on two nodes: a report and its votes, a moderator's keep,
//! what becomes of a report nobody answers, what a moderator removes for everybody, and
//! an objection.
//!
//! `timeout 1500 cargo test --test members_decide_v62 -- --nocapture --test-threads=1`

#![recursion_limit = "256"]

mod rooms_support;

use std::collections::BTreeMap;

use ciris_persist::federation::edition2::names::RowId;
use ciris_server::rooms::members_check::{Answer, RoomReports};
use ciris_server::rooms::{self, RoomView};
use ciris_server::room_moderation::{held_for_viewer, Hold};
use rooms_support::Node;

const DAY_MS: i64 = 86_400_000;

async fn pair() -> (Node, Node, RoomView, RoomView) {
    let at = rooms_support::addrs(2);
    let a = rooms_support::node("decide-a", 0x71, Some((at[0], Vec::new()))).await;
    let b = rooms_support::node("decide-b", 0x72, Some((at[1], vec![at[0]]))).await;
    assert!(rooms_support::linked(&a, &b).await, "A and B never linked");
    let room = a.rooms.found(&a.pen, "decides", true).await.expect("found");
    let room = rooms_support::seat_b(&a, &b, &room).await;
    let on_b = rooms_support::until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.view(&room.group).await.ok().flatten().filter(|v| v.roster.len() == 2)
    })
    .await
    .expect("B never saw the room with both in it");
    (a, b, room, on_b)
}

/// The open reports as `n` sees them, once `ok` holds.
async fn reports(n: &Node, room: &RoomView, ok: impl Fn(&RoomReports) -> bool) -> RoomReports {
    let got = rooms_support::until(120, || async {
        let _ = n.rooms.read_mail(&n.pen).await;
        n.rooms.reports(room, n.pen.iss()).await.ok().filter(|r| ok(r))
    })
    .await;
    match got {
        Some(r) => r,
        None => panic!("never so: {:?}", n.rooms.reports(room, n.pen.iss()).await),
    }
}

async fn text_on(n: &Node, room: &RoomView, id: &RowId) -> bool {
    rooms_support::until(120, || async {
        let _ = n.rooms.read_mail(&n.pen).await;
        n.rooms.messages(room, n.pen.iss()).await.ok()?.iter().any(|m| m.id == *id).then_some(())
    })
    .await
    .is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_its_votes_and_a_moderators_keep() {
    let (a, b, on_a, on_b) = pair().await;
    let m = a.rooms.send(&on_a, &a.pen, &rooms::text_inner("is this all right"), None).await.expect("send").id;
    assert!(text_on(&b, &on_b, &m).await, "B never had the message");

    // B, who moderates nothing, reports it. Both see it open, for two days.
    let report = b.rooms.flag_item(&on_b, &b.pen, &m, "reported").await.expect("B reports");
    let on = reports(&b, &on_b, |r| r.reports.len() == 1).await;
    assert!(on.reports[0].mine && !on.i_moderate, "{on:?}");
    assert_eq!(on.reports[0].report_id, rooms::hex_of(&report));
    assert_eq!(on.reports[0].item_attestation_id, Some(rooms::hex_of(&m)));
    let left = on.reports[0].closes_at_ms - chrono::Utc::now().timestamp_millis();
    assert!((DAY_MS..=2 * DAY_MS).contains(&left), "it closes in {left} ms");
    let on = reports(&a, &on_a, |r| r.reports.len() == 1).await;
    assert!(!on.reports[0].mine && on.i_moderate, "{on:?}");
    // It waits for A's word and not for B's, who reported it.
    let waits = a.rooms.waits_for_word(a.pen.iss()).await.expect("A's list");
    assert_eq!(waits.iter().map(|w| (w.what.as_str(), &w.id)).collect::<Vec<_>>(), [("report", &rooms::hex_of(&report))]);
    assert_eq!((&waits[0].item, waits[0].until_ms), (&Some(rooms::hex_of(&m)), Some(on.reports[0].closes_at_ms)));
    assert!(b.rooms.waits_for_word(b.pen.iss()).await.expect("B's list").is_empty());

    // B votes, thinks again, and takes the vote back: one vote at any time.
    b.rooms.answer_report(&on_b, &b.pen, &report, Answer::Remove, false).await.expect("B votes");
    assert_eq!(reports(&b, &on_b, |r| r.reports.len() == 1).await.reports[0].my_vote, Some("remove"));
    let changed = b.rooms.answer_report(&on_b, &b.pen, &report, Answer::Keep, false).await.expect("B changes it");
    assert_eq!(changed.len(), 2, "the earlier vote is taken back, and the new one written");
    assert_eq!(reports(&b, &on_b, |r| r.reports.len() == 1).await.reports[0].my_vote, Some("keep"));
    b.rooms.take_back(&on_b, &b.pen, &report).await.expect("B takes it back");
    assert_eq!(reports(&b, &on_b, |r| r.reports.len() == 1).await.reports[0].my_vote, None);
    let none = b.rooms.take_back(&on_b, &b.pen, &report).await.expect_err("nothing is left");
    assert_eq!(none.reason, "moderation.nothing_to_take_back", "{none:?}");

    // A moderates: one word settles it, on both devices, and nobody is asked any more.
    a.rooms.answer_report(&on_a, &a.pen, &report, Answer::Keep, false).await.expect("A keeps it");
    reports(&a, &on_a, |r| r.reports.is_empty() && r.not_readable_yet == 0).await;
    assert!(a.rooms.waits_for_word(a.pen.iss()).await.expect("A's list").is_empty(), "A has said it");
    reports(&b, &on_b, |r| r.reports.is_empty() && r.not_readable_yet == 0).await;
    let late = b.rooms.answer_report(&on_b, &b.pen, &report, Answer::Remove, false).await.expect_err("it is over");
    assert_eq!((late.status, late.reason), (409, "moderation.report_closed"), "{late:?}");
    // Three days on it is still there.
    let later = chrono::Utc::now().timestamp_millis() + 3 * DAY_MS;
    b.rooms.settle_reports(&b.pen, &mut BTreeMap::new(), later).await.expect("B counts");
    let me = b.rooms.speaker(&on_b, b.pen.iss()).await.unwrap().expect("B's key");
    assert_eq!(held_for_viewer(&b.rooms, &on_b, &[m], &me).await.get(&m), Some(&Hold::Shown));
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_nobody_answers_for_is_taken_away() {
    let (a, b, on_a, on_b) = pair().await;
    let m = a.rooms.send(&on_a, &a.pen, &rooms::text_inner("nobody speaks up for this"), None).await.expect("send").id;
    let other = a.rooms.send(&on_a, &a.pen, &rooms::text_inner("and this is fine"), None).await.expect("send").id;
    assert!(text_on(&b, &on_b, &m).await && text_on(&b, &on_b, &other).await, "B never had the messages");
    let report = b.rooms.flag_item(&on_b, &b.pen, &m, "reported").await.expect("B reports");
    reports(&a, &on_a, |r| r.reports.len() == 1).await;

    let now = chrono::Utc::now().timestamp_millis();
    for (n, room) in [(&a, &on_a), (&b, &on_b)] {
        // Today each device only says since when it counts, and says it once.
        let mut over = BTreeMap::new();
        assert_eq!(n.rooms.settle_reports(&n.pen, &mut over, now).await.expect("count"), 1, "its own start");
        assert_eq!(n.rooms.settle_reports(&n.pen, &mut over, now).await.expect("count"), 0, "a second time");
        let dir = n.engine.federation_directory();
        assert!(dir.purge_execution(&rooms::hex_of(&report)).await.expect("read").is_none(), "too early");
        // Three days on it is taken away, and the other message is not.
        n.rooms.settle_reports(&n.pen, &mut over, now + 3 * DAY_MS).await.expect("count");
        let e = dir.purge_execution(&rooms::hex_of(&report)).await.expect("read").expect("taken away on this device");
        assert!(e.finalized_at.is_none(), "deleted for good only after 30 days: {e:?}");
        let texts: Vec<String> = n.rooms.messages(room, n.pen.iss()).await.expect("read").iter().map(|m| format!("{m:?}")).collect();
        assert!(!texts.iter().any(|t| t.contains("nobody speaks up")), "{texts:?}");
        assert!(texts.iter().any(|t| t.contains("and this is fine")), "{texts:?}");
        // And after the 30 days it is deleted.
        n.rooms.settle_reports(&n.pen, &mut BTreeMap::new(), now + 40 * DAY_MS).await.expect("count");
        let e = dir.purge_execution(&rooms::hex_of(&report)).await.expect("read").expect("still written down");
        assert!(e.finalized_at.is_some(), "{e:?}");
    }
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// A moderator removes a message and its edit for everybody: gone on both devices at
/// once, deleted after 30 days, and what is beside it stays. A member can't.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moderator_removes_an_item_for_everybody() {
    let (a, b, on_a, on_b) = pair().await;
    let m = b.rooms.send(&on_b, &b.pen, &rooms::text_inner("first words"), None).await.expect("send").id;
    b.rooms.edit(&on_b, &b.pen, &m, &rooms::text_inner("second words")).await.expect("edit");
    let other = b.rooms.send(&on_b, &b.pen, &rooms::text_inner("and this is fine"), None).await.expect("send").id;
    assert!(text_on(&a, &on_a, &m).await && text_on(&a, &on_a, &other).await, "A never had the messages");
    let words = |n: &Node, room: &RoomView| {
        let (rooms, room, me) = (n.rooms.clone(), room.clone(), n.pen.iss().to_owned());
        async move { format!("{:?}", rooms.messages(&room, &me).await.expect("read")) }
    };
    let edited = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        words(&a, &on_a).await.contains("second words").then_some(())
    })
    .await;
    assert!(edited.is_some(), "A never had the edit");

    let no = b.rooms.take_down(&on_b, &b.pen, &other, None).await.expect_err("B moderates nothing");
    assert_eq!((no.status, no.reason), (403, "community.not_a_moderator"), "{no:?}");
    let act = a.rooms.take_down(&on_a, &a.pen, &m, Some("insults somebody")).await.expect("A removes it");
    assert_eq!(a.rooms.take_down(&on_a, &a.pen, &m, None).await.expect("again"), act, "one removal of one item");
    let gone = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.acts_on(&on_b, b.pen.iss(), &m).await.ok().filter(|a| a.len() == 1)
    })
    .await
    .expect("B never heard of the removal");
    assert_eq!((gone[0].what, gone[0].standing, gone[0].mine, gone[0].can_be_lifted), ("removed", "stands", false, false), "{gone:?}");

    let now = chrono::Utc::now().timestamp_millis();
    for (n, room) in [(&a, &on_a), (&b, &on_b)] {
        n.rooms.settle_takedowns(now).await.expect("carried out");
        let me = n.rooms.speaker(room, n.pen.iss()).await.unwrap().expect("a key");
        let held = held_for_viewer(&n.rooms, room, &[m, other], &me).await;
        assert_eq!(held.get(&m), Some(&Hold::Held { flags: Vec::new(), classes: Vec::new() }), "removed, and nobody can look behind it");
        assert_eq!(held.get(&other), Some(&Hold::Shown));
        let text = words(n, room).await;
        assert!(!text.contains("first words") && !text.contains("second words"), "{text}");
        assert!(text.contains("and this is fine"), "{text}");
        let dir = n.engine.federation_directory();
        let id = rooms::hex_of(&act);
        assert!(dir.purge_execution(&id).await.expect("read").expect("carried out here").finalized_at.is_none());
        assert_eq!(n.rooms.settle_takedowns(now + 20 * DAY_MS).await.expect("too early"), 0);
        assert_eq!(n.rooms.settle_takedowns(now + 40 * DAY_MS).await.expect("after 30 days"), 2, "the message and its edit");
        assert!(dir.purge_execution(&id).await.expect("read").expect("still written down").finalized_at.is_some());
        assert!(words(n, room).await.contains("and this is fine"));
    }

    // B moderates as well, and then B can.
    let bob = b.rooms.speaker(&on_b, b.pen.iss()).await.unwrap().expect("B's key");
    let offer = a.rooms.offer_duty(&on_a, &a.pen, &bob).await.expect("A asks B to moderate");
    let accepted = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.accept_duty(&on_b, &b.pen, &offer, true).await.ok().filter(|now| *now)
    })
    .await;
    assert!(accepted.is_some(), "B never moderated");
    let theirs = a.rooms.send(&on_a, &a.pen, &rooms::text_inner("A's own"), None).await.expect("send").id;
    assert!(text_on(&b, &on_b, &theirs).await, "B never had it");
    let took = rooms_support::until(60, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        // The second row comes by itself and may be a moment later.
        let _ = b.rooms.accept_duty(&on_b, &b.pen, &offer, true).await;
        b.rooms.take_down(&on_b, &b.pen, &theirs, None).await.ok()
    })
    .await;
    assert!(took.is_some(), "B can't remove: {:?}", b.rooms.take_down(&on_b, &b.pen, &theirs, None).await);
    // A wrote it and appeals; B removed it and can't decide that.
    let asked = a.rooms.appeal(&on_a, &a.pen, &theirs, "procedural_error").await.expect("A appeals");
    assert_eq!(a.rooms.appeal(&on_a, &a.pen, &theirs, "new_evidence").await.expect("again"), asked, "one appeal");
    let no = b.rooms.appeal(&on_b, &b.pen, &theirs, "procedural_error").await.expect_err("B did not write it");
    assert_eq!((no.status, no.reason), (403, "moderation.not_your_item"), "{no:?}");
    let heard = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.appeal_of(&on_b, &theirs, &bob).await.ok().flatten().filter(|v| v.asked)
    })
    .await
    .expect("B never heard of the appeal");
    assert!(!heard.i_can_decide && heard.outcome.is_none(), "{heard:?}");
    let no = b.rooms.decide_appeal(&on_b, &b.pen, &theirs, true).await.expect_err("B removed it");
    assert_eq!((no.status, no.reason), (403, "moderation.not_yours_to_decide"), "{no:?}");
    assert!(!b.rooms.waits_for_word(b.pen.iss()).await.expect("B's list").iter().any(|w| w.what == "appeal"));
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_objects_to_what_a_moderator_did() {
    let (a, b, on_a, on_b) = pair().await;
    let m = b.rooms.send(&on_b, &b.pen, &rooms::text_inner("B's own"), None).await.expect("send").id;
    assert!(text_on(&a, &on_a, &m).await, "A never had the message");
    let act = a.rooms.flag_item(&on_a, &a.pen, &m, "infohazard").await.expect("A withholds it");
    let own = a.rooms.object(&on_a, &a.pen, &act, None).await.expect_err("A's own");
    assert_eq!(own.reason, "moderation.own_act", "{own:?}");

    let seen = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.acts_on(&on_b, b.pen.iss(), &m).await.ok().filter(|a| a.len() == 1)
    })
    .await
    .expect("B never saw what A did");
    // Two in the room: one objection is not more than half of two voices.
    assert_eq!((seen[0].standing, seen[0].still_needed, seen[0].can_be_lifted, seen[0].mine), ("stands", 2, false, false), "{seen:?}");
    let o = b.rooms.object(&on_b, &b.pen, &act, Some("it is a recipe")).await.expect("B objects");
    assert_eq!(b.rooms.object(&on_b, &b.pen, &act, None).await.expect("again"), o, "one objection of one member");
    let seen = b.rooms.acts_on(&on_b, b.pen.iss(), &m).await.expect("read");
    assert_eq!((seen[0].objections, seen[0].still_needed, seen[0].i_objected), (1, 1, true), "{seen:?}");
    b.rooms.take_back(&on_b, &b.pen, &act).await.expect("B takes it back");
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// Who says at once that they are an adult is asked nothing more; who is a minor cannot
/// say it, and is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_adult_moderates() {
    let (a, b, on_a, on_b) = pair().await;
    let bob = b.rooms.speaker(&on_b, b.pen.iss()).await.unwrap().expect("B's key in the room");
    let offer = a.rooms.offer_duty(&on_a, &a.pen, &bob).await.expect("A asks B to moderate");
    rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.waits_for_word(b.pen.iss()).await.ok().filter(|w| !w.is_empty())
    })
    .await
    .expect("B never heard of it");

    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let d = ciris_persist::ask::produce::age_self_declared(&b.pen.pen, "16_17", now, None).expect("B's age");
    let st = b.pen.sign(&d).await.expect("sign");
    b.engine.put_edition2_statement(&st, None).await.expect("kept");
    for adult in [true, false] {
        let no = b.rooms.accept_duty(&on_b, &b.pen, &offer, adult).await.expect_err("B is 16 or 17");
        assert_eq!((no.status, no.reason), (403, "community.moderator_not_an_adult"), "{no:?}");
    }
    assert!(b.rooms.waits_for_word(b.pen.iss()).await.expect("B's list").is_empty());
    assert!(!b.rooms.moderators(&on_b).await.expect("read").now.contains(&bob));
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}

/// An offer to moderate is told to whom it is made, until they accept it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_to_moderate_waits_for_the_one_it_is_made_to() {
    let (a, b, on_a, on_b) = pair().await;
    let bob = b.rooms.speaker(&on_b, b.pen.iss()).await.unwrap().expect("B's key in the room");
    let offer = a.rooms.offer_duty(&on_a, &a.pen, &bob).await.expect("A asks B to moderate");
    let waits = rooms_support::until(120, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.waits_for_word(b.pen.iss()).await.ok().filter(|w| !w.is_empty())
    })
    .await
    .expect("B never heard of it");
    assert_eq!((waits.len(), waits[0].what.as_str(), &waits[0].id, &waits[0].room), (1, "moderator_offer", &rooms::hex_of(&offer), &Some(on_b.group.clone())));
    assert!(a.rooms.waits_for_word(a.pen.iss()).await.expect("A's list").is_empty());
    // B accepts as an app before 0.7.14 does, and moderates.
    assert!(b.rooms.accept_duty(&on_b, &b.pen, &offer, false).await.expect("B accepts"));
    // That they are an adult is asked for, under the same id, until they say it.
    let waits = b.rooms.waits_for_word(b.pen.iss()).await.expect("B's list");
    assert_eq!(waits.iter().map(|w| (w.what.as_str(), &w.id)).collect::<Vec<_>>(), [("moderator_statement", &rooms::hex_of(&offer))]);
    assert!(b.rooms.accept_duty(&on_b, &b.pen, &offer, true).await.expect("B says it"));
    assert!(b.rooms.waits_for_word(b.pen.iss()).await.expect("B's list").is_empty());
    // A has the statement as well, and still counts B among the moderators.
    let there = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let now = a.rooms.moderators(&on_a).await.ok()?.now;
        (now.contains(&bob) && a.rooms.statement_owed(&on_a, &bob).await.ok()?.is_none()).then_some(())
    })
    .await;
    assert!(there.is_some(), "A never had B's statement: {:?}", a.rooms.moderators(&on_a).await);
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
