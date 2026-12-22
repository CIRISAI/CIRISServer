//! 0.7.7 (CIRISServer#1020, #1086, #956): **when a contact was accepted on
//! this device**, kept in the node's sealed store beside the removal mark.
//!
//! The catch-up hands persist's `owed_by` this instant as the acceptance, and
//! persist compares it with the instant an end of one of the person's
//! bindings to the contact was stated. So it is the latest acceptance on this
//! device, it does not move with the dial hint's record time (which edge
//! writes again at every dial by the code), it is set anew on a re-accept,
//! and it is dropped when the contact is removed here. A contact held from
//! before the record existed is recorded once, at its first read, and never
//! moved again.
//!
//! `cargo test --test contact_acceptance_v077 -- --nocapture`

mod rooms_support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_acceptance_record_is_kept_moved_only_by_an_acceptance_and_dropped_on_removal() {
    let n = rooms_support::node("acc077", 0x77, None).await;
    if let Err(e) = &n.claimed {
        panic!("claim: {e}");
    }
    let me = n.person.clone();
    let bob = "urn:ietf:params:oauth:ckt:sha-256:bob-acceptance-test".to_owned();
    let carol = "urn:ietf:params:oauth:ckt:sha-256:carol-acceptance-test".to_owned();
    let now = || u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();

    // Set: the add (or adoption) on this device records now.
    let t0 = now();
    n.rooms.note_contacts_accepted(&me, std::slice::from_ref(&bob)).await.expect("kept");
    let first = n.rooms.contact_accepted_at(&me, &bob, 1).await.expect("read");
    assert!(first >= t0 && first <= now(), "the acceptance is the add's instant: {first} (from {t0})");

    // Kept across dials: whatever the hint's record time says now (each dial
    // by the code writes it again), the acceptance does not move.
    let later_dial = now() + 3_600_000;
    assert_eq!(n.rooms.contact_accepted_at(&me, &bob, later_dial).await.expect("read"), first, "a dial does not move it");
    assert_eq!(n.rooms.contact_accepted_at(&me, &bob, 2).await.expect("read"), first, "nor an older hint time");

    // Set anew on a re-accept.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    n.rooms.note_contacts_accepted(&me, std::slice::from_ref(&bob)).await.expect("kept");
    let again = n.rooms.contact_accepted_at(&me, &bob, 1).await.expect("read");
    assert!(again > first, "a re-accept records the new instant: {again} after {first}");

    // Dropped on removal: the next read finds none and records the instant it
    // is handed once (here the hint's time, as for a contact from 0.7.6).
    let t_removed = now();
    n.rooms.set_contacts_removed(&me, std::slice::from_ref(&bob), true).await.expect("removed");
    // The removal mark keeps its instant (CC 2.6.8: a later acceptance on any
    // device brings the contact back).
    let at = n.rooms.contact_removed_at(&me, &bob).await.expect("read").expect("marked");
    assert!(at >= t_removed && at <= now(), "the mark states the removal's instant: {at}");
    assert_eq!(n.rooms.contact_accepted_at(&me, &bob, 4_242).await.expect("read"), 4_242, "dropped by the removal");
    // Added again: a new acceptance, and the removal mark is cleared.
    n.rooms.set_contacts_removed(&me, std::slice::from_ref(&bob), false).await.expect("added again");
    n.rooms.note_contacts_accepted(&me, std::slice::from_ref(&bob)).await.expect("kept");
    assert!(n.rooms.contact_accepted_at(&me, &bob, 1).await.expect("read") > 4_242);
    assert!(!n.rooms.contact_removed(&me, &bob).await.expect("read"));
    assert_eq!(n.rooms.contact_removed_at(&me, &bob).await.expect("read"), None);

    // The one-time fill for a contact held from before the record: recorded
    // once, at the first read, and never moved again.
    assert_eq!(n.rooms.contact_accepted_at(&me, &carol, 1_000).await.expect("read"), 1_000, "first read records the hint's time");
    assert_eq!(n.rooms.contact_accepted_at(&me, &carol, 9_000).await.expect("read"), 1_000, "a later dial does not move it");
    assert_eq!(n.rooms.contact_accepted_at(&me, &carol, 500).await.expect("read"), 1_000, "nor does an earlier time");

    // A request ignored on this device lists as ignored, and un-ignoring
    // drops the mark (CIRISServer#1060).
    n.rooms.set_contact_request_ignored(&me, "grant-1", Some(&bob)).await.expect("ignored");
    let ignores = n.rooms.contact_request_ignores(&me).await.expect("read");
    assert_eq!(ignores.get("grant-1"), Some(&bob), "{ignores:?}");
    n.rooms.set_contact_request_ignored(&me, "grant-1", None).await.expect("un-ignored");
    assert!(n.rooms.contact_request_ignores(&me).await.expect("read").is_empty());
}
