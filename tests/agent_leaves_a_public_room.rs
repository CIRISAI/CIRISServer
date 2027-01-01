//! 0.7.14 (CIRISServer#1172) — **an agent leaves a public room by its own word**
//! (CC 4.5.4: an agent's withdrawal of its own seat ends it). Its key is on
//! nobody's device list, so its resignation names none (CC 2.6.1.4); until 0.7.13
//! it was refused for that.
//!
//! Public rooms are off on every real node; the suites keep their code tested.
//!
//! `cargo test --features test-anchor --test agent_leaves_a_public_room -- --nocapture`

mod rooms_support;

use ciris_persist::ask::produce::{self as pr, Change, GroupKind, Proposal, RoomVoice, VoiceEntries};
use ciris_persist::ask::seats;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::prelude::Engine;
use ciris_server::rooms::Writer;

async fn put(engine: &Engine, by: &Writer, d: &Draft) -> [u8; 32] {
    let st = by.sign(d).await.expect("signed");
    engine.put_edition2_statement(&st, None).await.expect("put");
    RowId::of_statement(&st).expect("a row").0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_leaves_a_public_room() {
    let a = rooms_support::node_with_agent("aglv", 0x51, 0x52, None, true).await;
    a.claimed.as_ref().expect("claimed");
    let agent = Writer::of(rooms_support::signer_of(0x52, "qa-aglv-agent")).await.expect("the agent's pen");
    let dir = a.engine.federation_directory();
    let room = a.rooms.found(&a.pen, "with an assistant", false).await.expect("found");
    assert_eq!(room.roster, [a.person.clone()], "founded without it, and it is let in afterwards");

    let gid = seats::group_id32(&room.group).expect("a group id");
    let head = || async { seats::roster_heads(dir.as_ref(), &gid).await.expect("heads").heads[0].0 };
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
    let speaks = a.engine.mls_signer_voice(&a.person).await.expect("read").expect("the person's list");
    let h = head().await;
    let proposal = Proposal {
        kind: GroupKind::Community,
        group: &room.group,
        head: &h,
        role: None,
        asserted_at_ms: now,
        expires_at_ms: now + 600_000,
        voice: speaks.room_voice(),
        voice_entries: VoiceEntries::NoneCited,
    };
    let asked = put(&a.engine, &a.pen, &pr::propose_member(&a.pen.pen, agent.iss(), &proposal).expect("proposal")).await;
    let own = seats::own_first_records(dir.as_ref(), &agent.iss().to_owned()).await.expect("the agent's own record");
    assert!(!own.is_empty(), "nothing would say that it is an agent's key");
    let yes = pr::accept_invitation(&agent.pen, GroupKind::Community, &room.group, &asked, None, &RoomVoice::Public, &own, now + 1).expect("acceptance");
    let yes = put(&a.engine, &agent, &yes).await;
    let change = Change {
        kind: GroupKind::Community,
        group: &room.group,
        member: agent.iss(),
        head: &h,
        further_heads: &[],
        effective_at_ms: now + 2,
        asserted_at_ms: now + 2,
        voice: speaks.room_voice(),
        voice_entries: VoiceEntries::NoneCited,
    };
    put(&a.engine, &a.pen, &pr::counted_widening(&a.pen.pen, &change, &yes, None, now + 2).expect("widening")).await;
    let with = a.rooms.view(&room.group).await.expect("read").expect("the room");
    assert!(with.roster.iter().any(|k| k == agent.iss()), "the agent was not let in: {with:?}");

    a.rooms.leave(&with, &agent).await.unwrap_or_else(|r| panic!("the agent can't leave: {r:?}"));
    let after = a.rooms.view(&room.group).await.expect("read").expect("the room");
    assert_eq!(after.roster, [a.person.clone()], "its seat is still there");
    // The person who let it in leaves as before.
    a.rooms.leave(&after, &a.pen).await.unwrap_or_else(|r| panic!("the person can't leave: {r:?}"));
    let _ = std::fs::remove_dir_all(&a.home);
}
