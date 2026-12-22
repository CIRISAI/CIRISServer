//! **Opens of a person's key are counted, and the reads that open none move
//! no count** (CIRISServer#1090).
//!
//! 0.7.6 made the room reads open no key. On a TPM the difference was 734 ms
//! against 18 ms a read; on a CI runner the keys are software and cost almost
//! nothing, so timing could not tell the releases apart. These read the
//! node's own totals (`host.owner_key_opens_total` and
//! `host.loop_key_opens_total` on `GET /v1/federation/metrics`) instead.
//!
//! One case opens keys, so the process-wide totals are this case's alone.
//!
//! `cargo test --test key_open_totals -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use ciris_server::room_mail::{self, PenSource};
use serde_json::{json, Value};

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().unwrap()
}

/// The four totals as `GET /v1/federation/metrics` serves them.
fn totals() -> (u64, u64, u64, u64) {
    let m = ciris_server::federation_surface::metrics(None);
    let h = &m["data"]["host"];
    let n = |k: &str| h[k].as_u64().unwrap_or_else(|| panic!("host.{k} is a count: {m}"));
    (
        n("owner_key_opens_total"),
        n("owner_key_open_ms_total"),
        n("loop_key_opens_total"),
        n("loop_key_open_ms_total"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_count_one_open_each_and_the_room_reads_count_none() {
    let n = rooms_support::node("keyopens", 0x91, Some((free_addr(), Vec::new()))).await;
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);

    // The mail loop, as a served node runs it: its first pen open is the
    // node's own (the loop totals), never a request's.
    let (req0, _, loop0, _) = totals();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mail = room_mail::spawn(
        n.rooms.clone(),
        PenSource::OwnedNode { node_key: n.node_key.clone(), seed_dir: n.home.join("user_seeds") },
        stop_rx,
    );
    let opened = rooms_support::until(30, || async { (totals().2 > loop0).then_some(()) }).await;
    assert!(opened.is_some(), "the mail loop's pen open did not move the loop totals; notes {:?}", n.rooms.notes());
    assert_eq!(totals().0, req0, "the loop's open is not counted as a request's");

    // Each write that signs as the person opens the key once, for the request.
    let (r, _, _, _) = totals();
    let (st, room) = n.post("/v1/communities", json!({"name": "counted", "private": true})).await;
    assert_eq!(st.as_u16(), 201, "found: {room}");
    let id = room["community_id"].as_str().expect("community_id").to_owned();
    assert_eq!(totals().0, r + 1, "founding a room opened the key once");
    let (r, _, _, _) = totals();
    let (st, sent) = n.post(&format!("/v1/chat/{id}/messages"), json!({"body": "hello"})).await;
    assert!(st.is_success(), "send: {sent}");
    assert_eq!(totals().0, r + 1, "a message opened the key once");

    // The reads 0.7.6 names open no key, for the request or in the loop they
    // wake (a wake keeps the pen the loop holds).
    let before = totals();
    for path in [
        "/v1/communities".to_owned(),
        format!("/v1/communities/{id}"),
        format!("/v1/chat/{id}/messages"),
        "/v1/self/invites".to_owned(),
    ] {
        for _ in 0..3 {
            let (st, v): (_, Value) = n.get(&path).await;
            assert_eq!(st.as_u16(), 200, "{path}: {v}");
        }
    }
    // Let the passes the reads woke run.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let after = totals();
    assert_eq!(after.0, before.0, "a room read opened the owner's key for the request");
    assert_eq!(after.2, before.2, "a room read made the mail loop open the key again");

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(10), mail).await;
    let _ = std::fs::remove_dir_all(&n.home);
}

/// The test-only delay's variable is read only inside the module that is
/// compiled into test-anchor builds alone: its name appears in no other line
/// of `src/`, so a release build cannot read it.
#[test]
fn the_key_open_delay_exists_only_in_test_anchor_builds() {
    let name = ["CIRIS_TEST_", "KEY_OPEN_DELAY_MS"].concat();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![root];
    let mut found = Vec::new();
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).expect("read src") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&p).expect("read");
                if text.contains(&name) {
                    found.push((p, text));
                }
            }
        }
    }
    assert_eq!(found.len(), 1, "the variable is named in one file: {:?}", found.iter().map(|f| &f.0).collect::<Vec<_>>());
    let (path, text) = &found[0];
    assert!(path.ends_with("owner_signer_capsule.rs"), "{}", path.display());
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim() == "mod test_delay {")
        .expect("the delay's module");
    assert_eq!(lines[start - 1].trim(), "#[cfg(feature = \"test-anchor\")]", "the module is test-anchor only");
    // The module ends at the first line that closes at column 0 after it.
    let end = start + lines[start..].iter().position(|l| *l == "}").expect("the module's end");
    for (i, l) in lines.iter().enumerate() {
        if l.contains(&name) {
            assert!(i > start && i < end, "line {} names the variable outside the test-anchor module: {l}", i + 1);
        }
    }
}
