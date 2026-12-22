//! **The test-only key-open delay** (CIRISServer#1090): in a test-anchor
//! build, each open of a person's key sleeps the time the environment asks
//! for, inside the time counted, so a CI runner with software keys behaves
//! like a phone's secure chip. A release build has no such code
//! (`key_open_totals::the_key_open_delay_exists_only_in_test_anchor_builds`).
//!
//! A run of its own: the variable is read once per process.
//!
//! `cargo test --features test-anchor --test key_open_delay -- --nocapture`
#![cfg(feature = "test-anchor")]

mod rooms_support;

use std::time::{Duration, Instant};

const DELAY_MS: u64 = 400;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_open_of_a_persons_key_takes_the_delay() {
    // Before any key is opened in this process: the delay is read once.
    std::env::set_var(["CIRIS_TEST_", "KEY_OPEN_DELAY_MS"].concat(), DELAY_MS.to_string());
    let n = rooms_support::node("keydelay", 0x92, None).await;
    assert!(n.claimed.is_ok(), "claimed: {:?}", n.claimed);
    let (opens0, ms0) = ciris_server::owner_signer_capsule::loop_key_open_totals();
    let t0 = Instant::now();
    let opened =
        ciris_server::owner_signer_capsule::for_owned_node_in(&n.engine, &n.node_key, n.home.join("user_seeds")).await;
    let took = t0.elapsed();
    assert!(opened.is_ok(), "the owner's pen opens: {:?}", opened.err());
    assert!(took >= Duration::from_millis(DELAY_MS), "an open took {took:?}, under the delay of {DELAY_MS} ms");
    let (opens1, ms1) = ciris_server::owner_signer_capsule::loop_key_open_totals();
    assert_eq!(opens1, opens0 + 1, "one open counted");
    assert!(ms1 - ms0 >= DELAY_MS, "the delay is inside the time counted: {} ms", ms1 - ms0);
    let _ = std::fs::remove_dir_all(&n.home);
}
