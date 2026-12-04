//! **The capacity scorer on 0.6** (CIRISServer#931): restored on persist 62.
//!
//! What a node can witness today: a pass runs over the node's own store and
//! answers. A scored window needs traces from another node's agent and the
//! subject's analyze grant read back, neither of which 0.6 has a path for yet
//! (no share trigger; persist 62.0.4 answers the consent fold `Unsupported`).

mod rooms_support;

use ciris_server::scorer::{self, ScorerConfig};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_over_a_node_with_no_traces_scores_no_one() {
    let a = rooms_support::node("scorer62", 0x72, None).await;
    let me = a.engine.local_derived_key_id().await.expect("this node's key id");
    let emitted = scorer::run_pass(&a.engine, &me, &ScorerConfig::default())
        .await
        .expect("a pass over an empty corpus is a pass, not an error");
    assert_eq!(emitted, 0);
    let _ = std::fs::remove_dir_all(&a.home);
}
