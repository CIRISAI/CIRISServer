//! CIRISServer binary — the headless fabric node entry point.
//!
//! Thin shell: all composition lives in the `ciris_server` library
//! (src/lib.rs), which is ALSO built as a PyO3 abi3 wheel that CIRISAgent
//! consumes. `agent = fabric node + brain` — one cohabitation composition, two
//! shapes (MISSION.md §1.2/§6). See lib.rs and MISSION.md.

use anyhow::Result;

fn main() -> Result<()> {
    // Before any verb opens a store, the CLI's offline verbs included: the serve
    // path's own call comes too late for them (the macOS CLI hole of 0.5.246).
    ciris_server::key_tier::apply_apple_store_defaults();
    // The floor lives in the library, not here: `main.rs` is one of THREE runtime
    // construction sites, and the other two host the embedded agent/fold serve
    // path on exactly the small hosts this exists for (CIRISServer#501).
    let workers = ciris_server::node_runtime::worker_threads();
    // The process's name on the host: `CIRIS_NODE_LABEL`, else `ciris-node`.
    ciris_server::node_runtime::set_process_name(&ciris_server::node_runtime::label());
    let runtime = ciris_server::node_runtime::build(&ciris_server::node_runtime::label())?;
    let result = runtime.block_on(ciris_server::cli_entry::run_cli(std::env::args().skip(1).collect(), workers));
    // A bounded runtime shutdown (CIRISServer#568): a blocking-pool thread
    // parked in a transport read would otherwise hold the process open after
    // the serve has returned — the implicit `Drop` waits for it without limit.
    // Every task the teardown left behind by name is cancelled here.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    result
}

