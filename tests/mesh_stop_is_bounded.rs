//! **A clean stop's mesh step is held to one bound** (CIRISServer#1085).
//!
//! Until 0.7.7 `MeshRuntime::shutdown` gave edge's tasks the deadline and then
//! the Reticulum layer another deadline, so the step the constant called 5 s
//! was bounded at 10 s; in the field it took 5 s on nearly every stop (a task
//! of edge's does not end when told and is aborted at the deadline) and the
//! whole stop could pass Docker's 10 s. These start an idle node's mesh in
//! process and time its stop.
//!
//! `cargo test --test mesh_stop_is_bounded -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        if (20000..60000).contains(&p) {
            return p;
        }
    }
    panic!("no free port");
}

/// Start an idle node's mesh, let it settle, and time `shutdown(deadline)`.
async fn time_an_idle_stop(name: &'static str, seed: u8, deadline: Duration) -> Duration {
    let listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let a = rooms_support::node(name, seed, Some((listen, Vec::new()))).await;
    let mesh = a.mesh.clone().expect("the mesh started");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let t0 = Instant::now();
    mesh.shutdown(deadline).await;
    let took = t0.elapsed();
    println!("{name}: mesh step took {took:?} (deadline {deadline:?})");
    let _ = std::fs::remove_dir_all(&a.home);
    took
}

/// The production deadline is the whole step's bound, edge and layer together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_nodes_mesh_stops_within_the_deadline() {
    let deadline = ciris_server::mesh_runtime::SHUTDOWN_DEADLINE;
    let took = time_an_idle_stop("stop-bound", 0x71, deadline).await;
    assert!(
        took <= deadline + Duration::from_millis(500),
        "the mesh step took {took:?}, past its bound of {deadline:?}: edge and the Reticulum layer \
         must share one deadline, not have one each"
    );
}

/// A short deadline is held too: the layer gets what edge left, not a
/// deadline of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_deadline_bounds_the_whole_mesh_step() {
    let deadline = Duration::from_millis(1_500);
    let took = time_an_idle_stop("stop-short", 0x72, deadline).await;
    assert!(
        took <= deadline + Duration::from_millis(500),
        "the mesh step took {took:?} with a deadline of {deadline:?}"
    );
}

/// A stop that runs out of time is let go half way. The layer's own runtime
/// went down with it, in the middle of an async context, and that panics: the
/// rest of the node's stop was skipped (seen in 12 of 60 stops of 0.7.8). It
/// must end quietly, and what was begun must still be carried out: the port is
/// free again soon after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_without_enough_time_does_not_panic_and_still_ends() {
    for (name, seed, deadline) in [("stop-none", 0x74, Duration::ZERO), ("stop-little", 0x75, Duration::from_millis(3))] {
        let listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let a = rooms_support::node(name, seed, Some((listen, Vec::new()))).await;
        let mesh = a.mesh.clone().expect("the mesh started");
        assert!(TcpListener::bind(listen).is_err(), "premise: the mesh holds its port");
        mesh.shutdown(deadline).await;
        let t0 = Instant::now();
        while TcpListener::bind(listen).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(20), "{name}: the port is still held; the stop was not carried out");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("{name}: the port was free after {:?}", t0.elapsed());
        let _ = std::fs::remove_dir_all(&a.home);
    }
}

/// What the issue asks for once edge's tasks end when told (edge's next
/// release): an idle node's mesh stops in well under a second, never at the
/// abort. Ignored until the server pins that edge; run it with `--ignored`
/// to see whether the pinned edge does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "waits on edge: a task of edge 47.6.3 does not end at the stop signal and is aborted at the deadline"]
async fn an_idle_nodes_mesh_stops_in_under_a_second() {
    let took = time_an_idle_stop("stop-fast", 0x73, ciris_server::mesh_runtime::SHUTDOWN_DEADLINE).await;
    assert!(took < Duration::from_secs(1), "the mesh step of an idle node took {took:?}");
}
