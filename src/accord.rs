//! **The HUMANITY_ACCORD surface** (CIRISServer#41, CC 4.2): what this node
//! serves of the kill-switch, composed over persist.
//!
//! * `GET /v1/accord/halt-status`: the halt in force and the disk latch
//!   ([`crate::accord_halt_status`]).
//! * `POST /v1/accord/rows`: the accord row door. Invocations and lifecycle
//!   rows go to persist's `halt::put_accord_row`, which verifies them against
//!   the seats of the genesis in force. Rows from peers reach the same door
//!   through persist's replicated one.
//! * The holder-device acts (`/v1/accord/halt`, `/drill`, `/sign-bytes`) are in
//!   [`crate::accord_invoke`] and [`crate::accord_sign_bytes`].
//! * 0.7.7: what waits on someone and the accord's history
//!   ([`crate::accord_waiting`]), and a drill or a halt signed on a holder's
//!   own device ([`crate::accord_device`]).
//!
//! A halt pauses agents and never stops the node; it ends by a majority
//! `accord:lifecycle:active` row, or lapses with its fuse
//! ([`crate::accord_halt`]).

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;

use crate::gone::persist::prelude::Engine;

/// Where a halt latches and whom it replicates to, built from
/// [`crate::config::ServerConfig`] in `compose.rs`; [`AccordHalt::disabled`] is
/// the inert default used by unit tests that don't exercise the halt path.
#[derive(Clone)]
pub struct AccordHalt {
    /// The node `home` the [`crate::accord_halt::HALT_LATCH_FILE`] is written
    /// under. `None` disables the disk latch (test / no-home contexts).
    pub home: Option<PathBuf>,
    /// Known-peer base URLs (e.g. `http://10.0.0.2:4243`), self excluded. From
    /// `bootstrap_peers`; may be empty.
    pub peers: Vec<String>,
    /// This node's federation `key_id`.
    pub node_id: Option<String>,
}

impl AccordHalt {
    /// The inert default: no disk latch, no peers.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            home: None,
            peers: Vec::new(),
            node_id: None,
        }
    }
}

/// The accord router — merge onto the read-API listener. [`router`] uses the inert
/// [`AccordHalt::disabled`] (no disk latch, no peers); `compose.rs` wires the
/// live halt config via [`router_with_halt`].
pub fn router(engine: Arc<Engine>) -> Router {
    router_with_halt(engine, AccordHalt::disabled())
}

/// The accord router with an explicit [`AccordHalt`] (the prod entry: the disk
/// latch under `home`).
pub fn router_with_halt(engine: Arc<Engine>, halt: AccordHalt) -> Router {
    // 0.6 (persist 62.0.3): the halt READ (#924: the halt in force and the
    // disk latch, in 0.5's shape) and the accord row door (POST
    // /v1/accord/rows: invocations and lifecycle rows, routed by persist's
    // `halt::put_accord_row`). Rows from peers reach the same doors through
    // persist's replicated door. The live node (a home) also checkpoints the
    // fuse. 0.5's message and release routes stay unported.
    if halt.home.is_some() {
        crate::accord_halt_status::spawn_fuse_checkpoint(Arc::clone(&engine), std::time::Duration::from_secs(60));
    }
    tracing::info!("0.6: accord halt-status and the accord row door mounted");
    crate::accord_halt_status::router(Arc::clone(&engine), halt.home)
        // 0.7.7: what waits on someone and the accord's history (#1050), and
        // the drill and halt signed on a holder's own device (#1049).
        .merge(crate::accord_waiting::router(Arc::clone(&engine)))
        .merge(crate::accord_device::router(engine))
}

