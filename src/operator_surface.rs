//! `GET /v1/node/state` — the operator's "how is this node" read (0.6 rev 20,
//! CIRISServer#912; 0.5's `operator_surface`, CIRISServer#356).
//!
//! 0.5 composed persist's v39 node-state signals (trust-root drill freshness,
//! key standing, quarantine, consent SLA, peer quota) with the legacy edge's
//! carriage counters. None of those readers exist on persist 62 / edge 47.
//! This read is rebuilt over what 0.6 actually runs, one block per plane, and
//! keeps 0.5's rule: **every value says where it came from, and a reading that
//! failed says so by name** (`{"unreadable": "<why>"}`), never a comforting 0.
//!
//! - `node`: key id, version, pins, started_at (the health `node` block);
//! - `owner`: the owner reading (`auth::ownership::node_owner`);
//! - `mesh`: running, destination, links, attributed peers, the mesh's own
//!   counter totals; `{"started": false}` without a mesh;
//! - `rooms`: the rooms the owner holds on this node (`RoomsHost::rooms_of`);
//! - `disk`: free space, what the node keeps there, and how short it is
//!   ([`crate::disk_watch`]);
//! - `lifecycle`: the phase, loops in a pass, whether a transport sleep is
//!   bound (EDGE-47.0.1), the held load verdict.
//!
//! For the node's host or its owner (`auth::operator_gate`), like the logs:
//! peer ids and room counts are the owner's. Read-only; a dashboard may poll
//! it, but not at a seconds cadence (the owner and room reads hit the store).

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ciris_persist::prelude::Engine;
use serde_json::{json, Value};

use crate::rooms::RoomsHost;

#[derive(Clone)]
struct St {
    engine: Arc<Engine>,
    home: PathBuf,
    rooms: Option<RoomsHost>,
}

/// The router. `home` is the node's home directory (the disk block);
/// `rooms`, the node's rooms (none: the block says so).
pub fn router(engine: Arc<Engine>, home: PathBuf, rooms: Option<RoomsHost>) -> Router {
    Router::new()
        .route("/v1/node/state", axum::routing::get(get_state))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&engine),
            crate::auth::operator_gate::require_operator,
        ))
        .with_state(St { engine, home, rooms })
}

fn unreadable(why: impl std::fmt::Display) -> Value {
    json!({ "unreadable": why.to_string() })
}

async fn get_state(State(st): State<St>) -> Response {
    Json(state(&st.engine, &st.home, st.rooms.as_ref(), crate::mesh_runtime::current().as_deref()).await)
        .into_response()
}

/// The read itself, for a test that names its own mesh (several in one process).
pub async fn state(
    engine: &Engine,
    home: &std::path::Path,
    rooms: Option<&RoomsHost>,
    mesh: Option<&crate::mesh_runtime::MeshRuntime>,
) -> Value {
    // The NODE's key. The engine's own is the agent's where a home has one, and
    // nobody owns an agent's key as a node: every device with an AI answered
    // "no owner, no rooms" until 0.7.10 (Agent, 2026-12-25).
    let node_key = crate::self_identity::resolve(engine, "node_state").await;
    let owner = match &node_key {
        Ok(k) => match crate::auth::ownership::node_owner(engine, k).await {
            Ok(Some(o)) => json!({ "owned": true, "owner": o }),
            Ok(None) => json!({ "owned": false }),
            Err(e) => unreadable(e),
        },
        Err(e) => unreadable(format!("this node's key id: {e}")),
    };
    let mesh_block = match mesh {
        None => json!({ "started": false }),
        Some(m) => {
            let peers = m.attributed_peers();
            let links = m.peers_json();
            json!({
                "started": m.running(),
                "key_id": m.key_id(),
                "destination": hex::encode(m.destination()),
                "links": links.len(),
                "attributed_peers": peers.len(),
                "peers": peers,
                "counters": m.metrics_totals(),
            })
        }
    };
    let rooms_block = match (rooms, owner.get("owner").and_then(Value::as_str)) {
        (None, _) => json!({ "unreadable": "no rooms host on this listener" }),
        (Some(_), None) => json!({ "count": 0, "why": "no owner: rooms are a person's" }),
        (Some(r), Some(person)) => match r.rooms_of(person).await {
            Ok(v) => json!({ "count": v.len() }),
            Err(e) => unreadable(format!("{}: {}", e.reason, e.detail)),
        },
    };
    let disk = crate::disk_watch::json(home);
    json!({
        "node": {
            "key_id": node_key.as_ref().map_or(Value::Null, |k| json!(k)),
            "version": env!("CARGO_PKG_VERSION"),
            "identity": crate::node_identity::wire_json(),
        },
        "owner": owner,
        "mesh": mesh_block,
        "rooms": rooms_block,
        "disk": disk,
        "lifecycle": {
            "phase": crate::node_lifecycle::phase().as_str(),
            "loops_in_pass": crate::node_lifecycle::in_pass(),
            "transport_sleep_bound": crate::node_lifecycle::transport_registered(),
            "load_pressure": crate::edge_hooks::current().as_str(),
            "load_sink_bound": crate::edge_hooks::sink_registered(),
            "cpu_level": crate::capacity_monitor::cpu_level().as_str(),
            "cpu_reported_to_edge": crate::capacity_monitor::REPORT_CPU_TO_EDGE,
        },
    })
}
