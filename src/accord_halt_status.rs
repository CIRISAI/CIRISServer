//! **`GET /v1/accord/halt-status`** on 0.6 (CIRISServer#924): the node's
//! constitutional-halt reading, in 0.5's shape, for the agent's fail-closed
//! halt latch (CIRISAgent `halt_latch.py`, #1231) and the operator.
//!
//! Two sources, either one halts:
//! - **the held halt row** — persist 62's `accord_active_halt` for the accord
//!   (`FederationDirectory::get_active_halt("humanity-accord")`), written by
//!   persist's edition-2 halt door when a verified constitutional invocation
//!   latches (CC 4.2.1.1; `federation::edition2::halt`);
//! - **the disk latch** under the node's home ([`crate::accord_halt`]), the
//!   latch every 0.5 node wrote and a 0.6 node still honours at boot.
//!
//! **Fail closed.** A read that cannot be made answers `halted: null` with the
//! error named, never `false`: the agent's gate must not mistake "cannot read"
//! for "not halted".
//!
//! **The fuse.** The held halt is read through persist 62.0.3's
//! `halt::halt_in_force`: a lone halt whose fuse has run (its counted,
//! monotonic elapsed time; it runs long, never short) or one a counted
//! `active` row ended reads not halted, even before a door clears the table.
//! `halt.fuse_remaining_ms` and `halt.latch` carry persist's reading as is.
//! A disk latch lapses by its own record (`HaltRecord::standing_at`), as in 0.5.
//!
//! Public, as in 0.5: the halt state is what every party needs to know, and
//! the reading carries no secret.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};

use ciris_persist::Engine;

use crate::accord_halt::{halt_latch_path, read_halt_latch, HaltStanding};

/// The accord a 0.6 node's halt rows name (persist's halt door keys the
/// active halt by the accord's `family_key_id`).
pub const ACCORD_FAMILY_KEY_ID: &str = ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID;

#[derive(Clone)]
struct HaltStatusState {
    engine: Arc<Engine>,
    home: Option<PathBuf>,
}

/// The route, for [`crate::accord::router_with_halt`].
pub fn router(engine: Arc<Engine>, home: Option<PathBuf>) -> Router {
    Router::new()
        .route("/v1/accord/halt-status", axum::routing::get(halt_status))
        .route("/v1/accord/rows", axum::routing::post(put_accord_row))
        .with_state(HaltStatusState { engine: Arc::clone(&engine), home })
        .merge(crate::accord_invoke::router(engine))
}

/// **`POST /v1/accord/rows {statement_hex}`** (persist 62.0.3): a holder's
/// app hands this node one signed accord row: a halt invocation
/// (`accord:invoke:*`) or a lifecycle row (`accord:lifecycle:*`, confirm or
/// resume). Persist's `halt::put_accord_row` routes it by family and Verify's
/// reader judges it inside the door; a constitutional halt latches on ONE
/// holder's statement. The row is then held like any other, so the mesh
/// carries it on (peers' replicated doors route it the same way). Open, as
/// 0.5's invocation door was: the authority is the holder's signature, never
/// the caller.
///
/// 200 `{family, new, latched, held}` (invocation) or `{family, outcome,
/// row_id, new}` (lifecycle); 409 `accord.waiting` while the bundle or a key
/// it needs is not held (retry); 422 `accord.row_refused` with persist's
/// token otherwise.
async fn put_accord_row(State(st): State<HaltStatusState>, Json(body): Json<Value>) -> Response {
    let Some(bytes) = body
        .get("statement_hex")
        .and_then(Value::as_str)
        .and_then(|x| hex::decode(x.trim()).ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "accord.bad_request", "reason_id": "accord.bad_request", "detail": "statement_hex: the signed accord row, hex"})),
        )
            .into_response();
    };
    put_row(&st.engine, &bytes).await
}

/// Put one signed accord row through persist's door and answer as
/// `POST /v1/accord/rows` does.
pub(crate) async fn put_row(engine: &Engine, bytes: &[u8]) -> Response {
    use ciris_persist::federation::edition2::halt::{self as h, AccordRowOutcome, LifecycleOutcome};
    let dir = engine.federation_directory();
    match h::put_accord_row(dir.as_ref(), bytes).await {
        Ok(AccordRowOutcome::Invocation(o)) => {
            if o.latched {
                tracing::warn!(target: "ciris_field", "accord: a constitutional halt latched here (POST /v1/accord/rows)");
            }
            Json(json!({"family": "invocation", "new": o.new, "latched": o.latched, "held": o.held})).into_response()
        }
        Ok(AccordRowOutcome::Lifecycle(o)) => {
            let (outcome, new) = match &o {
                LifecycleOutcome::Pending { new, .. } => ("pending", *new),
                LifecycleOutcome::Applied { new, .. } => ("applied", *new),
                LifecycleOutcome::Unchanged { new, .. } => ("unchanged", *new),
            };
            Json(json!({
                "family": "lifecycle",
                "outcome": outcome,
                "kind": match &o { LifecycleOutcome::Applied { kind, .. } => json!(format!("{kind:?}")), _ => Value::Null },
                "row_id": hex::encode(o.row_id().0),
                "new": new,
            }))
            .into_response()
        }
        Err(e) => {
            let detail = e.to_string();
            let waiting = detail.contains("federation_attester_key_unknown");
            (
                if waiting { StatusCode::CONFLICT } else { StatusCode::UNPROCESSABLE_ENTITY },
                Json(json!({
                    "error": if waiting { "accord.waiting" } else { "accord.row_refused" },
                    "reason_id": if waiting { "accord.waiting" } else { "accord.row_refused" },
                    "detail": detail,
                })),
            )
                .into_response()
        }
    }
}

/// The accord fuse's periodic checkpoint (persist 62.0.3
/// `halt::checkpoint_fuse`): every `every`, advance a halt in force's latch to
/// this node's fuse reading and store it, and clear one whose fuse has run.
/// Without it the fuse is still counted at every door within one process;
/// the tick makes the stored latch, and so a restart, run long by at most one
/// period.
pub fn spawn_fuse_checkpoint(engine: Arc<Engine>, every: std::time::Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            let dir = engine.federation_directory();
            match ciris_persist::federation::edition2::halt::checkpoint_fuse(dir.as_ref(), ACCORD_FAMILY_KEY_ID).await {
                Ok(Some(h)) => tracing::info!(halt = %h.halt_id, confirmed = h.confirmed, remaining_ms = ?h.remaining_ms, "accord: fuse checkpointed"),
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "accord: fuse checkpoint failed"),
            }
        }
    })
}

/// The held halt row's reading: `Ok(Some(json))` when one is held.
async fn held_halt(engine: &Engine) -> Result<Option<Value>, String> {
    // persist 62.0.3 restored `halt_in_force`: the latched halt unless a
    // lone halt's fuse has run (counted on this node's monotonic fuse
    // clock) or a counted `active` row ended it. A read; it changes nothing.
    let dir = engine.federation_directory();
    match ciris_persist::federation::edition2::halt::halt_in_force(
        dir.as_ref(),
        ACCORD_FAMILY_KEY_ID,
        chrono::Utc::now(),
    )
    .await
    {
        Ok(None) => Ok(None),
        Ok(Some(h)) => Ok(Some(json!({
            "source": "held_row",
            "family_key_id": ACCORD_FAMILY_KEY_ID,
            "invocation_id": h.halt_id,
            "received_at": h.received_at.to_rfc3339(),
            "confirmed": h.confirmed,
            "fuse_remaining_ms": h.remaining_ms,
            "latch": h.latch.as_ref().and_then(|l| serde_json::to_value(l).ok()),
        }))),
        Err(e) => Err(format!("halt_in_force({ACCORD_FAMILY_KEY_ID}): {e}")),
    }
}

async fn halt_status(State(st): State<HaltStatusState>) -> Response {
    let now = chrono::Utc::now();
    let mut errors: Vec<String> = Vec::new();

    // 1. The held halt row (persist's edition-2 halt door).
    let held = match held_halt(&st.engine).await {
        Ok(h) => h,
        Err(e) => {
            errors.push(e);
            None
        }
    };
    let held_read = errors.is_empty();

    // 2. The disk latch.
    let latch_path = st.home.as_deref().map(halt_latch_path);
    let (disk_halted, disk_lapsed, disk_halt, record) = match st.home.as_deref() {
        None => (Some(false), false, Value::Null, Value::Null),
        Some(home) => match read_halt_latch(home) {
            Ok(None) => (Some(false), false, Value::Null, Value::Null),
            Ok(Some(rec)) => {
                let record = serde_json::to_value(&rec).unwrap_or(Value::Null);
                match rec.standing_at(now) {
                    HaltStanding::InEffect { lapses_at } => (
                        Some(true),
                        false,
                        json!({
                            "source": "disk_latch",
                            "invocation_id": rec.invocation_id,
                            "received_at": rec.received_at().to_rfc3339(),
                            "fuse_secs": rec.fuse_secs(),
                            "lapses_at": lapses_at,
                            "confirmed": rec.confirmed.is_some(),
                            "confirmation": rec.confirmed,
                            "valid_signers": rec.valid_signers,
                        }),
                        record,
                    ),
                    HaltStanding::Lapsed { lapsed_at } => (
                        Some(false),
                        true,
                        json!({
                            "source": "disk_latch",
                            "invocation_id": rec.invocation_id,
                            "received_at": rec.received_at().to_rfc3339(),
                            "fuse_secs": rec.fuse_secs(),
                            "lapsed_at": lapsed_at,
                            "valid_signers": rec.valid_signers,
                        }),
                        record,
                    ),
                }
            }
            Err(e) => {
                errors.push(format!("{e:#}"));
                (None, false, Value::Null, Value::Null)
            }
        },
    };

    // Either source halts; an unreadable source with no halt read is null.
    let halted = if held.is_some() || disk_halted == Some(true) {
        json!(true)
    } else if !held_read || disk_halted.is_none() {
        Value::Null
    } else {
        json!(false)
    };
    let halt = match (&held, disk_halted) {
        (Some(h), _) => h.clone(),
        (None, Some(true)) => disk_halt,
        // A lapsed disk latch is still reported (as 0.5 did), with lapsed.
        (None, _) if disk_lapsed => disk_halt,
        _ => Value::Null,
    };
    let lapsed = held.is_none() && disk_lapsed;
    let (releases, release_token_path) = match st.home.as_deref() {
        Some(home) => (
            json!(crate::accord_release::read_release_journal(home)),
            json!(crate::accord_release::release_token_path(home).display().to_string()),
        ),
        None => (json!([]), Value::Null),
    };
    (
        StatusCode::OK,
        Json(json!({
            "halted": halted,
            "lapsed": lapsed,
            "halt": halt,
            "latch_path": latch_path.map(|p| p.display().to_string()),
            "record": record,
            "releases": releases,
            "release_token_path": release_token_path,
            "error": if errors.is_empty() { Value::Null } else { json!(errors.join("; ")) },
        })),
    )
        .into_response()
}
