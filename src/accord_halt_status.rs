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
//! **The fuse.** A held halt row reads `halted: true` while the row is held.
//! Persist removes a lone halt whose fuse has run out when a door next judges
//! an accord row (its latch counts monotonic time, so it runs long, never
//! short); this read does not lapse a halt on its own clock. `halt.latch`
//! carries persist's stored latch (counted `elapsed_ms`, checkpoint) as is.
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

use ciris_persist::federation::FederationDirectory as _;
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
        .with_state(HaltStatusState { engine, home })
}

/// The held halt row's reading: `Ok(Some(json))` when one is held.
async fn held_halt(engine: &Engine) -> Result<Option<Value>, String> {
    let dir = engine.federation_directory();
    match dir.get_active_halt(ACCORD_FAMILY_KEY_ID).await {
        Ok(None) => Ok(None),
        Ok(Some(h)) => {
            let latch = h
                .latch_json
                .as_deref()
                .map(|j| serde_json::from_str::<Value>(j).unwrap_or_else(|_| Value::String(j.to_owned())));
            Ok(Some(json!({
                "source": "held_row",
                "family_key_id": h.family_key_id,
                "invocation_id": h.active_halt_id,
                "received_at": h.set_at.to_rfc3339(),
                "latch": latch,
            })))
        }
        Err(e) => Err(format!("get_active_halt({ACCORD_FAMILY_KEY_ID}): {e}")),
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
                            "confirmed": rec.confirmed,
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
