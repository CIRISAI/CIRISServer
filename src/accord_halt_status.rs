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
//!
//! **Armed and halted are two facts** (0.7.9, CSD-003): `armed` says whether a
//! holder's halt would be obeyed here, `halted` whether one is in force.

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
pub const ACCORD_FAMILY_KEY_ID: &str = "humanity-accord";

#[derive(Clone)]
struct HaltStatusState {
    engine: Arc<Engine>,
    home: Option<PathBuf>,
    /// The held halt as last read by this router's own reader thread.
    held: Arc<HeldReading>,
}

/// The held halt, read by a thread of its own and answered from memory
/// (owner's phone, 2026-12-21: the agent's 1 s halt read timed out under load
/// and paused the assistant 68 times; the agent stops acting after 5 s with
/// no good read, which stays). The reading is fresh to within
/// [`HELD_READ_EVERY`]; a halt put through this node refreshes it at once.
#[derive(Default)]
pub(crate) struct HeldReading {
    last: std::sync::Mutex<Option<(std::time::Instant, Result<Option<Value>, String>)>>,
    /// The holders whose halt this node obeys, as last counted; `None` where
    /// that could not be read.
    holders: std::sync::Mutex<Option<usize>>,
    poke: tokio::sync::Notify,
}

/// How often the reader thread counts the holders in force: they change only
/// with a later trust root.
const HOLDERS_READ_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// The same while they could not be read, or none are in force.
const HOLDERS_READ_AGAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the emergency stop is ARMED here (0.7.9, CSD-003): a trust root is
/// in force for this node and seats holders, so a holder's halt that reaches it
/// is obeyed. Another fact than `halted`: a node that is not halted is armed
/// all the same. `None`: it could not be read, which is never "not armed".
fn armed(holders: Option<usize>) -> Option<bool> {
    holders.map(|n| n > 0)
}

/// How often the reader thread looks at edge's accord-traffic counters (in
/// memory; no store read).
const ACCORD_TRAFFIC_LOOK: std::time::Duration = std::time::Duration::from_millis(50);
/// The second read after accord traffic arrives, once it has been admitted.
const ACCORD_ADMIT_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// Accord rows and objects edge has received so far (its in-memory
/// counters): a change means a halt may have arrived over the mesh, so the
/// reader reads at once instead of at its next tick (CIRISAgent's ask,
/// 2026-12-21: a cached "no halt" must not trail a mesh-delivered halt).
fn accord_traffic() -> u64 {
    crate::mesh_runtime::current().map_or(0, |m| {
        let t = m.metrics_totals();
        ["mesh_accord_row_received", "mesh_accord_object_received"]
            .iter()
            .map(|k| t.get(*k).copied().unwrap_or(0))
            .sum()
    })
}

/// How often the reader thread reads the held halt.
const HELD_READ_EVERY: std::time::Duration = std::time::Duration::from_millis(500);
/// A reading older than this is not answered from memory: the route reads
/// the store itself (bounded by [`HELD_READ_DIRECT_BOUND`]).
const HELD_READ_FRESH: std::time::Duration = std::time::Duration::from_secs(3);
/// The longest the route waits for its own read of the store.
const HELD_READ_DIRECT_BOUND: std::time::Duration = std::time::Duration::from_millis(700);

impl HeldReading {
    fn fresh(&self) -> Option<(u64, Result<Option<Value>, String>)> {
        let g = self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.as_ref()
            .filter(|(at, _)| at.elapsed() <= HELD_READ_FRESH)
            .map(|(at, r)| (at.elapsed().as_millis() as u64, r.clone()))
    }
    fn set(&self, r: Result<Option<Value>, String>) {
        *self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((std::time::Instant::now(), r));
    }
    fn holders(&self) -> Option<usize> {
        *self.holders.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn set_holders(&self, n: Option<usize>) {
        *self.holders.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = n;
    }
}

/// The reader thread: its own OS thread and runtime, so nothing that fills
/// the node's runtime can hold it up. It ends when the router is dropped.
fn spawn_held_reader(engine: &Arc<Engine>, held: &Arc<HeldReading>) {
    let engine = Arc::downgrade(engine);
    let held = Arc::downgrade(held);
    let spawned = std::thread::Builder::new().name("halt-reader".into()).spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
            tracing::warn!("accord: the halt reader's runtime did not start; halt-status reads the store per request");
            return;
        };
        rt.block_on(async move {
            let mut seen = accord_traffic();
            // Read again shortly after accord traffic arrives, as well as at
            // once: a row is counted on arrival and admitted a moment later.
            let mut again_at: Option<tokio::time::Instant> = None;
            let mut holders_at = tokio::time::Instant::now();
            loop {
                let (Some(engine), Some(held)) = (engine.upgrade(), held.upgrade()) else {
                    return;
                };
                let r = held_halt(&engine).await;
                held.set(r);
                // After the halt, never before it.
                if tokio::time::Instant::now() >= holders_at {
                    let n = match engine.accord_holders().await {
                        Ok(h) => Some(h.len()),
                        Err(e) => {
                            tracing::debug!(error = %e, "accord: the holders in force do not read yet; halt-status says armed: null");
                            None
                        }
                    };
                    held.set_holders(n);
                    // No holders is read again soon as well: right after a
                    // start the trust root may not be in the store yet, and
                    // "not armed" must not stand for a minute because of it.
                    let found = n.is_some_and(|n| n > 0);
                    holders_at = tokio::time::Instant::now() + if found { HOLDERS_READ_EVERY } else { HOLDERS_READ_AGAIN };
                }
                drop(engine);
                let next_regular = tokio::time::Instant::now() + HELD_READ_EVERY;
                loop {
                    let wake = again_at.map_or(next_regular, |a| a.min(next_regular));
                    tokio::select! {
                        () = held.poke.notified() => break,
                        () = tokio::time::sleep_until(wake) => {
                            again_at = None;
                            break;
                        }
                        () = tokio::time::sleep(ACCORD_TRAFFIC_LOOK) => {
                            let now_seen = accord_traffic();
                            if now_seen != seen {
                                // An accord row or object came over the mesh
                                // (a halt among them, maybe): read now, and
                                // again once it has had time to be admitted.
                                seen = now_seen;
                                again_at = Some(tokio::time::Instant::now() + ACCORD_ADMIT_GRACE);
                                break;
                            }
                        }
                    }
                }
            }
        });
    });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "accord: the halt reader thread did not start; halt-status reads the store per request");
    }
}

/// The readings the reader threads of this process keep, each with the engine
/// it is of. A node has one; a test binary has many.
static READINGS: std::sync::Mutex<Vec<(std::sync::Weak<Engine>, std::sync::Weak<HeldReading>)>> =
    std::sync::Mutex::new(Vec::new());

fn note_reading(engine: &Arc<Engine>, held: &Arc<HeldReading>) {
    let mut g = READINGS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    g.retain(|(e, h)| e.strong_count() > 0 && h.strong_count() > 0);
    g.push((Arc::downgrade(engine), Arc::downgrade(held)));
}

/// What the reader thread of `engine` has read within [`HELD_READ_FRESH`].
fn read_already(engine: &Arc<Engine>) -> Option<Result<Option<Value>, String>> {
    let held = {
        let g = READINGS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.iter().rev().find(|(e, _)| std::ptr::eq(e.as_ptr(), Arc::as_ptr(engine))).and_then(|(_, h)| h.upgrade())
    };
    held.and_then(|h| h.fresh()).map(|(_, r)| r)
}

/// **Does a halt stand here, for a host that is about to let a unit act?**
/// (CC 2.7.11: "the host reads the latch before every effect".) The node's own
/// adapters ask it, and a brain in this process before each act. Both places a
/// halt can stand in are read: the file ([`crate::halt_gate`]) and the held row,
/// which is how one comes over the mesh.
///
/// The row is answered from the reader thread, at most three seconds old and
/// read again at once when accord traffic arrives. The store is asked only where
/// that has nothing fresh, and then for at most `within`: a read before each act
/// with a limit of one second timed out on a busy phone, and an assistant stood
/// still 68 times under no halt at all.
///
/// # Errors
/// It could not be told. That is no "no": the caller lets nothing act.
pub async fn stands(engine: &Arc<Engine>, within: std::time::Duration) -> Result<bool, String> {
    if crate::halt_gate::in_effect() {
        return Ok(true);
    }
    let read = match read_already(engine) {
        Some(r) => r,
        None => match tokio::time::timeout(within, held_halt(engine)).await {
            Ok(r) => r,
            // The store was busy. The thread may have got through meanwhile.
            Err(_) => read_already(engine).unwrap_or_else(|| Err("the store did not answer in time".to_owned())),
        },
    };
    Ok(read?.is_some())
}

/// The route, for [`crate::accord::router_with_halt`].
pub fn router(engine: Arc<Engine>, home: Option<PathBuf>) -> Router {
    let held = Arc::new(HeldReading::default());
    spawn_held_reader(&engine, &held);
    note_reading(&engine, &held);
    Router::new()
        .route("/v1/accord/halt-status", axum::routing::get(halt_status))
        .route("/v1/accord/rows", axum::routing::post(put_accord_row))
        .with_state(HaltStatusState { engine: Arc::clone(&engine), home, held })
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
    let answer = put_row(&st.engine, &bytes).await;
    // A halt put here is answered by the next halt-status read, not one
    // reading later.
    st.held.poke.notify_one();
    answer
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
        let mut t = crate::loop_cadence::Cadence::new("accord_fuse_checkpoint", every);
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

async fn halt_status(
    State(st): State<HaltStatusState>,
    ext: axum::http::Extensions,
    headers: axum::http::HeaderMap,
) -> Response {
    let now = chrono::Utc::now();
    let mut errors: Vec<String> = Vec::new();

    // 1. The held halt row (persist's edition-2 halt door): the reader
    // thread's reading when it is fresh, else this request's own read of the
    // store, bounded so the answer is never later than the caller's limit.
    let (reading, held_read_age_ms) = match st.held.fresh() {
        Some((age, r)) => (r, json!(age)),
        None => {
            let r = match tokio::time::timeout(HELD_READ_DIRECT_BOUND, held_halt(&st.engine)).await {
                Ok(r) => r,
                Err(_) => Err(format!(
                    "the held halt was not read within {} ms (the store is busy)",
                    HELD_READ_DIRECT_BOUND.as_millis()
                )),
            };
            st.held.set(r.clone());
            (r, json!(0))
        }
    };
    let held = match reading {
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
    let releases = st
        .home
        .as_deref()
        .map_or_else(|| json!([]), |home| json!(crate::accord_halt::read_release_journal(home)));
    (
        StatusCode::OK,
        Json(json!({
            "halted": halted,
            "lapsed": lapsed,
            // 0.7.9: whether a holder's halt would be obeyed here, and how many
            // holders there are. `null`: not read (yet).
            "armed": armed(st.held.holders()),
            "holders": st.held.holders(),
            "halt": halt,
            // For this machine only: the path names the account the node runs
            // under. Everybody else reads `null`, and so does a phone, where
            // every other app is on this machine too.
            "latch_path": latch_path
                .filter(|_| !crate::call_routes::PHONE && crate::auth::loopback::caller_is_loopback(&ext, &headers))
                .map(|p| p.display().to_string()),
            "record": record,
            "releases": releases,
            // 0.5's offline release token is gone: a halt ends by a majority
            // lifecycle row, or lapses. The key stays for readers of the shape.
            "release_token_path": Value::Null,
            // How old the held-halt reading is (ms): read by the node's own
            // halt reader at most this long ago.
            "held_read_age_ms": held_read_age_ms,
            "error": if errors.is_empty() { Value::Null } else { json!(errors.join("; ")) },
        })),
    )
        .into_response()
}
