//! 0.7.2: **taking a device off a person's device list**, and the device's own
//! side of it (CC 3.3.6.4; persist 63.1.0).
//!
//! A majority of the person's devices removes a device at once. One device
//! alone ASKS, waits a day in which the other signs nothing, and then LANDS
//! the removal; the asking device signs each of those rows with its own key.
//! Persist says the one next step ([`Engine::device_removal_next`]); this
//! module signs it, keeps it, and asks again. A request whose day was
//! restarted by a row of the device is renewed by the asking device by
//! itself, and the person is told why ([`spawn_removals`]).
//!
//! The device being removed: while a request against one of its keys is open
//! it signs nothing by itself (`Engine::may_sign_by_itself`, asked by the
//! rooms code before every unattended row). Its person answers in the app:
//! acknowledging the request ends the silence ([`acknowledge`]); objecting to
//! it stops a removal by one device.
//!
//! Routes (owner session):
//! - `POST /v1/self/devices/{key}/remove`: ask, or take the next step now.
//! - `GET  /v1/self/devices/{key}/removal`: where the removal stands.
//! - `GET  /v1/self/removal-requests`: requests open against THIS device.
//! - `POST /v1/self/removal-requests/{request}/acknowledge`
//! - `POST /v1/self/removal-requests/{request}/object`

use std::collections::BTreeSet;
use std::sync::Mutex;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ciris_persist::ask::seats::RemovalStep;
use ciris_persist::federation::edition2::names::RowId;
use serde_json::json;

use crate::auth::refusal::refuse;
use crate::contacts_chat::{require_owner, ChatState};

/// **Whether this version takes a device off.** It does not (CIRISServer#1157):
/// a device has a key in each private room besides its place on the person's
/// list, and with two devices that key cannot be ended before persist 63.9.0. It
/// would go on reading while the app calls it removed. So a press signs nothing
/// and is told so, and a removal that 0.7.10 began goes no further here.
const OFFERED: bool = false;

/// The most steps one press signs (ask, then a waiting row at most).
const STEPS_PER_PRESS: usize = 3;
/// How often the open requests of this device are looked at, besides after
/// every store change.
const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The removals this device asked for and has not seen land: (person,
/// target). Kept on disk so a restart goes on with them.
fn open() -> &'static Mutex<BTreeSet<(String, String)>> {
    static O: std::sync::OnceLock<Mutex<BTreeSet<(String, String)>>> = std::sync::OnceLock::new();
    O.get_or_init(|| Mutex::new(load()))
}

fn file() -> Option<std::path::PathBuf> {
    std::env::var_os("CIRIS_HOME").map(|h| std::path::PathBuf::from(h).join("device_removals.json"))
}

fn load() -> BTreeSet<(String, String)> {
    file()
        .and_then(|f| std::fs::read(f).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(set: &BTreeSet<(String, String)>) {
    if let Some(f) = file() {
        if let Err(e) = std::fs::write(&f, serde_json::to_vec(set).unwrap_or_default()) {
            tracing::warn!(error = %e, "device removal: the open requests were not kept on disk");
        }
    }
}

fn hex_of(r: &RowId) -> String {
    hex::encode(r.0)
}

fn row_of(hex_id: &str) -> Option<RowId> {
    let b = hex::decode(hex_id).ok()?;
    Some(RowId(<[u8; 32]>::try_from(b.as_slice()).ok()?))
}

/// What a step reads as, for the app.
fn step_json(step: &RemovalStep, signed: &[String]) -> serde_json::Value {
    match step {
        RemovalStep::Ask(_) => json!({ "state": "to_ask", "signed": signed }),
        RemovalStep::Wait { request, restarted_by, .. } => json!({
            "state": "to_wait", "request": hex_of(request), "signed": signed,
            "restarted_by": restarted_by.as_ref().map(hex_of),
        }),
        RemovalStep::Waiting { request, until_ms } => json!({
            "state": "waiting", "request": hex_of(request), "until_ms": until_ms, "signed": signed,
        }),
        RemovalStep::Land { request, .. } => json!({ "state": "to_land", "request": hex_of(request), "signed": signed }),
        RemovalStep::Objected { request, by } => json!({
            "state": "objected", "request": hex_of(request), "by": by, "signed": signed,
        }),
        RemovalStep::AnotherOpen { request, key } => json!({
            "state": "another_open", "request": hex_of(request), "against": key, "signed": signed,
        }),
        RemovalStep::Removed { is_final } => json!({ "state": "removed", "final": is_final, "signed": signed }),
    }
}

/// Take the removal of `target` from `person`'s list as far as it goes now:
/// sign every step that is this device's to sign, up to [`STEPS_PER_PRESS`].
/// `by_person`: a person pressed for it (the first request is only ever
/// asked so); a background pass only renews and lands.
async fn advance(st: &ChatState, person: &str, target: &str, by_person: bool) -> Result<serde_json::Value, (u16, String)> {
    let pen = st.rooms.device_writer(person).await.map_err(|r| (r.status, r.detail.to_string()))?.pen;
    let mut signed = Vec::new();
    for _ in 0..STEPS_PER_PRESS {
        let step = st
            .engine
            .device_removal_next(&person.to_owned(), &target.to_owned(), &pen, None)
            .await
            .map_err(|e| (503, format!("device_removal_next: {e}")))?;
        // The first request is only ever asked by a person's press. A pass of
        // the loop works only on a removal a press began (`open()`), and a
        // request that restarted (persist 63.2: past its cap of cited rows)
        // is that same removal going on, signed as `Wait` and `Land` are.
        let begun = open().lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&(person.to_owned(), target.to_owned()));
        let draft = match &step {
            RemovalStep::Ask(d) if by_person || begun => d,
            RemovalStep::Wait { draft, .. } | RemovalStep::Land { draft, .. } => draft,
            _ => return Ok(step_json(&step, &signed)),
        };
        // The asking device's own rows are unattended once the person
        // pressed: it signs nothing while a request is open against IT.
        if !by_person {
            if let Ok(key) = st.rooms.own_device_key(person).await {
                if let Some(k) = key {
                    match st.engine.may_sign_by_itself(&k).await {
                        Ok(ciris_persist::Silence::Free) => {}
                        other => return Err((409, format!("this device signs nothing by itself now: {other:?}"))),
                    }
                }
            }
        }
        let what = match &step {
            RemovalStep::Ask(_) if !by_person => "device removal: the request, again",
            RemovalStep::Ask(_) => "device removal: the request",
            RemovalStep::Wait { restarted_by: Some(_), .. } => "device removal: a new day (the device signed something)",
            RemovalStep::Wait { .. } => "device removal: the waiting row",
            _ => "device removal: the landing",
        };
        let id = st.rooms.sign_put_as_device(person, draft, what).await.map_err(|r| (r.status, r.detail.to_string()))?;
        tracing::info!(target, row = %hex_of(&id), what, "device removal: signed");
        signed.push(what.to_owned());
        {
            let mut o = open().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if o.insert((person.to_owned(), target.to_owned())) {
                save(&o);
            }
        }
    }
    let step = st
        .engine
        .device_removal_next(&person.to_owned(), &target.to_owned(), &pen, None)
        .await
        .map_err(|e| (503, format!("device_removal_next: {e}")))?;
    Ok(step_json(&step, &signed))
}

fn refused((status, detail): (u16, String)) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    refuse(code, "device.removal_unavailable", detail)
}

/// `POST /v1/self/devices/{key}/remove`
pub(crate) async fn remove(State(st): State<ChatState>, headers: HeaderMap, Path(key): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if owner.caller.actor.is_some() {
        return refuse(StatusCode::FORBIDDEN, "device.removal_delegated", "Only you can remove one of your devices.");
    }
    if !OFFERED {
        return crate::self_devices::not_yet(key.trim(), false);
    }
    match advance(&st, &owner.key_id, key.trim(), true).await {
        Ok(v) => {
            st.rooms.wake().await;
            (StatusCode::OK, Json(v)).into_response()
        }
        Err(e) => refused(e),
    }
}

/// `GET /v1/self/devices/{key}/removal`
pub(crate) async fn removal(State(st): State<ChatState>, headers: HeaderMap, Path(key): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let pen = match st.rooms.device_writer(&owner.key_id).await {
        Ok(w) => w.pen,
        Err(r) => return refused((r.status, r.detail.to_string())),
    };
    match st.engine.device_removal_next(&owner.key_id, &key.trim().to_owned(), &pen, None).await {
        Ok(step) => (StatusCode::OK, Json(step_json(&step, &[]))).into_response(),
        Err(e) => refused((503, format!("device_removal_next: {e}"))),
    }
}

/// The keys of this device a request can be against: the person's key where
/// it lives here, and the device's own key.
async fn own_keys(st: &ChatState, person: &str) -> Vec<String> {
    let mut keys = vec![person.to_owned()];
    if let Ok(Some(k)) = st.rooms.own_device_key(person).await {
        keys.push(k);
    }
    keys
}

/// `GET /v1/self/removal-requests`: what the app asks its person about:
/// "One of your devices has asked to remove this one. Is it still yours?"
pub(crate) async fn requests(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mut out = Vec::new();
    for key in own_keys(&st, &owner.key_id).await {
        match st.engine.removal_asked_of(&key).await {
            Ok(ciris_persist::RemovalAsk::Asked { request, asked_by, since_ms, landed, .. }) => out.push(json!({
                "request": hex_of(&request), "against": key, "asked_by": asked_by, "since_ms": since_ms, "landed": landed,
            })),
            Ok(_) => {}
            Err(e) => return refused((503, format!("removal_asked_of: {e}"))),
        }
    }
    (StatusCode::OK, Json(json!({ "requests": out }))).into_response()
}

/// `POST /v1/self/removal-requests/{request}/acknowledge`: the person saw the
/// request on this device. Ends the silence; does not stop the removal.
pub(crate) async fn acknowledge(State(st): State<ChatState>, headers: HeaderMap, Path(request): Path<String>) -> Response {
    if let Err(r) = require_owner(&st, &headers).await {
        return r;
    }
    let Some(id) = row_of(&request) else {
        return refuse(StatusCode::BAD_REQUEST, "device.removal_request_unknown", "This device can't find that removal request. It may have ended already.");
    };
    match st.engine.acknowledge_removal_request(&id).await {
        Ok(()) => {
            st.rooms.wake().await;
            (StatusCode::OK, Json(json!({ "request": request, "acknowledged": true }))).into_response()
        }
        Err(e) => refuse(StatusCode::NOT_FOUND, "device.removal_request_unknown", e.to_string()),
    }
}

/// `POST /v1/self/removal-requests/{request}/object`: the person says this
/// device is still theirs. Signed by this device's own key, by the person's
/// act only.
pub(crate) async fn object(State(st): State<ChatState>, headers: HeaderMap, Path(request): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let w = match st.rooms.device_writer(&owner.key_id).await {
        Ok(w) => w,
        Err(r) => return refused((r.status, r.detail.to_string())),
    };
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let draft = match st.engine.object_to_removal(&hex::encode(w.pen.kid), &request, None, now).await {
        Ok(d) => d,
        Err(e) => return refuse(StatusCode::CONFLICT, "device.removal_objection_refused", e.to_string()),
    };
    match st.rooms.sign_put_as_device(&owner.key_id, &draft, "device removal: an objection").await {
        Ok(id) => {
            let _ = st.engine.acknowledge_removal_request(&row_of(&request).unwrap_or(RowId([0; 32]))).await;
            st.rooms.wake().await;
            (StatusCode::OK, Json(json!({ "request": request, "objected": true, "row": hex_of(&id) }))).into_response()
        }
        Err(r) => refused((r.status, r.detail.to_string())),
    }
}

/// A removal of one of THIS device's keys landed (another device of the
/// person asked for it): the key is retired here, so the person's next
/// add-device on this node mints a new key (CC 3.3.6.4), and persist is
/// told the device keys again, once per request
/// (`Engine::set_local_device_keys`).
async fn own_removal_landed(st: &ChatState) {
    static TOLD: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeSet<String>>> = std::sync::OnceLock::new();
    let Some(keys) = crate::rooms::own_keys() else { return };
    let mut again = false;
    for key in keys {
        if let Ok(ciris_persist::RemovalAsk::Asked { request, landed: true, .. }) = st.engine.removal_asked_of(&key).await {
            let told = TOLD.get_or_init(Default::default);
            if told.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(hex_of(&request)) {
                tracing::info!(key = %key, request = %hex_of(&request), "device removal: this device's key was removed");
                // Retired here, so a re-add mints a new key (CC 3.3.6.4);
                // retiring tells persist the keys again.
                match st.rooms.retire_device_key(&key).await {
                    Ok(Some(_)) => {}
                    Ok(None) => again = true,
                    Err(r) => {
                        tracing::warn!(key = %key, refusal = ?r, "device removal: the removed key was not retired here");
                        again = true;
                    }
                }
            }
        }
    }
    if again {
        st.rooms.report_device_keys().await;
    }
}

/// Renew and land this device's open requests by themselves: after every
/// store change and every [`EVERY`]. A request whose day a row of the device
/// restarted gets its new waiting row here (CC: the asking device does this,
/// or the removal stays stuck while the person believes it runs).
pub(crate) fn spawn_removals(st: ChatState) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("device_removals", async move {
        loop {
            let pending: Vec<(String, String)> =
                open().lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().cloned().collect();
            for (person, target) in pending.into_iter().filter(|_| OFFERED) {
                match advance(&st, &person, &target, false).await {
                    Ok(v) if v["state"] == "removed" || v["state"] == "objected" => {
                        tracing::info!(target, state = %v["state"], "device removal: over");
                        let mut o = open().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        o.remove(&(person.clone(), target.clone()));
                        save(&o);
                    }
                    Ok(v) => tracing::debug!(target, state = %v["state"], "device removal: still open"),
                    Err((_, e)) => tracing::info!(target, error = %e, "device removal: no step now"),
                }
            }
            own_removal_landed(&st).await;
            tokio::select! {
                () = crate::node_control::stopping() => break,
                () = tokio::time::sleep(EVERY) => {}
            }
        }
    })
}
