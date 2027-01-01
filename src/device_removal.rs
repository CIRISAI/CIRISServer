//! **Taking a device off a person's device list**, and the device's own side of
//! it (CC 3.3.6.4).
//!
//! Each device of a person holds one key of their list
//! (`rooms::one_key`). More than half of the keys take a device off at once: one
//! device asks, and the person presses the same on another, which says yes to
//! that request. One device alone asks, waits a day in which the other signs
//! nothing and nobody objects, and lands the removal; persist names each next
//! step ([`Engine::device_removal_next`]), and [`spawn_removals`] takes it.
//!
//! Then the device's key in each private room comes off that room's list, by
//! the same rule (`rooms::end_room_keys`): until then it goes on reading there.
//! And then the ownership of its node ends, and what contacts were given to
//! reach it is withdrawn.
//!
//! The device being removed: while a request against one of its keys is open
//! it signs nothing by itself (`Engine::may_sign_by_itself`, asked by the
//! rooms code before every unattended row). Its person answers in the app:
//! acknowledging the request ends the silence ([`acknowledge`]); objecting to
//! it stops a removal by one device.
//!
//! Routes (owner session):
//! - `GET  /v1/self/devices`: the person's devices, and the removals under way.
//! - `POST /v1/self/devices/{key}/remove`: ask, or say yes to what another
//!   device asked. The whole device goes, with every key it holds.
//! - `DELETE /v1/self/devices/{key}/removal`: take this device's request back.
//! - `GET  /v1/self/devices/{key}/removal`: where the removal stands.
//! - `GET  /v1/self/removal-requests`: requests open against THIS device.
//! - `POST /v1/self/removal-requests/{request}/acknowledge`
//! - `POST /v1/self/removal-requests/{request}/object`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ciris_persist::ask::seats::{AskedRemoval, RemovalStep};
use ciris_persist::federation::edition2::names::RowId;
use serde_json::json;
use crate::auth::refusal::refuse;
use crate::contacts_chat::{require_owner, ChatState};
use crate::rooms::Writer;

/// The word in `features` of `GET /v1/federation/conformance`: the routes above are
/// served, and a removal is among the events. Without it the app hides the page.
pub const FEATURE: &str = "self:devices";

/// The most rows one pass signs for one key: ask, agree, wait.
const STEPS_PER_PASS: usize = 4;
/// How often the open requests of this device are looked at, besides after
/// every store change.
const EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// How often the devices that are off the list are looked at for what they left,
/// where no removal is under way: another device of the person may have done it.
const LEFT_BEHIND_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// The removals this device asked for and has not seen land: (person,
/// target). Kept on disk so a restart goes on with them.
fn open() -> &'static Mutex<BTreeSet<(String, String)>> {
    static O: std::sync::OnceLock<Mutex<BTreeSet<(String, String)>>> = std::sync::OnceLock::new();
    O.get_or_init(|| Mutex::new(load()))
}

const FILE: &str = "device_removals.json";

/// The home the node runs in. Until 0.7.10 only `CIRIS_HOME` was asked, which a
/// node started with `--home` does not have: its open removals were forgotten at
/// the next start, and none landed unless the person pressed again after the day
/// (CIRISServer#1157).
fn home() -> Option<std::path::PathBuf> {
    crate::halt_gate::home().cloned()
}

fn load() -> BTreeSet<(String, String)> {
    let earlier = std::env::var_os("CIRIS_HOME").map(std::path::PathBuf::from);
    kept_in(home().into_iter().chain(earlier))
}

/// The removals kept in any of `homes`: 0.7.10 and earlier wrote to `CIRIS_HOME`,
/// which need not be the node's home.
fn kept_in(homes: impl IntoIterator<Item = std::path::PathBuf>) -> BTreeSet<(String, String)> {
    homes
        .into_iter()
        .filter_map(|h| std::fs::read(h.join(FILE)).ok())
        .filter_map(|b| serde_json::from_slice::<BTreeSet<(String, String)>>(&b).ok())
        .flatten()
        .collect()
}

fn save(set: &BTreeSet<(String, String)>) {
    // A home of the earlier kind is written too, or a removal that is over would
    // be read from it again.
    let earlier = std::env::var_os("CIRIS_HOME").map(std::path::PathBuf::from).filter(|h| h.join(FILE).exists());
    let homes: BTreeSet<std::path::PathBuf> = home().into_iter().chain(earlier).collect();
    if homes.is_empty() {
        tracing::warn!("device removal: this node has no home, so the open requests are forgotten when it stops");
    }
    for h in homes {
        if let Err(e) = std::fs::write(h.join(FILE), serde_json::to_vec(set).unwrap_or_default()) {
            tracing::warn!(error = %e, "device removal: the open requests were not kept on disk");
        }
    }
}

/// How long a pass of the loop leaves a request it asked anew before it asks
/// again. Persist answers `Ask` where it knows no request that stands; where the
/// one just signed does not count (seen on 2026-12-28 for a person's first key),
/// it answers the same for ever, and each pass signed three more.
const ASK_AGAIN: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// When this process last signed a request for (person, target).
fn asked_at() -> &'static Mutex<std::collections::BTreeMap<(String, String), std::time::Instant>> {
    static A: std::sync::OnceLock<Mutex<std::collections::BTreeMap<(String, String), std::time::Instant>>> = std::sync::OnceLock::new();
    A.get_or_init(Mutex::default)
}

/// Whether a request may be signed now: one per press, and by the loop only for
/// a removal a press began and not again before [`ASK_AGAIN`].
fn may_ask(asked_in_this_pass: bool, by_person: bool, begun: bool, last: Option<std::time::Duration>) -> bool {
    !asked_in_this_pass && (by_person || (begun && last.is_none_or(|ago| ago >= ASK_AGAIN)))
}

fn hex_of(r: &RowId) -> String {
    hex::encode(r.0)
}

fn row_of(hex_id: &str) -> Option<RowId> {
    let b = hex::decode(hex_id).ok()?;
    Some(RowId(<[u8; 32]>::try_from(b.as_slice()).ok()?))
}

/// How one key's removal stands.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Stands {
    /// Off the list. `is_final`: more than half of the list took it off. Else one
    /// device alone did, and whatever the removed one signs without knowing of it
    /// puts it back on.
    Removed { is_final: bool },
    /// The day runs, until (POSIX ms); `None`: another device has to say yes.
    Waits { request: RowId, until_ms: Option<i64> },
    /// The device itself, or more than half of the others, said no.
    Objected { request: RowId, by: BTreeSet<String> },
    /// This device asked for another one's removal first; one goes after the other.
    After { key: String },
}

/// What a removal works with: this node's store, its keys and the person's.
#[derive(Clone)]
pub(crate) struct Removals {
    pub(crate) engine: Arc<crate::gone::persist::prelude::Engine>,
    pub(crate) rooms: crate::rooms::RoomsHost,
    /// Where the person's first key lies, where this device holds it.
    pub(crate) user_seed_dir: std::path::PathBuf,
}

impl Removals {
    fn of(st: &ChatState) -> Self {
        Self { engine: Arc::clone(&st.engine), rooms: st.rooms.clone(), user_seed_dir: st.user_seed_dir.clone() }
    }

    /// The keys of `person` this device signs with, each speaking for itself
    /// (`iss` the key), the first key first. Where this device still has a second
    /// key it is given up before (`rooms::one_key`): no device decides alone.
    async fn pens(&self, person: &str) -> Result<Vec<Writer>, (u16, String)> {
        let mut out = Vec::new();
        if let Some(node) = crate::node_key::this_node_id(&self.engine).await.ok() {
            if let Ok(c) = crate::owner_signer_capsule::for_owned_node_in(&self.engine, &node, self.user_seed_dir.clone()).await {
                if let Some(w) = Writer::of(c.local_signer_arc()).await.ok().filter(|w| w.iss() == person) {
                    if let Err(e) = self.rooms.give_up_second_key(&w).await {
                        return Err((503, format!("this device's second key could not be given up: {e}")));
                    }
                    out.push(w);
                }
            }
        }
        match self.rooms.own_device_key(person).await {
            Ok(Some(k)) if !out.iter().any(|w| key_of(w) == k) && k != person => {
                out.push(self.rooms.device_writer(person).await.map_err(|r| (r.status, r.detail.to_string()))?);
            }
            Ok(_) => {}
            Err(r) => return Err((r.status, r.detail.to_string())),
        }
        let live = self.rooms.live_keys(person).await.map_err(|r| (r.status, r.detail.to_string()))?;
        out.retain(|w| live.contains(&key_of(w)));
        if out.is_empty() {
            return Err((409, "this device holds no live key of the person".to_owned()));
        }
        Ok(out)
    }

    async fn devices(&self, person: &str) -> Result<crate::own_devices::OwnDevices, (u16, String)> {
        let dir = self.engine.federation_directory();
        // Those whose ownership has ended too: a removed device's keys in the rooms
        // are looked for by its node.
        let nodes = crate::auth::ownership::nodes_ever_owned_by(dir.as_ref(), person)
            .await
            .map_err(|e| (503, format!("nodes_ever_owned_by: {e}")))?;
        let own_key = self.rooms.own_device_key(person).await.ok().flatten();
        let own_node = crate::node_key::this_node_id(&self.engine).await.ok();
        let this = own_node.as_deref().zip(own_key.as_deref());
        crate::own_devices::read(&self.engine, person, &nodes, this).await.map_err(|e| (503, e))
    }

    /// The pen that signs AS the person from here.
    async fn as_person(&self, person: &str) -> Result<Writer, (u16, String)> {
        let mut w = self.pens(person).await?.swap_remove(0);
        w.pen.iss = person.to_owned();
        Ok(w)
    }

    /// **Take the key `target` off `person`'s list** as far as it goes now.
    ///
    /// `by_person`: they pressed for it. Then another device's open request gets
    /// this one's yes, and where there is none this device asks. The background
    /// pass only goes on with what a press began.
    async fn advance(&self, person: &str, target: &str, by_person: bool) -> Result<Stands, (u16, String)> {
        let pens = self.pens(person).await?;
        if pens.iter().any(|w| key_of(w) == target) {
            return Err((409, "a device is taken off the list by another one".to_owned()));
        }
        let said = |r: crate::rooms::Refusal| (r.status, r.detail.to_string());
        let mine: Vec<String> = pens.iter().map(key_of).collect();
        let asker = &pens[0];
        let of = (person.to_owned(), target.to_owned());
        let mut asked = false;
        for _ in 0..STEPS_PER_PASS {
            let step = self
                .engine
                .device_removal_next(&of.0, &of.1, &asker.pen, None)
                .await
                .map_err(|e| (503, format!("device_removal_next: {e}")))?;
            if let RemovalStep::Removed { is_final } = step {
                return Ok(Stands::Removed { is_final });
            }
            if !by_person {
                // Nobody pressed just now: nothing is signed while a request is
                // open against THIS device.
                match self.engine.may_sign_by_itself(&mine[0]).await {
                    Ok(ciris_persist::Silence::Free) => {}
                    other => return Err((409, format!("this device signs nothing by itself now: {other:?}"))),
                }
            }
            let answer = request_to_answer(&self.rooms.requests_against(&of.1).await.map_err(said)?, &mine);
            if let Some(r) = answer.as_ref().filter(|r| by_person || mine.contains(&r.asked_by)) {
                let mut agreed = false;
                for w in pens.iter().filter(|w| key_of(w) != r.asked_by) {
                    agreed |= self.rooms.agree(&r.request, w, person).await.map_err(said)?;
                }
                if agreed {
                    tracing::info!(target, request = %hex_of(&r.request), "device removal: this device says yes");
                    continue;
                }
            }
            let others = answer.filter(|r| !mine.contains(&r.asked_by));
            let begun = open().lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&of);
            let last = asked_at().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&of).map(std::time::Instant::elapsed);
            let (draft, what) = match &step {
                // Another device's request has this one's yes, and the others' are to come.
                RemovalStep::Ask(_) if others.is_some() => {
                    return Ok(Stands::Waits { request: others.map_or(RowId([0; 32]), |r| r.request), until_ms: None })
                }
                RemovalStep::Ask(d) if may_ask(asked, by_person, begun, last) => (d, "device removal: the request"),
                RemovalStep::Ask(_) => return Err((503, "the request this device signed does not count yet".to_owned())),
                RemovalStep::Wait { draft, .. } => (draft, "device removal: the day begins"),
                RemovalStep::Land { draft, .. } => (draft, "device removal: the landing"),
                RemovalStep::Waiting { request, until_ms } => return Ok(Stands::Waits { request: *request, until_ms: Some(*until_ms) }),
                RemovalStep::Objected { request, by } => return Ok(Stands::Objected { request: *request, by: by.clone() }),
                RemovalStep::AnotherOpen { key, .. } => return Ok(Stands::After { key: key.clone() }),
                RemovalStep::Removed { is_final } => return Ok(Stands::Removed { is_final: *is_final }),
            };
            let id = self.rooms.sign_put_with(asker, draft, what).await.map_err(said)?;
            tracing::info!(target, row = %hex_of(&id), what, "device removal: signed");
            if matches!(step, RemovalStep::Ask(_)) {
                asked = true;
                asked_at().lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(of.clone(), std::time::Instant::now());
            }
        }
        Err((503, "the removal took more steps than one pass signs".to_owned()))
    }

    /// **Take a device off**: every key of the person's that lives on `node`, in
    /// every room too, as far as it goes now. Goes on by itself
    /// ([`spawn_removals`]) until it is over.
    pub(crate) async fn remove_device(&self, person: &str, node: &str, by_person: bool) -> Result<Removal, (u16, String)> {
        let dev = self.devices(person).await?;
        let mut out = Removal { keys: dev.live_on(person, node), ..Removal::default() };
        for key in &out.keys {
            if by_person {
                keep_open(person, key, true);
            }
            match self.advance(person, key, by_person).await? {
                Stands::Removed { is_final: true } => {}
                Stands::Removed { is_final: false } => drop(out.may_return.insert(key.clone())),
                stands => {
                    out.stands = Some((key.clone(), stands));
                    break;
                }
            }
        }
        let refused = matches!(out.stands, Some((_, Stands::Objected { .. })));
        if by_person {
            // Their other phones are closed, perhaps, and the day runs.
            self.rooms.wake_own_devices(person);
        }
        // The rooms' own day runs beside the list's, not after it.
        if !refused {
            out.rooms = self.rooms.end_room_keys_of(person, &BTreeSet::from([node.to_owned()])).await.map_err(|r| (r.status, r.detail.to_string()))?;
        }
        if out.stands.is_none() {
            self.leave_nothing(person, node, &dev).await?;
        }
        Ok(out)
    }

    /// The keys on `node` are off the list: nobody is told any more that it is
    /// the person's, or how to reach them there.
    async fn leave_nothing(&self, person: &str, node: &str, dev: &crate::own_devices::OwnDevices) -> Result<(), (u16, String)> {
        let pen = self.as_person(person).await?;
        let first = dev.first_on.as_deref() == Some(node);
        for key in dev.on.get(node).into_iter().map(String::as_str).chain(first.then_some(person)) {
            self.rooms.withdraw_copies_of(&pen, key).await.map_err(|r| (r.status, r.detail.to_string()))?;
        }
        match crate::auth::ownership::node_owner(&self.engine, node).await {
            Ok(Some(o)) if o == person => end_ownership(self, node, pen.signer()).await,
            Ok(_) => Ok(()),
            Err(e) => Err((503, e)),
        }
    }

    /// What devices that are off the list left in the rooms, whichever device took
    /// them off. Whether anything is still to be done.
    ///
    /// Nobody pressed here. So it goes by what the one that did it has stated, the
    /// end of the ownership, and ends none itself.
    async fn left_behind(&self, person: &str) -> Result<bool, (u16, String)> {
        let own = crate::node_key::this_node_id(&self.engine).await.ok();
        let dev = self.devices(person).await?;
        let dir = self.engine.federation_directory();
        let mut nodes = BTreeSet::new();
        for n in dev.nodes_without_a_key(person).into_iter().filter(|n| own.as_deref() != Some(n.as_str())) {
            // Ended by the person, and not claimed again. "Not theirs just now" is
            // also what a node reads as while its binding is arriving.
            let said = crate::owner_binding_ends::stated_by(dir.as_ref(), person, &n).await.map_err(|e| (503, e))?;
            if said.live.is_empty() && said.ended_at_ms.is_some() {
                nodes.insert(n);
            }
        }
        if nodes.is_empty() {
            return Ok(false);
        }
        let rooms = self.rooms.end_room_keys_of(person, &nodes).await.map_err(|r| (r.status, r.detail.to_string()))?;
        Ok(!rooms.done())
    }
}

/// Note a removal a press began, or that it is over.
fn keep_open(person: &str, key: &str, is_open: bool) {
    let of = (person.to_owned(), key.to_owned());
    let mut o = open().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if if is_open { o.insert(of) } else { o.remove(&of) } {
        save(&o);
    }
}

/// What a press, or a pass, came to.
#[derive(Clone, Debug, Default)]
pub(crate) struct Removal {
    /// The live keys the device held when it was asked for.
    pub(crate) keys: Vec<String>,
    /// The first key that is not off yet, and why; `None`: all are.
    stands: Option<(String, Stands)>,
    /// Those one device alone took off, and that can come back on the list.
    may_return: BTreeSet<String>,
    /// The device's keys in the rooms.
    pub(crate) rooms: crate::rooms::RoomKeysEnd,
}

impl Removal {
    /// Whether the device is off the list.
    pub(crate) fn is_off(&self) -> bool {
        self.stands.is_none()
    }

    /// For the app. `rooms_waiting`: in how many rooms the device can still read,
    /// and `rooms_until_ms` until when at the latest, where a day runs.
    pub(crate) fn json(&self) -> serde_json::Value {
        let rooms_until = self.rooms.waiting.values().flatten().max();
        let mut v = json!({
            "rooms_ended": self.rooms.ended.len(),
            "rooms_waiting": self.rooms.waiting.len() + self.rooms.failed.len(),
            "rooms_until_ms": rooms_until,
        });
        let more = match &self.stands {
            None => json!({ "state": "removed" }),
            Some((key, s)) => stands_json(key, s),
        };
        if let (Some(a), Some(b)) = (v.as_object_mut(), more.as_object()) {
            a.extend(b.clone());
        }
        v
    }
}

fn stands_json(key: &str, s: &Stands) -> serde_json::Value {
    match s {
        Stands::Removed { .. } => json!({ "state": "removed", "key": key }),
        Stands::Waits { request, until_ms: Some(until) } => json!({ "state": "waiting", "key": key, "request": hex_of(request), "until_ms": until }),
        Stands::Waits { request, until_ms: None } => json!({ "state": "needs_another_device", "key": key, "request": hex_of(request) }),
        Stands::Objected { request, by } => json!({ "state": "objected", "key": key, "request": hex_of(request), "by": by }),
        Stands::After { key: other } => json!({ "state": "after_another", "key": key, "another": other }),
    }
}

/// End the ownership of `node`, with the row its audience calls for
/// (`owner_binding_ends::sign_ends`), and put it at once.
async fn end_ownership(r: &Removals, node: &str, signer: &crate::gone::persist::prelude::LocalSigner) -> Result<(), (u16, String)> {
    let Some(ends) = crate::owner_binding_ends::sign_ends(&r.engine, signer, node).await.map_err(|e| (503, e))? else {
        return Ok(());
    };
    let took = crate::owner_binding_ends::put_all(&r.engine, &ends).await;
    tracing::info!(node, ends = ends.statements.len(), took, "device removal: the ownership of the removed device is ended");
    if took < ends.statements.len() {
        return Err((503, format!("{took} of {} ends of the ownership were taken", ends.statements.len())));
    }
    Ok(())
}

/// The key a pen signs with, as an identity reference: a vote counts per key.
fn key_of(w: &Writer) -> String {
    ciris_verify_core::edition2::identity_ref(&w.pen.kid)
}

/// The open request a yes is given to: another device's where there is one (two
/// devices that each asked for themselves never add up), else this device's.
/// The newest of each kind.
fn request_to_answer(asked: &[AskedRemoval], mine: &[String]) -> Option<AskedRemoval> {
    asked.iter().filter(|a| !a.landed).max_by_key(|a| (!mine.contains(&a.asked_by), a.since_ms)).cloned()
}

fn refused((status, detail): (u16, String)) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    refuse(code, "device.removal_unavailable", detail)
}

/// The device `key` lives on, for the routes that name a key.
async fn node_of(r: &Removals, person: &str, key: &str) -> Result<Option<String>, (u16, String)> {
    let dev = r.devices(person).await?;
    Ok(dev.node_of(person, key).or_else(|| dev.on.contains_key(key).then(|| key.to_owned())))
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
    let r = Removals::of(&st);
    let node = match node_of(&r, &owner.key_id, key.trim()).await {
        Ok(Some(n)) => n,
        // A live key whose device cannot be told comes off the list alone.
        Ok(None) => return remove_key(&r, &st, &owner.key_id, key.trim()).await,
        Err(e) => return refused(e),
    };
    if crate::node_key::this_node_id(&st.engine).await.is_ok_and(|n| n == node) {
        return refuse(StatusCode::CONFLICT, "device.removal_this_device", "You're using this device. Remove it from another one of yours, or start over here.");
    }
    match r.remove_device(&owner.key_id, &node, true).await {
        Ok(v) => {
            st.rooms.wake().await;
            WAKE.notify_one();
            (StatusCode::OK, Json(v.json())).into_response()
        }
        Err(e) => refused(e),
    }
}

/// Take off a key whose device cannot be told.
async fn remove_key(r: &Removals, st: &ChatState, person: &str, key: &str) -> Response {
    match r.rooms.live_keys(person).await {
        Ok(live) if live.contains(key) => {}
        Ok(_) => return crate::self_devices::device_unknown(key),
        Err(e) => return refused((e.status, e.detail.to_string())),
    }
    keep_open(person, key, true);
    match r.advance(person, key, true).await {
        Ok(s) => {
            st.rooms.wake().await;
            WAKE.notify_one();
            (StatusCode::OK, Json(stands_json(key, &s))).into_response()
        }
        Err(e) => {
            keep_open(person, key, false);
            refused(e)
        }
    }
}

/// `DELETE /v1/self/devices/{key}/removal`: this device takes back what it asked.
/// A yes of another device to its own request is not touched.
pub(crate) async fn take_back(State(st): State<ChatState>, headers: HeaderMap, Path(key): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if owner.caller.actor.is_some() {
        return refuse(StatusCode::FORBIDDEN, "device.removal_delegated", "Only you can remove one of your devices.");
    }
    let r = Removals::of(&st);
    let (person, key) = (owner.key_id.as_str(), key.trim());
    let done = async {
        let dev = r.devices(person).await?;
        let node = dev.node_of(person, key).unwrap_or_else(|| key.to_owned());
        let pens = r.pens(person).await?;
        let mut n = 0;
        for k in dev.live_on(person, &node) {
            keep_open(person, &k, false);
            asked_at().lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&(person.to_owned(), k.clone()));
            for w in &pens {
                n += r.rooms.take_back_requests(w, &k, None).await.map_err(|e| (e.status, e.detail.to_string()))?;
            }
        }
        n += r.rooms.take_back_room_requests(person, &BTreeSet::from([node])).await.map_err(|e| (e.status, e.detail.to_string()))?;
        Ok::<_, (u16, String)>(n)
    };
    match done.await {
        Ok(n) => {
            st.rooms.wake().await;
            (StatusCode::OK, Json(json!({ "taken_back": n > 0 }))).into_response()
        }
        Err(e) => refused(e),
    }
}

/// `GET /v1/self/devices/{key}/removal`: where it stands; nothing is signed.
pub(crate) async fn removal(State(st): State<ChatState>, headers: HeaderMap, Path(key): Path<String>) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let (r, key) = (Removals::of(&st), key.trim());
    let stands = async {
        if r.devices(&owner.key_id).await?.ended.contains(key) {
            return Ok(stands_json(key, &Stands::Removed { is_final: true }));
        }
        Ok::<_, (u16, String)>(standing(&r, &owner.key_id, key).await?.unwrap_or_else(|| json!({ "state": "none", "key": key })))
    };
    match stands.await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => refused(e),
    }
}

/// How long one device alone waits.
const DAY_MS: u64 = 86_400_000;

/// The days of a request, as anybody who holds its rows reads them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Days {
    /// When the day that runs is over at the earliest: the newest waiting row's
    /// instant and a day. Only the device that asked knows whether something has
    /// started it again since.
    not_before: Option<u64>,
    begun: usize,
    /// One of them was over, and the device came off the list.
    landed: bool,
}

impl Days {
    /// Why the day that runs is not the first: the device signed something while it
    /// ran (`used`), or after it was off the list (`came_back`).
    fn again(&self) -> Option<&'static str> {
        match self {
            Self { landed: true, .. } => Some("came_back"),
            Self { begun: 2.., .. } => Some("used"),
            _ => None,
        }
    }
}

async fn days_of(r: &Removals, request: &RowId) -> Days {
    use ciris_persist::ask::rows;
    let dir = r.engine.federation_directory();
    let naming = rows::select(dir.as_ref(), &ciris_persist::federation::edition2::index_reads::RowSelector::Naming(*request)).await.unwrap_or_default();
    let mut days = Days::default();
    for id in naming {
        for st in dir.edition2_voices(&id).await.unwrap_or_default().iter().take(1) {
            let Ok(d) = rows::decode_statement(st) else { continue };
            let dimension = d.payload.get_text("dimension").and_then(ciris_verify_core::cde::Value::as_text).unwrap_or_default();
            if !d.names.iter().any(|n| n.role == "target" && n.row == *request) {
                continue;
            }
            if dimension.starts_with("window:held:") {
                days.begun += 1;
                days.not_before = days.not_before.max(Some(d.asserted_at_ms + DAY_MS));
            }
            days.landed |= dimension.starts_with("window:landed:");
        }
    }
    days
}

/// How the removal of `target` stands, `None` where nobody asked for one.
async fn standing(r: &Removals, person: &str, target: &str) -> Result<Option<serde_json::Value>, (u16, String)> {
    let mine: Vec<String> = r.rooms.keys_here(person).await.map_err(|e| (e.status, e.detail.to_string()))?.into_iter().collect();
    let dir = r.engine.federation_directory();
    let asked = r.rooms.requests_against(target).await.map_err(|e| (e.status, e.detail.to_string()))?;
    let Some(a) = request_to_answer(&asked, &mine) else { return Ok(None) };
    let yes: BTreeSet<String> = dir
        .edition2_voices(&a.request)
        .await
        .map_err(|e| (503, format!("the request's voices: {e}")))?
        .iter()
        .filter_map(|st| ciris_persist::ask::rows::decode_statement(st).ok())
        .map(|d| ciris_verify_core::edition2::identity_ref(&d.kid))
        .collect();
    let ours = mine.contains(&a.asked_by);
    // Only the device that asked can read its day.
    let stands = match mine.first().filter(|_| ours && !mine.iter().any(|k| k == target)) {
        None => None,
        Some(_) => match r.pens(person).await {
            Ok(pens) => match r.engine.device_removal_next(&person.to_owned(), &target.to_owned(), &pens[0].pen, None).await {
                Ok(RemovalStep::Waiting { request, until_ms }) => Some(Stands::Waits { request, until_ms: Some(until_ms) }),
                Ok(RemovalStep::Objected { request, by }) => Some(Stands::Objected { request, by }),
                Ok(RemovalStep::Removed { .. }) => return Ok(None),
                _ => None,
            },
            Err(_) => None,
        },
    };
    let mut v = stands_json(target, &stands.unwrap_or(Stands::Waits { request: a.request, until_ms: None }));
    if let Some(o) = v.as_object_mut() {
        o.insert("asked_by".into(), json!(a.asked_by));
        o.insert("since_ms".into(), json!(a.since_ms));
        o.insert("agreed".into(), json!(yes));
        o.insert("can_agree".into(), json!(!mine.iter().any(|k| yes.contains(k) || k == target)));
        o.insert("can_take_back".into(), json!(ours));
        let days = days_of(r, &a.request).await;
        o.insert("not_before_ms".into(), json!(days.not_before));
        o.insert("again".into(), json!(days.again()));
    }
    Ok(Some(v))
}

/// The requests open against any live key of `person`'s, for the event stream:
/// which device, who asked, since when, and until when an objection counts for
/// certain.
pub(crate) async fn open_requests(st: &ChatState, person: &str) -> Result<Vec<serde_json::Value>, (u16, String)> {
    let r = Removals::of(st);
    let said = |e: crate::rooms::Refusal| (e.status, e.detail.to_string());
    let (live, mine) = (r.rooms.live_keys(person).await.map_err(said)?, r.rooms.keys_here(person).await.map_err(said)?);
    let mut out = Vec::new();
    for key in live {
        for a in r.rooms.requests_against(&key).await.map_err(said)?.iter().filter(|a| !live_second(&key, &a.asked_by, person, &mine)) {
            let days = days_of(&r, &a.request).await;
            out.push(json!({
                "request": hex_of(&a.request), "key": key, "this_device": mine.contains(&key), "asked_by": a.asked_by,
                "asked_here": mine.contains(&a.asked_by), "since_ms": a.since_ms, "not_before_ms": days.not_before, "again": days.again(),
            }));
        }
    }
    Ok(out)
}

/// Whether `key` is this device's own second key, which it is giving up itself
/// (`rooms::one_key`): nobody's device goes.
fn live_second(key: &str, asked_by: &str, person: &str, mine: &BTreeSet<String>) -> bool {
    key != person && mine.contains(key) && mine.contains(asked_by)
}

/// More than half of `live` keys: how many have to say yes at once.
fn needed(live: usize) -> usize {
    live / 2 + 1
}

/// What a press here would come to: `now`; `waits`, a day; or
/// `needs_another_device`, where another one asked and this yes is not enough. Only
/// keys on the list count: in a home from before 0.7.14 the first key is here and
/// not on it until it has stated its row.
fn if_asked(live: &BTreeSet<String>, mine: &BTreeSet<String>, agreed: Option<&BTreeSet<String>>) -> &'static str {
    let yes = mine.iter().chain(agreed.into_iter().flatten()).filter(|k| live.contains(*k)).collect::<BTreeSet<_>>().len();
    match agreed {
        _ if yes >= needed(live.len()) => "now",
        Some(a) if a.is_disjoint(mine) => "needs_another_device",
        _ => "waits",
    }
}

/// When the device on `node` was last heard of, as far as this one can tell: now
/// where they are linked, else when its node last stated its own route.
async fn last_seen(r: &Removals, node: &str, linked: bool) -> Option<u64> {
    if linked {
        return u64::try_from(chrono::Utc::now().timestamp_millis()).ok();
    }
    let fam = ciris_verify_core::namespace_match::family_id(ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY);
    let held = r.engine.federation_directory().edition2_statements_about(&fam, node).await.ok()?;
    let own = held.iter().filter_map(|st| ciris_persist::ask::rows::decode_statement(st).ok()).filter(|d| ciris_verify_core::edition2::identity_ref(&d.kid) == node);
    own.map(|d| d.asserted_at_ms).max()
}

/// `GET /v1/self/devices`: the person's devices, each with the keys it holds, and
/// where a removal stands. A server they own holds none and is not listed.
pub(crate) async fn devices(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    match devices_json(&Removals::of(&st), &owner.key_id).await {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => refused(e),
    }
}

async fn devices_json(r: &Removals, person: &str) -> Result<serde_json::Value, (u16, String)> {
    let dev = r.devices(person).await?;
    let own = crate::node_key::this_node_id(&r.engine).await.ok();
    let labels = crate::self_devices::labels_for(&r.engine, person).await;
    let linked = crate::mesh_runtime::current().map(|m| m.attributed_peers()).unwrap_or_default();
    let mine = r.rooms.keys_here(person).await.map_err(|e| (e.status, e.detail.to_string()))?;
    let (live, need) = (dev.live.len(), needed(dev.live.len()));
    // Each device with its keys; then the live keys whose device cannot be told:
    // those can be taken off the list, but what they hold in the rooms is not found.
    let nodes: BTreeSet<&String> = dev.on.keys().chain(dev.first_on.as_ref()).collect();
    let mut all: Vec<(Option<String>, Vec<String>)> = nodes.into_iter().map(|n| (Some(n.clone()), dev.live_on(person, n))).filter(|(_, k)| !k.is_empty()).collect();
    let placed: BTreeSet<String> = all.iter().flat_map(|(_, k)| k.clone()).collect();
    let lost = dev.live.iter().filter(|k| !placed.contains(*k) && (k.as_str() != person || dev.first_unplaced));
    all.extend(lost.map(|k| (None, vec![k.clone()])));
    let mut out = Vec::new();
    for (node, keys) in all {
        let here = node.is_some() && node == own;
        let mut stands = None;
        for k in &keys {
            stands = standing(r, person, k).await?;
            if stands.is_some() {
                break;
            }
        }
        let agreed: Option<BTreeSet<String>> = stands.as_ref().and_then(|s| serde_json::from_value(s["agreed"].clone()).ok());
        let seen = match node.as_deref() {
            Some(n) => last_seen(r, n, here || linked.iter().any(|l| l == n)).await,
            None => None,
        };
        // "server" is what every device's row said that nobody had asked.
        let class = keys.iter().find_map(|k| dev.class.get(k)).filter(|c| c.as_str() != crate::rooms::DEVICE_CLASS);
        out.push(json!({
            "key": keys[0], "keys": keys, "node": node, "this_device": here, "first": keys.iter().any(|k| k == person),
            "label": node.as_ref().into_iter().chain(&keys).find_map(|k| labels.get(k)), "device_class": class,
            "added_at_ms": dev.since.get(&keys[0]), "last_seen_ms": seen,
            "can_remove": if here { "start_over" } else if node.is_some() { "yes" } else { "unknown" },
            "needed": need, "if_asked": (!here).then(|| if_asked(&dev.live, &mine, agreed.as_ref())), "removal": stands,
        }));
    }
    Ok(json!({ "devices": out, "alone_waits_ms": DAY_MS, "live_keys": live, "needed": need }))
}

/// Rings when a press began something the loop goes on with.
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// The keys of this device a request can be against.
async fn own_keys(st: &ChatState, person: &str) -> Vec<String> {
    st.rooms.keys_here(person).await.map(|k| k.into_iter().collect()).unwrap_or_default()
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
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let Some(id) = row_of(&request) else {
        return refuse(StatusCode::BAD_REQUEST, "device.removal_request_unknown", "This device can't find that removal request. It may have ended already.");
    };
    match st.engine.acknowledge_removal_request(&id).await {
        Ok(()) => {
            st.rooms.acknowledge_in_rooms(&owner.key_id).await;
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
    // Signed with the key the request is against.
    let Some(id) = row_of(&request) else {
        return refuse(StatusCode::BAD_REQUEST, "device.removal_request_unknown", "This device can't find that removal request. It may have ended already.");
    };
    let pens = match Removals::of(&st).pens(&owner.key_id).await {
        Ok(p) => p,
        Err(e) => return refused(e),
    };
    let mut against = None;
    for p in pens {
        if matches!(st.engine.removal_asked_of(&key_of(&p)).await, Ok(ciris_persist::RemovalAsk::Asked { request, .. }) if request == id) {
            against = Some(p);
        }
    }
    let Some(w) = against else {
        return refuse(StatusCode::NOT_FOUND, "device.removal_request_unknown", "This device can't find that removal request. It may have ended already.");
    };
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let draft = match st.engine.object_to_removal(&hex::encode(w.pen.kid), &request, None, now).await {
        Ok(d) => d,
        Err(e) => return refuse(StatusCode::CONFLICT, "device.removal_objection_refused", e.to_string()),
    };
    match st.rooms.sign_put_with(&w, &draft, "device removal: an objection").await {
        Ok(row) => {
            let _ = st.engine.acknowledge_removal_request(&id).await;
            st.rooms.acknowledge_in_rooms(&owner.key_id).await;
            st.rooms.wake().await;
            (StatusCode::OK, Json(json!({ "request": request, "objected": true, "row": hex_of(&row) }))).into_response()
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

/// Go on with what a press began, by itself: after every press and every
/// [`EVERY`]. A request whose day a row of the device restarted gets its new
/// waiting row here (CC: the asking device does this, or the removal stays stuck
/// while the person believes it runs). And see to what devices left behind that
/// are off the list, whichever device took them off.
pub(crate) fn spawn_removals(st: ChatState) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("device_removals", async move {
        let mut looked: Option<std::time::Instant> = None;
        let mut more = true;
        loop {
            let r = Removals::of(&st);
            let mut under_way = false;
            let pressed = by_person(&open().lock().unwrap_or_else(std::sync::PoisonError::into_inner));
            for (person, targets) in pressed {
                match go_on(&r, &person, &targets).await {
                    Ok(some) => under_way |= some,
                    Err((_, e)) => tracing::info!(person = %person, error = %e, "device removal: no step now"),
                }
            }
            if under_way || more || looked.is_none_or(|at| at.elapsed() >= LEFT_BEHIND_EVERY) {
                looked = Some(std::time::Instant::now());
                more = false;
                let owner = match crate::node_key::this_node_id(&st.engine).await {
                    Ok(n) => crate::auth::ownership::node_owner(&st.engine, &n).await.ok().flatten(),
                    Err(_) => None,
                };
                if let Some(p) = owner {
                    match r.left_behind(&p).await {
                        Ok(again) => more = again,
                        Err((_, e)) => tracing::debug!(error = %e, "device removal: what removed devices left is looked at again later"),
                    }
                }
            }
            own_removal_landed(&st).await;
            tokio::select! {
                () = crate::node_control::stopping() => break,
                () = WAKE.notified() => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
                () = tokio::time::sleep(EVERY) => {}
            }
        }
    })
}

fn by_person(open: &BTreeSet<(String, String)>) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (p, t) in open {
        out.entry(p.clone()).or_default().push(t.clone());
    }
    out
}

/// Whether a key that is off the list, and may come back, is due to be looked at.
fn watched(person: &str, key: &str) -> bool {
    static LOOKED: Mutex<BTreeMap<(String, String), std::time::Instant>> = Mutex::new(BTreeMap::new());
    let mut looked = LOOKED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let of = (person.to_owned(), key.to_owned());
    let due = looked.get(&of).is_none_or(|at| at.elapsed() >= LEFT_BEHIND_EVERY);
    if due {
        looked.insert(of, std::time::Instant::now());
    }
    due
}

/// One pass over the removals `person` pressed for; whether one is under way.
async fn go_on(r: &Removals, person: &str, targets: &[String]) -> Result<bool, (u16, String)> {
    let dev = r.devices(person).await?;
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for t in targets {
        if !dev.live.contains(t) {
            // Off already. Where that is not final it is looked at on and on: a
            // phone that was switched off all day signs something by itself when it
            // is on again, before it has heard of its removal, and is back on the
            // list. Then it takes a new day, and this device begins it.
            if !watched(person, t) {
                continue;
            }
            if let Stands::Removed { is_final: true } = r.advance(person, t, false).await? {
                keep_open(person, t, false);
            }
            continue;
        }
        match dev.node_of(person, t) {
            Some(n) => drop(nodes.insert(n)),
            None => {
                if matches!(r.advance(person, t, false).await?, Stands::Removed { is_final: true } | Stands::Objected { .. }) {
                    keep_open(person, t, false);
                }
            }
        }
    }
    let some = !nodes.is_empty();
    for n in nodes {
        let v = r.remove_device(person, &n, false).await?;
        let over = v.is_off() || matches!(v.stands, Some((_, Stands::Objected { .. })));
        tracing::info!(node = %n, state = %v.json(), over, "device removal: looked at");
        if over {
            for k in v.keys.iter().filter(|k| !v.may_return.contains(*k)) {
                keep_open(person, k, false);
            }
        }
    }
    Ok(some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_signed_once_a_press_and_not_every_minute() {
        let (soon, late) = (Some(std::time::Duration::from_secs(60)), Some(ASK_AGAIN));
        assert!(may_ask(false, true, false, None), "the person's press asks");
        assert!(may_ask(false, true, true, soon), "a new press asks again");
        assert!(!may_ask(true, true, true, soon), "one press signs one request");
        assert!(!may_ask(false, false, false, None), "the loop never begins a removal");
        assert!(!may_ask(false, false, true, soon), "nor does it ask again every minute");
        assert!(may_ask(false, false, true, late) && may_ask(false, false, true, None));
    }

    fn asked(by: &str, since_ms: u64, landed: bool) -> AskedRemoval {
        AskedRemoval { request: RowId([since_ms as u8; 32]), asked_by: by.to_owned(), since_ms, landed }
    }

    #[test]
    fn a_yes_goes_to_the_other_devices_request_before_ones_own() {
        let mine = ["tablet".to_owned()];
        let both = [asked("computer", 1, false), asked("tablet", 9, false)];
        assert_eq!(request_to_answer(&both, &mine).unwrap().asked_by, "computer");
        assert_eq!(request_to_answer(&both[1..], &mine).unwrap().asked_by, "tablet");
        assert!(request_to_answer(&[asked("computer", 1, true)], &mine).is_none(), "one that is over takes no yes");
        assert!(request_to_answer(&[], &mine).is_none());
    }

    #[test]
    fn the_app_is_told_how_a_removal_stands() {
        let of = |s: Stands| Removal { keys: vec!["phone-key".to_owned()], stands: Some(("phone-key".to_owned(), s)), ..Removal::default() }.json();
        let alone = of(Stands::Waits { request: RowId([7; 32]), until_ms: Some(5) });
        assert_eq!((alone["state"].as_str(), alone["until_ms"].as_i64()), (Some("waiting"), Some(5)));
        let two = of(Stands::Waits { request: RowId([7; 32]), until_ms: None });
        assert_eq!(two["state"], "needs_another_device");
        assert!(two.get("until_ms").is_none(), "a day is named that does not run");
        let mut off = Removal::default();
        off.rooms.waiting.insert("a room".to_owned(), Some(9));
        off.rooms.failed.insert("another".to_owned(), "not read".to_owned());
        let v = off.json();
        assert_eq!((v["state"].as_str(), v["rooms_waiting"].as_u64(), v["rooms_until_ms"].as_i64()), (Some("removed"), Some(2), Some(9)));
    }

    #[test]
    fn a_press_is_told_beforehand_what_it_comes_to() {
        let of = |k: &[&str]| k.iter().map(|k| (*k).to_owned()).collect::<BTreeSet<_>>();
        assert_eq!((needed(2), needed(3), needed(4), needed(5)), (2, 2, 3, 3));
        let me = of(&["computer"]);
        let (two, three, five) = (of(&["computer", "phone"]), of(&["computer", "phone", "tablet"]), of(&["computer", "phone", "tablet", "d", "e"]));
        assert_eq!(if_asked(&two, &me, None), "waits", "two devices: the other is the one to go");
        assert_eq!(if_asked(&three, &me, None), "waits");
        assert_eq!(if_asked(&three, &me, Some(&of(&["tablet"]))), "now", "the second of three");
        assert_eq!(if_asked(&five, &me, Some(&of(&["tablet"]))), "needs_another_device");
        assert_eq!(if_asked(&three, &me, Some(&me)), "waits", "its own request stands");
        // Right after an update from 0.7.13: the first key is here and not on the
        // list yet, and a device whose key went says nothing either.
        assert_eq!(if_asked(&three, &of(&["alice", "computer"]), None), "waits");
        assert_eq!(if_asked(&three, &me, Some(&of(&["gone"]))), "needs_another_device");
    }

    #[test]
    fn a_day_that_began_again_says_why() {
        let d = |begun, landed| Days { not_before: Some(1), begun, landed }.again();
        assert_eq!((d(1, false), d(2, false), d(2, true), d(1, true)), (None, Some("used"), Some("came_back"), Some("came_back")));
    }

    #[test]
    fn open_removals_are_read_from_the_nodes_home_and_from_the_earlier_place() {
        let base = std::env::temp_dir().join(format!("ciris-removals-{}-{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()));
        let (now, before) = (base.join("home"), base.join("env"));
        for (dir, target) in [(&now, "phone"), (&before, "tablet")] {
            std::fs::create_dir_all(dir).unwrap();
            let one = BTreeSet::from([("alice".to_owned(), target.to_owned())]);
            std::fs::write(dir.join(FILE), serde_json::to_vec(&one).unwrap()).unwrap();
        }
        let all = kept_in([now.clone(), before.clone()]);
        assert_eq!(all.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(), ["phone", "tablet"]);
        assert!(kept_in([base.join("none")]).is_empty());
        assert!(include_str!("device_removal.rs").contains("crate::halt_gate::home().cloned()"), "the node's own home is not asked");
        let _ = std::fs::remove_dir_all(&base);
    }
}
