//! **A removed device's keys in the rooms** (CC 3.1.3.2, CC 3.3.6.4).
//!
//! In a private room each device of a person speaks with a key of its own, on a
//! list the room keeps of the person's voice. Taking a device off the person's
//! own list ends nothing there: it would be given every new key and read on. So
//! the person's other devices take its key off that list as well, in each room,
//! by the same rule: more than half of the voice's keys at once, one device
//! alone after a day.
//!
//! Which room key is which device's: a room key states, in the room, the node it
//! is reached at (`RoomsHost::ensure_in_room_binding`).

use super::{identity_ref, store, Refusal, RoomsHost, Voice, Writer};
use ciris_persist::ask::produce::{self as pr, GroupKind};
use ciris_persist::ask::seats::RemovalStep;
use std::collections::{BTreeMap, BTreeSet};

/// The most rows one pass signs in one room: ask, agree, wait.
const STEPS: usize = 4;

/// Where the end of a device's room keys stands, room by room.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoomKeysEnd {
    /// Its key is off the room's list.
    pub ended: BTreeSet<String>,
    /// A day runs, or another device's yes is awaited: until when (POSIX ms),
    /// where a day runs.
    pub waiting: BTreeMap<String, Option<i64>>,
    /// Nothing could be done there this time.
    pub failed: BTreeMap<String, String>,
}

impl RoomKeysEnd {
    /// Whether nothing of it is left to do.
    #[must_use]
    pub fn done(&self) -> bool {
        self.waiting.is_empty() && self.failed.is_empty()
    }
}

impl RoomsHost {
    /// Take the room keys of `person` that live on `nodes` off, in every private
    /// room this device has a key in, as far as it goes now. Asked again until
    /// [`RoomKeysEnd::done`].
    ///
    /// # Errors
    /// The sealed store's; a room that fails alone is in `failed`.
    pub(crate) async fn end_room_keys_of(&self, person: &str, nodes: &BTreeSet<String>) -> Result<RoomKeysEnd, Refusal> {
        let mut out = RoomKeysEnd::default();
        let theirs = self.room_keys_on(nodes).await?;
        if theirs.is_empty() {
            return Ok(out);
        }
        for v in self.voices().await?.all().await.map_err(store)?.into_iter().filter(|v| v.person == person) {
            let w = v.writer().await.map_err(store)?;
            let own = identity_ref(&w.pen.kid);
            for (_, key, _) in theirs.iter().filter(|(room, key, voice)| *room == v.group && voice == w.iss() && *key != own) {
                match self.end_room_key(&v, &w, &own, key).await {
                    Ok(Left::Ended) => drop(out.ended.insert(v.group.clone())),
                    Ok(Left::Waits(until)) => drop(out.waiting.insert(v.group.clone(), until)),
                    Err(why) => {
                        tracing::info!(room = %v.group, key = %key, why = %why, "device removal: the device's key in a room is not off yet; tried again");
                        out.failed.insert(v.group.clone(), why.to_string());
                    }
                }
            }
        }
        if !out.ended.is_empty() {
            self.wake().await;
        }
        Ok(out)
    }

    /// Take back what this device asked in the rooms against the keys that live on
    /// `nodes`. Answers how many requests.
    ///
    /// # Errors
    /// The store's; a signature.
    pub(crate) async fn take_back_room_requests(&self, person: &str, nodes: &BTreeSet<String>) -> Result<usize, Refusal> {
        let theirs = self.room_keys_on(nodes).await?;
        let mut n = 0;
        for v in self.voices().await?.all().await.map_err(store)?.into_iter().filter(|v| v.person == person) {
            let mut by = v.writer().await.map_err(store)?;
            let voice = by.iss().to_owned();
            let head = v.head().map_err(store)?;
            by.pen.iss = identity_ref(&by.pen.kid);
            for (_, key, _) in theirs.iter().filter(|(room, key, of)| *room == v.group && *of == voice && *key != by.pen.iss) {
                n += self.take_back_requests(&by, key, Some(&head)).await?;
            }
        }
        Ok(n)
    }

    /// **What the person said about `node` in their rooms is over** (CIRISServer#1167).
    ///
    /// In a private room a person states which of their devices stands for them
    /// there. Left standing when the device is somebody else's, that statement and
    /// the new owner's are two about one device, and persist gives the device
    /// nothing in that room for either. So whoever gives it up takes the statement
    /// back, in each room, at the statement's own reach: its members learn it and
    /// nobody else does. Any device of the person's in the room may sign it.
    ///
    /// `said_until_ms`: nothing newer is touched; the person may have the device
    /// again. Answers how many were taken back.
    ///
    /// # Errors
    /// The sealed store's. A room that fails alone is logged.
    pub(crate) async fn not_my_device_in_rooms(&self, person: &str, node: &str, said_until_ms: u64) -> Result<usize, Refusal> {
        let dir = self.engine.federation_directory();
        let fam = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
        let about = dir.edition2_statements_about(&fam, node).await.map_err(store)?;
        let mut taken_back = BTreeSet::new();
        for st in &about {
            if let Ok(r) = ciris_persist::ask::rows::decode_statement(st) {
                if r.row_type == "withdraws" {
                    taken_back.extend(r.names.iter().filter(|n| n.role == "target").map(|n| n.row));
                }
            }
        }
        let mut n = 0;
        for v in self.voices().await?.all().await.map_err(store)?.into_iter().filter(|v| v.person == person) {
            let w = v.writer().await.map_err(store)?;
            let mut done = BTreeSet::new();
            for st in &about {
                let Some((voice, _, room)) = crate::room_binding::in_room_binding_of(st) else { continue };
                let Ok(r) = ciris_persist::ask::rows::decode_statement(st) else { continue };
                let standing = !taken_back.contains(&r.row_id) && r.asserted_at_ms <= said_until_ms;
                if room != v.group || voice != w.iss() || r.iss != voice || !standing || !done.insert(r.row_id) {
                    continue;
                }
                let signed = async {
                    let head = v.head().map_err(store)?;
                    let d = pr::claim_withdraw_voiced(&w.pen, st, None, Some(&head), &[], super::now_ms())
                        .map_err(|e| super::write_failed("a device is no longer the person's in a room", e))?;
                    self.sign_put(&w, &d, "a device is no longer the person's in a room").await
                };
                match signed.await {
                    Ok(_) => n += 1,
                    Err(why) => tracing::info!(room = %v.group, node, why = %why, "a given-up device: what was said of it in a room stands for now"),
                }
            }
        }
        if n > 0 {
            tracing::info!(node, rooms = n, "a given-up device: what the person said of it in their rooms is taken back");
            self.wake().await;
        }
        Ok(n)
    }

    /// The nodes that stand for `person` in the private rooms this device is in.
    ///
    /// # Errors
    /// The sealed store's.
    pub(crate) async fn nodes_in_own_rooms(&self, person: &str) -> Result<BTreeSet<String>, Refusal> {
        let mut out = BTreeSet::new();
        for v in self.voices().await?.all().await.map_err(store)?.into_iter().filter(|v| v.person == person) {
            let voice = v.writer().await.map_err(store)?.iss().to_owned();
            let at = crate::room_binding::nodes_in_room_by(&self.engine, &v.group, &BTreeSet::from([voice])).await;
            out.extend(at.into_iter().map(|i| i.node));
        }
        Ok(out)
    }

    /// The person saw on THIS device that it is to be removed: its keys in the
    /// rooms are no longer silent either.
    pub(crate) async fn acknowledge_in_rooms(&self, person: &str) {
        let Ok(voices) = self.voices().await else { return };
        for v in voices.all().await.unwrap_or_default().into_iter().filter(|v| v.person == person) {
            let Ok(w) = v.writer().await else { continue };
            if let Ok(ciris_persist::RemovalAsk::Asked { request, landed: false, .. }) = self.engine.removal_asked_of(&identity_ref(&w.pen.kid)).await {
                let _ = self.engine.acknowledge_removal_request(&request).await;
            }
        }
    }

    /// The room keys that name one of `nodes` as theirs: (room, key, voice).
    async fn room_keys_on(&self, nodes: &BTreeSet<String>) -> Result<BTreeSet<(String, String, String)>, Refusal> {
        let dir = self.engine.federation_directory();
        let fam = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
        let mut out = BTreeSet::new();
        for node in nodes {
            for st in dir.edition2_statements_about(&fam, node).await.map_err(store)? {
                let Some((voice, of, room)) = crate::room_binding::in_room_binding_of(&st) else { continue };
                let Ok(r) = ciris_persist::ask::rows::decode_statement(&st) else { continue };
                // The node's own voice over the same row is no room key's.
                if of == *node && r.iss == voice {
                    out.insert((room, identity_ref(&r.kid), voice));
                }
            }
        }
        Ok(out)
    }

    /// One room: the steps persist names, signed by this device's key there. What
    /// another device of the person asked for is agreed to, not asked again.
    async fn end_room_key(&self, v: &Voice, w: &Writer, own: &str, key: &str) -> Result<Left, Refusal> {
        let voice = w.iss().to_owned();
        let target = key.to_owned();
        let mut by = w.clone();
        by.pen.iss = own.to_owned();
        for _ in 0..STEPS {
            let step = self
                .engine
                .room_key_removal_next((GroupKind::Community, &v.group), &voice, &target, &by.pen, None)
                .await
                .map_err(|e| store(format!("room_key_removal_next: {e}")))?;
            if let RemovalStep::Removed { .. } = step {
                return Ok(Left::Ended);
            }
            // While a request against THIS key is open nothing is signed for the
            // person here (`device_removal`).
            if let Some(why) = self.silent_in(&v.group).await {
                return Err(store(format!("this device signs nothing by itself in this room now: {why}")));
            }
            let asked = self.requests_against(&target).await?;
            let theirs = asked.iter().filter(|a| a.asked_by != own).max_by_key(|a| a.since_ms);
            if let Some(a) = theirs {
                if self.agree(&a.request, w, &voice).await? {
                    tracing::info!(room = %v.group, key = %target, "device removal: this device agrees to the end of the device's key in a room");
                    continue;
                }
            }
            let (draft, what) = match &step {
                // Another device's request stands, and has this one's yes.
                RemovalStep::Ask(_) if theirs.is_some() => return Ok(Left::Waits(None)),
                RemovalStep::Ask(d) => (d, "device removal: the request in a room"),
                RemovalStep::Wait { draft, .. } => (draft, "device removal: the waiting row in a room"),
                RemovalStep::Land { draft, .. } => (draft, "device removal: the landing in a room"),
                RemovalStep::Waiting { until_ms, .. } => return Ok(Left::Waits(Some(*until_ms))),
                RemovalStep::Objected { .. } | RemovalStep::AnotherOpen { .. } | RemovalStep::Removed { .. } => return Ok(Left::Waits(None)),
            };
            self.sign_put(&by, draft, what).await?;
            tracing::info!(room = %v.group, key = %target, what, "device removal: signed");
        }
        Ok(Left::Waits(None))
    }
}

/// What is left to do in one room.
enum Left {
    Ended,
    Waits(Option<i64>),
}
