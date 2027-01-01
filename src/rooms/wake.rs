//! **Being woken, and waking others** (`FSD/NOTIFICATIONS.md` sections 4 and 5):
//! what a person's node does so that a phone that sleeps hears of a message or a
//! call. The gateways' side is [`crate::wake`].
//!
//! THE PHONE. Its app hands the node the token of its push service. While the
//! person wants to be woken and this device is announced (the owner, 2026-12-24:
//! push is for people with an announced identity), the node
//! * makes a random handle for every other person's device in each room it is in,
//!   and tells it to that device over the link between them;
//! * registers at the gateways with the handles' hashes and what each may do, read
//!   off the settings of that chat and that person ([`crate::notifications`]).
//!
//! A handle is for one device in one room. So a muted group stays quiet though the
//! same person may wake for their own chat, and when a room is left, somebody is
//! blocked or a contact removed, their handle is gone with the next registration.
//!
//! WHO WRITES OR CALLS. For every device in the room that gave a handle, the node
//! asks it whether it is awake; one that does not answer is woken by a gateway.
//! Without a handle nothing is asked: that device wants no waking, or is a
//! computer.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ciris_edge::mesh::frame::Status;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{now_ms, store, Refusal, RoomsHost};
use crate::auth::ownership::node_owner;
use crate::notifications::{Dnd, Event, Settings, Tell, What};
use crate::wake::{b64, flag, handle_entry, hash_of, unb64, Kind, Phone, Platform, Say, MOST_HANDLES, MOST_QUIET, V, WAKE_KIND};

/// The request by which a phone tells others its handles, and by which it is asked
/// whether it is awake.
pub(crate) const HANDLES_KIND: u32 = 0x0000_0A06;
/// The answer of a node whose app is not in front.
const ASLEEP: &str = "asleep";
/// So many handles go into one request (edge takes 8 KiB).
const REGISTER_AT_ONCE: usize = 250;
const TELL_AT_ONCE: usize = 60;
/// How long a gateway's or a device's answer is waited for.
const ANSWER_WAIT: Duration = Duration::from_secs(10);
/// How long a device has to say that it is awake.
const AWAKE_WAIT: Duration = Duration::from_secs(3);
/// A registration that did not change is renewed so often.
const RENEW_EVERY: Duration = Duration::from_secs(12 * 3_600);
/// So long an upkeep holds where nothing it rests on changed: the quiet times ahead
/// and a mute that ran out are looked at again then.
const SETTLED_FOR: Duration = Duration::from_secs(10 * 60);
/// One device is asked for a message in one room at most so often.
const MESSAGE_EVERY: Duration = Duration::from_secs(20);
/// Where a room stands: the handle one of the person's own devices is given, for
/// what the person is told on all of them (`device_removal`).
const OWN_DEVICES: &str = "own-devices";
/// How far ahead the quiet times of the schedule are told.
const QUIET_AHEAD_MIN: i64 = 14 * 24 * 60;

/// How this device is reached, as its app handed it over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reach {
    pub(crate) platform: Platform,
    pub(crate) token: String,
    #[serde(default)]
    pub(crate) sandbox: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) p256dh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth: Option<String>,
    /// For the open standard: the gateway's key the app subscribed with. Its push
    /// service takes a push from that gateway alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vapid: Option<String>,
}

/// What another device told: who wakes it, and its handles by room.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Theirs {
    pub(super) gateways: Vec<String>,
    pub(super) rooms: BTreeMap<String, String>,
    /// When, by that device's clock: a letter that comes late takes back nothing
    /// that was told since. 0: a device that does not say (0.7.13 and before).
    #[serde(default)]
    pub(super) at_ms: u64,
}

/// What is said between two devices.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Word {
    /// Are you awake?
    Awake { v: u64 },
    /// I have what you had me woken for.
    Took { v: u64 },
    /// These are my handles for you. The first part replaces what was told.
    Handles { v: u64, part: u32, #[serde(flatten)] theirs: Theirs },
}

/// One handle of this device.
#[derive(Clone, Debug)]
pub(crate) struct Mine {
    pub(crate) node: String,
    pub(crate) room: String,
    pub(crate) person: String,
    handle: Vec<u8>,
    pub(crate) messages: Tell,
    pub(crate) calls: Tell,
    always: bool,
    /// The room key of that device, to seal a letter to.
    pub(super) key: Option<String>,
}

impl Mine {
    /// The handle itself: for the device it was made for. An app and a push name it
    /// by its [`hash`](Self::hash).
    pub(super) fn handle(&self) -> String {
        b64(&self.handle)
    }

    pub(crate) fn hash(&self) -> String {
        b64(&hash_of(&self.handle))
    }

    /// Whether it is one for the person's own other devices: for no message.
    pub(super) fn is_of_an_own_device(&self) -> bool {
        self.room == OWN_DEVICES
    }

    fn flags(&self) -> u8 {
        let on = |b: bool, f: u8| if b { f } else { 0 };
        on(self.messages.show, flag::MESSAGES)
            | on(self.calls.show, flag::CALLS)
            | on(self.messages.sound.is_some(), flag::MESSAGES_SOUND)
            | on(self.calls.sound.is_some(), flag::CALLS_SOUND)
            | on(self.always, flag::ALWAYS)
    }
}

/// How it stands with being woken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Standing {
    /// The person does not want it, or was not asked yet.
    #[default]
    Off,
    /// This device is not announced.
    NotAnnounced,
    /// The app has handed over no token.
    NoToken,
    /// No gateway has taken it yet.
    Waiting,
    Registered,
}

/// What a gateway last said.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct AtGateway {
    pub(crate) node: String,
    pub(crate) registered: bool,
    /// Its refusal, or that it did not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) why: Option<String>,
}

/// Kept in memory.
#[derive(Default)]
pub(crate) struct Waking {
    /// How many upkeeps were asked for.
    asked_for: AtomicU64,
    /// One runs at a time; up to which asking the last one served.
    served: tokio::sync::Mutex<u64>,
    standing: Mutex<Standing>,
    /// The one that is in the log.
    said_standing: Mutex<Option<Standing>>,
    /// What each gateway took, and when.
    taken: Mutex<HashMap<String, (String, Instant)>>,
    said: Mutex<BTreeMap<String, AtGateway>>,
    /// What each device was told over a link.
    told: Mutex<HashMap<String, String>>,
    /// The nodes that were linked when a link was last looked for.
    linked: Mutex<BTreeSet<String>>,
    /// The devices a letter with the present handles was written to, and its
    /// envelopes; none left: it was delivered (`wake_mail.rs`).
    written: Mutex<BTreeMap<String, Vec<String>>>,
    /// For tests: nobody is told over a link.
    letters_only: std::sync::atomic::AtomicBool,
    /// Devices that told no handle, and were named in the log.
    silent: Mutex<BTreeSet<String>>,
    /// When a device was last asked for a message in a room.
    asked: Mutex<HashMap<String, Instant>>,
    /// What the last whole upkeep went by.
    settled: Mutex<Option<(String, Instant)>>,
    /// In place of the canonicals.
    gateways: Mutex<Option<Vec<String>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn body(v: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

/// The times without a sound, as a phone that cannot decide while it is closed has
/// to say them beforehand.
fn quiet_times(s: &Settings, now_ms: i64, offset_min: i32) -> Vec<(i64, Option<i64>)> {
    let mut out: Vec<(i64, Option<i64>)> = Vec::new();
    if let Some(u) = s.dnd.now {
        out.push((now_ms, u.until_ms));
    }
    out.extend(s.scheduled_quiet(now_ms, offset_min, QUIET_AHEAD_MIN).into_iter().map(|(a, b)| (a, Some(b))));
    out.retain(|(_, to)| to.is_none_or(|t| t > now_ms));
    out.truncate(MOST_QUIET);
    out
}

impl RoomsHost {
    fn reach_key(person: &str) -> String {
        format!("wake_reach/{person}")
    }

    /// How this device is reached, if its app said so.
    pub(crate) async fn reach(&self, person: &str) -> Result<Option<Reach>, Refusal> {
        let kept = self.voices().await?.name_get(&Self::reach_key(person)).await.map_err(store)?;
        Ok(kept.and_then(|t| serde_json::from_str(&t).ok()))
    }

    /// The app hands over a token, or takes it back.
    pub(crate) async fn set_reach(&self, person: &str, reach: Option<&Reach>) -> Result<(), Refusal> {
        let v = self.voices().await?;
        match reach {
            Some(r) => v.name_put(&Self::reach_key(person), &serde_json::to_string(r).unwrap_or_default()).await,
            None => v.name_del(&Self::reach_key(person)).await,
        }
        .map_err(store)
    }

    /// How it stands with being woken, and what each gateway said. What the device
    /// itself holds is read now: asking the gateways takes its time, and "no token"
    /// was still said 19 seconds after the app had handed one over (Client).
    pub(crate) async fn waking_now(&self, person: &str) -> Result<(Standing, Vec<AtGateway>), Refusal> {
        let last = *lock(&self.waking.standing);
        let said = || lock(&self.waking.said).values().cloned().collect();
        Ok(match self.wanted(person).await? {
            (None, why) => (why, Vec::new()),
            (Some(_), _) if last == Standing::Registered => (last, said()),
            (Some(_), waiting) => (waiting, said()),
        })
    }

    /// How this device is to be woken, or why it is not.
    async fn wanted(&self, person: &str) -> Result<(Option<Reach>, Standing), Refusal> {
        let Some(mesh) = self.mesh() else { return Ok((None, Standing::Off)) };
        let s = self.notify_settings(person).await?;
        if !s.on {
            return Ok((None, Standing::Off));
        }
        let Some(reach) = self.reach(person).await? else { return Ok((None, Standing::NoToken)) };
        // Not read is not "no".
        let announced = crate::auth::ownership::announced_nodes_of(&self.engine, person).await.map_err(|e| store(anyhow::anyhow!("{e}")))?;
        let here = announced.iter().any(|n| n == mesh.key_id());
        Ok(if here { (Some(reach), Standing::Waiting) } else { (None, Standing::NotAnnounced) })
    }

    /// How many devices know how to have this one woken: told over a link, or a
    /// letter with it was delivered.
    pub(crate) fn told_now(&self) -> usize {
        let mut told: BTreeSet<String> = lock(&self.waking.told).keys().cloned().collect();
        told.extend(lock(&self.waking.written).iter().filter(|(_, ids)| ids.iter().all(|id| self.was_delivered(id))).map(|(n, _)| n.clone()));
        told.len()
    }

    /// Whether `node` was told `said` over a link since this node started.
    pub(super) fn told_over_a_link(&self, node: &str, said: &str) -> bool {
        lock(&self.waking.told).get(node).is_some_and(|d| d == said)
    }

    /// The envelopes of the letter with the present handles to `node` that are on
    /// their way; `None`: none was written.
    pub(super) fn letter_to(&self, node: &str, on_their_way: Option<Vec<String>>) {
        let mut w = lock(&self.waking.written);
        match on_their_way {
            Some(ids) => drop(w.insert(node.to_owned(), ids)),
            None => drop(w.remove(node)),
        }
    }

    /// Nobody is told over a link, as where there is none.
    #[doc(hidden)]
    pub fn letters_only_for_tests(&self) {
        self.waking.letters_only.store(true, Ordering::SeqCst);
    }

    /// Ask these instead of the canonicals.
    #[doc(hidden)]
    pub fn gateways_for_tests(&self, nodes: Vec<String>) {
        *lock(&self.waking.gateways) = Some(nodes);
    }

    /// Who wakes phones: every canonical this node knows.
    pub(crate) async fn gateways(&self) -> Vec<String> {
        if let Some(g) = lock(&self.waking.gateways).clone() {
            return g;
        }
        crate::mesh_runtime::held_serve_seats(&self.engine).await
    }

    /// One word to a gateway: its answer, or why there is none.
    pub(crate) async fn say_to_gateway(&self, node: &str, say: &Say) -> Result<serde_json::Value, String> {
        let mesh = self.mesh().ok_or("no_mesh")?;
        match mesh.request_with_answer(node, WAKE_KIND, body(say), ANSWER_WAIT).await {
            Ok((Status::Ok, b)) => serde_json::from_slice(&b).map_err(|_| "unreadable".to_owned()),
            Ok((Status::Busy, _)) => Err("busy".to_owned()),
            Ok((Status::Refused(why), _)) => Err(why),
            Err(e) => {
                tracing::debug!(node, error = %e, "wake: a gateway did not answer");
                Err("no_answer".to_owned())
            }
        }
    }

    /// The handle `node` has for `room`, made once.
    async fn handle_for(&self, room: &str, node: &str) -> Result<Vec<u8>, Refusal> {
        let voices = self.voices().await?;
        let k = format!("wake_handle/{room}/{node}");
        if let Some(h) = voices.name_get(&k).await.map_err(store)?.as_deref().and_then(unb64) {
            return Ok(h);
        }
        let mut h = vec![0u8; 16];
        ciris_crypto::random::fill(&mut h).map_err(|e| store(anyhow::anyhow!("rng: {e}")))?;
        voices.name_put(&k, &b64(&h)).await.map_err(store)?;
        Ok(h)
    }

    /// This device's handles: one for each device of others in each of the
    /// person's rooms, and what each may do.
    pub(crate) async fn my_handles(&self, person: &str, s: &Settings) -> Result<Vec<Mine>, Refusal> {
        let me = self.mesh().map(|m| m.key_id().to_owned()).unwrap_or_default();
        let blocked = crate::peer_block::refused_here(&self.engine).await;
        // What holds always; quiet times are told beside it.
        let calm = Settings { dnd: Dnd { now: None, schedule: Vec::new(), ..s.dnd.clone() }, ..s.clone() };
        let now = super::notify::moment(s);
        let mut out = Vec::new();
        for (room, own) in self.seated_rooms(person).await? {
            if !room.private || room.roster.len() < 2 {
                continue;
            }
            self.know_the_people_in(&room.group).await;
            let others: BTreeSet<String> = room.roster.iter().filter(|v| **v != own).cloned().collect();
            let shown = self.shown_as(&room.group).await;
            let group = room.roster.len() > 2;
            for at in crate::room_binding::nodes_in_room_by(&self.engine, &room.group, &others).await {
                let Some(who) = self.person_behind(&room.group, &at.voice) else { continue };
                if at.node == me || who == person || !others.contains(&at.voice) || blocked.contains(&who) || blocked.contains(&at.node) {
                    continue;
                }
                let handle = self.handle_for(&room.group, &at.node).await?;
                let tell = |what| calm.decide(Event { what, person: Some(&who), room: &shown, group }, now);
                out.push(Mine {
                    messages: tell(What::Message),
                    calls: tell(What::Call { again: false, quietly: false }),
                    always: s.people.get(&who).is_some_and(|p| p.always),
                    node: at.node,
                    room: room.group.clone(),
                    person: who,
                    handle,
                    key: Some(at.key),
                });
                if out.len() >= MOST_HANDLES {
                    return Ok(out);
                }
            }
        }
        // The person's own other devices: for a notice without a sound, whatever is
        // set for messages.
        let own = crate::auth::ownership::nodes_owned_by(self.engine.federation_directory().as_ref(), person).await;
        for node in own.unwrap_or_default().into_iter().filter(|n| *n != me) {
            let handle = self.handle_for(OWN_DEVICES, &node).await?;
            let tell = s.decide(Event { what: What::Removal, person: None, room: "", group: false }, now);
            let calls = Tell { show: false, ..tell.clone() };
            out.push(Mine { messages: tell, calls, always: false, node, room: OWN_DEVICES.to_owned(), person: person.to_owned(), handle, key: None });
        }
        // A device can sit in a room with more than one key.
        out.sort_by(|a, b| (&a.room, &a.node).cmp(&(&b.room, &b.node)));
        out.dedup_by(|a, b| a.room == b.room && a.node == b.node);
        Ok(out)
    }

    /// Bring the gateways and the others up to what the person wants now. One runs
    /// at a time, and it is over for whoever asked once one that began after them
    /// is: many who ask while one runs share the next.
    pub(crate) async fn waking_upkeep(&self) {
        let mine = self.waking.asked_for.fetch_add(1, Ordering::SeqCst) + 1;
        let mut served = self.waking.served.lock().await;
        if *served >= mine {
            return;
        }
        let upto = self.waking.asked_for.load(Ordering::SeqCst);
        match self.waking_once().await {
            Ok(s) => {
                *lock(&self.waking.standing) = s;
                // Said when it changes, and once a start: a phone that is not
                // registered said so nowhere but on its own page (2027-01-01).
                let before = lock(&self.waking.said_standing).replace(s);
                if before != Some(s) {
                    let said = lock(&self.waking.said);
                    let (asked, have_it) = (said.len(), said.values().filter(|g| g.registered).count());
                    tracing::info!(standing = ?s, ?before, gateways_asked = asked, gateways_registered = have_it, devices_told = self.told_now(),
                        "wake: how it stands with waking this device when it is closed");
                }
            }
            Err(e) => tracing::info!(refusal = %e, "wake: what this device wants is not read now; looked at again"),
        }
        *served = upto;
    }

    /// [`Self::waking_upkeep`] in a task of its own, waited for a little: whoever
    /// asked may go away, and a gateway may not answer.
    pub(crate) async fn waking_upkeep_soon(&self, wait: Duration) {
        let host = self.clone();
        let (done, over) = tokio::sync::oneshot::channel::<()>();
        crate::workload::spawn_carried(async move {
            host.waking_upkeep().await;
            let _ = done.send(());
        });
        let _ = tokio::time::timeout(wait, over).await;
    }

    async fn waking_once(&self) -> Result<Standing, Refusal> {
        let Some(mesh) = self.mesh() else { return Ok(Standing::Off) };
        let me = mesh.key_id().to_owned();
        let Ok(Some(person)) = node_owner(&self.engine, &me).await else { return Ok(Standing::Off) };
        let s = self.notify_settings(&person).await?;
        let (reach, why) = self.wanted(&person).await?;
        let Some(reach) = reach else {
            self.stop_being_woken().await?;
            return Ok(why);
        };
        // It goes over every room: only where something it rests on changed.
        let dir = self.engine.federation_directory();
        let state = crate::shared_read::state_of(dir.as_ref()).await;
        let gateways = self.gateways().await;
        let by = format!("{state:?} {} {reach:?} {gateways:?} {:?}", s.revision, self.linked_nodes());
        let settled = lock(&self.waking.settled).as_ref().is_some_and(|(b, when)| *b == by && when.elapsed() < SETTLED_FOR);
        if settled && state.is_some() {
            return Ok(Standing::Registered);
        }
        let mine = self.my_handles(&person, &s).await?;
        let at = self.register(&reach, &s, &mine, &gateways).await?;
        let told = at.is_empty() || self.tell_handles(&at, &mine).await;
        if !at.is_empty() {
            self.mail_handles(&at, &mine).await;
        }
        *lock(&self.waking.settled) = (told && !at.is_empty() && at.len() == gateways.len()).then(|| (by, Instant::now()));
        Ok(if at.is_empty() { Standing::Waiting } else { Standing::Registered })
    }

    /// The gateways this device has registered at, kept over a restart: it has to
    /// be able to take it back.
    async fn registered_at(&self) -> Result<BTreeSet<String>, Refusal> {
        let kept = self.voices().await?.name_get("wake_registered_at").await.map_err(store)?;
        Ok(kept.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default())
    }

    async fn keep_registered_at(&self, at: &BTreeSet<String>) -> Result<(), Refusal> {
        let v = self.voices().await?;
        if at.is_empty() { v.name_del("wake_registered_at").await } else { v.name_put("wake_registered_at", &json!(at).to_string()).await }.map_err(store)
    }

    /// Have every gateway forget this device. One that does not answer is asked
    /// again with the next upkeep.
    pub(crate) async fn stop_being_woken(&self) -> Result<(), Refusal> {
        let at = self.registered_at().await?;
        if at.is_empty() {
            return Ok(());
        }
        lock(&self.waking.taken).clear();
        lock(&self.waking.said).clear();
        *lock(&self.waking.settled) = None;
        let asked = at.into_iter().map(|g| async move { (self.say_to_gateway(&g, &Say::Unregister { v: V }).await.is_err(), g) });
        let all = futures_util::future::join_all(asked).await;
        let left: BTreeSet<String> = all.iter().filter(|(failed, _)| *failed).map(|(_, g)| g.clone()).collect();
        tracing::info!(forgotten = all.len() - left.len(), not_reached = left.len(), "wake: this device is taken off the gateways");
        self.keep_registered_at(&left).await
    }

    /// Register at every gateway; answers those that have it.
    async fn register(&self, reach: &Reach, s: &Settings, mine: &[Mine], gateways: &[String]) -> Result<Vec<String>, Refusal> {
        let offset = super::notify::moment_offset(s);
        // An app on Android decides itself: it runs before anything is shown.
        let quiet = if reach.platform == Platform::Fcm { Vec::new() } else { quiet_times(s, now_ms() as i64, offset) };
        let phone = json!({
            "platform": reach.platform, "token": reach.token, "sandbox": reach.sandbox,
            "p256dh": reach.p256dh, "auth": reach.auth, "quiet": quiet, "repeat_calls": s.dnd.repeat_calls,
        });
        let phone: Phone = serde_json::from_value(phone).map_err(|e| store(anyhow::anyhow!("{e}")))?;
        let list: Vec<String> = mine.iter().map(|m| handle_entry(&hash_of(&m.handle), m.flags())).collect();
        // The start of a quiet that holds already moves with the clock.
        let steady: Vec<_> = quiet.iter().map(|(a, b)| (if *a > now_ms() as i64 { *a } else { 0 }, b)).collect();
        let digest = json!([reach, steady, s.dnd.repeat_calls, list]).to_string();
        let mut kept = self.registered_at().await?;
        let fresh = |g: &String| lock(&self.waking.taken).get(g).is_some_and(|(d, when)| *d == digest && when.elapsed() < RENEW_EVERY);
        let (mut at, owed): (Vec<String>, Vec<String>) = gateways.iter().cloned().partition(fresh);
        // All at once: one that does not answer holds up nobody.
        let (phone, list_of) = (&phone, &list);
        let asked = owed.into_iter().map(|g| async move { (self.register_at(&g, reach, phone, list_of).await, g) });
        for (done, g) in futures_util::future::join_all(asked).await {
            let said = AtGateway { node: g.clone(), registered: done.is_ok(), why: done.err() };
            if said.registered {
                tracing::info!(handles = list.len(), platform = ?reach.platform, "wake: this device is registered at a gateway");
                lock(&self.waking.taken).insert(g.clone(), (digest.clone(), Instant::now()));
                if kept.insert(g.clone()) {
                    self.keep_registered_at(&kept).await?;
                }
                at.push(g.clone());
            }
            lock(&self.waking.said).insert(g, said);
        }
        Ok(at)
    }

    async fn register_at(&self, gateway: &str, reach: &Reach, phone: &Phone, list: &[String]) -> Result<(), String> {
        if let (Platform::Web, Some(with)) = (reach.platform, &reach.vapid) {
            let serves = self.say_to_gateway(gateway, &Say::Serves { v: V }).await?;
            if serves["vapid"].as_str() != Some(with) {
                return Err("another_gateways_key".to_owned());
            }
        }
        self.say_to_gateway(gateway, &Say::Register { v: V, phone: phone.clone() }).await?;
        let mut parts: Vec<Vec<String>> = list.chunks(REGISTER_AT_ONCE).map(<[String]>::to_vec).collect();
        if parts.is_empty() {
            parts.push(Vec::new());
        }
        let n = parts.len();
        for (i, (part, list)) in (0u32..).zip(parts).enumerate() {
            self.say_to_gateway(gateway, &Say::Handles { v: V, part, last: i + 1 == n, list }).await?;
        }
        Ok(())
    }

    /// Tell each linked device its handles, where they changed; whether all of
    /// those took them.
    async fn tell_handles(&self, gateways: &[String], mine: &[Mine]) -> bool {
        let Some(mesh) = self.mesh() else { return false };
        let mut every = true;
        let mut by: BTreeMap<&str, BTreeMap<String, String>> = BTreeMap::new();
        for m in mine {
            by.entry(&m.node).or_default().insert(m.room.clone(), b64(&m.handle));
        }
        let linked = if self.waking.letters_only.load(Ordering::SeqCst) { BTreeSet::new() } else { self.linked_nodes() };
        for (node, rooms) in by {
            let digest = json!([gateways, rooms]).to_string();
            if !linked.contains(node) || lock(&self.waking.told).get(node) == Some(&digest) {
                continue;
            }
            let all: Vec<(String, String)> = rooms.into_iter().collect();
            let mut took = true;
            for (part, some) in (0u32..).zip(all.chunks(TELL_AT_ONCE)) {
                let theirs = Theirs { gateways: gateways.to_vec(), rooms: some.iter().cloned().collect(), at_ms: now_ms() };
                took = matches!(mesh.request_of_node(node, HANDLES_KIND, body(&Word::Handles { v: V, part, theirs }), ANSWER_WAIT).await, Ok(Status::Ok));
                if !took {
                    break;
                }
            }
            if took {
                lock(&self.waking.told).insert(node.to_owned(), digest);
            }
            every &= took;
        }
        every
    }

    /// Take a word of another device ([`HANDLES_KIND`]).
    pub(crate) async fn take_word(&self, sender: &str, said: &[u8]) -> Status {
        match serde_json::from_slice::<Word>(said) {
            Ok(Word::Awake { v: V }) => {
                if crate::node_lifecycle::in_background() { Status::Refused(ASLEEP.to_owned()) } else { Status::Ok }
            }
            Ok(Word::Took { v: V }) => {
                crate::node_lifecycle::has_it(sender);
                Status::Ok
            }
            Ok(Word::Handles { v: V, part, theirs }) => {
                // Kept for the rooms it sits in; the answer is the same for all, so
                // nobody learns which rooms this person is in.
                match self.take_handles(sender, part, theirs).await {
                    Ok(()) => Status::Ok,
                    Err(_) => Status::Busy,
                }
            }
            _ => Status::Refused("malformed".to_owned()),
        }
    }

    /// A link came up since this was last asked, and this device wants to be woken:
    /// whoever it is to can be told now, not at the next minute. A phone is open for
    /// less than that, often.
    pub(crate) async fn upkeep_on_a_new_link(&self) {
        if crate::node_lifecycle::in_background() {
            return;
        }
        let now = self.linked_nodes();
        let new = {
            let mut was = lock(&self.waking.linked);
            let new = !now.is_subset(&was);
            *was = now;
            new
        };
        if new && *lock(&self.waking.standing) != Standing::Off {
            self.waking_upkeep().await;
        }
    }

    pub(super) async fn take_handles(&self, sender: &str, part: u32, said: Theirs) -> Result<(), Refusal> {
        let k = format!("wake_of/{sender}");
        let voices = self.voices().await?;
        let held = self.handles_of(sender).await?.unwrap_or_default();
        if said.at_ms != 0 && said.at_ms < held.at_ms {
            return Ok(());
        }
        // The parts of one telling come over one link, one after the other; of
        // letters any can be the first.
        let first = part == 0 && (said.at_ms == 0 || said.at_ms != held.at_ms);
        let mut kept = if first { Theirs::default() } else { held };
        kept.at_ms = said.at_ms;
        kept.gateways = said.gateways.into_iter().take(8).collect();
        let mut unread = false;
        for (room, handle) in said.rooms.into_iter().take(TELL_AT_ONCE) {
            let good = unb64(&handle).is_some_and(|h| h.len() == 16);
            if room == OWN_DEVICES {
                match self.is_an_own_device(sender).await {
                    Some(true) if good => drop(kept.rooms.insert(room, handle)),
                    Some(_) => {}
                    // Whose it is arrives after the link does. "Taken" would be
                    // the last word: it is not told again.
                    None => unread = true,
                }
                continue;
            }
            if good && voices.get(&room).await.map_err(store)?.is_some() && self.sits_in(&room, sender).await {
                kept.rooms.insert(room, handle);
            }
        }
        if kept.rooms.is_empty() {
            voices.name_del(&k).await.map_err(store)?;
        } else {
            voices.name_put(&k, &json!(kept).to_string()).await.map_err(store)?;
        }
        if unread { Err(store(anyhow::anyhow!("whose device asks is not read yet"))) } else { Ok(()) }
    }

    async fn handles_of(&self, node: &str) -> Result<Option<Theirs>, Refusal> {
        let kept = self.voices().await?.name_get(&format!("wake_of/{node}")).await.map_err(store)?;
        Ok(kept.and_then(|t| serde_json::from_str(&t).ok()))
    }

    async fn others_in(&self, room: &str) -> BTreeSet<String> {
        let me = self.mesh().map(|m| m.key_id().to_owned());
        let Ok(Some(v)) = self.view(room).await else { return BTreeSet::new() };
        let roster: BTreeSet<String> = v.roster.iter().cloned().collect();
        let at = crate::room_binding::nodes_in_room_by(&self.engine, room, &roster).await;
        at.into_iter().filter(|a| roster.contains(&a.voice) && Some(&a.node) != me.as_ref()).map(|a| a.node).collect()
    }

    /// Whether `node` belongs to the person this one belongs to; `None`: whose
    /// either is does not read now.
    async fn is_an_own_device(&self, node: &str) -> Option<bool> {
        let me = self.mesh()?.key_id().to_owned();
        let (a, b) = (node_owner(&self.engine, &me).await.ok()??, node_owner(&self.engine, node).await.ok()??);
        Some(a == b)
    }

    /// Something the person is to see on every device of theirs: those that sleep
    /// are woken. Comes back at once.
    pub(crate) fn wake_own_devices(&self, person: &str) {
        if self.mesh().is_none() {
            return;
        }
        let (host, person) = (self.clone(), person.to_owned());
        crate::workload::spawn_carried(async move {
            let dir = host.engine.federation_directory();
            let own = crate::auth::ownership::nodes_owned_by(dir.as_ref(), &person).await.unwrap_or_default();
            let me = host.mesh().map(|m| m.key_id().to_owned());
            for node in own.into_iter().filter(|n| Some(n) != me.as_ref()) {
                let Ok(Some(t)) = host.handles_of(&node).await else { continue };
                let Some(handle) = t.rooms.get(OWN_DEVICES).cloned() else { continue };
                if host.may_ask_again(&format!("{node} {OWN_DEVICES}")) {
                    let h = host.clone();
                    crate::workload::spawn_carried(async move { h.wake_one(&node, &t.gateways, handle, Kind::Message).await });
                }
            }
        });
    }

    async fn sits_in(&self, room: &str, node: &str) -> bool {
        self.others_in(room).await.contains(node)
    }

    /// Something for the others in `room` was written, or they are called: wake
    /// those who sleep and want it. Comes back at once.
    pub(crate) fn wake_the_others(&self, room: &str, kind: Kind) {
        if self.mesh().is_none() {
            return;
        }
        let (host, room) = (self.clone(), room.to_owned());
        crate::workload::spawn_carried(async move {
            for node in host.others_in(&room).await {
                let told = host.handles_of(&node).await.ok().flatten().and_then(|t| Some((t.rooms.get(&room).cloned()?, t.gateways)));
                let Some((handle, gateways)) = told else {
                    // A computer never tells one. A phone that did not is why
                    // somebody saw no notice (2027-01-01).
                    if lock(&host.waking.silent).insert(node.clone()) {
                        tracing::info!(node = %node, "wake: a device in a chat has told no way to wake it: if it sleeps, what is written there shows at its next opening");
                    }
                    continue;
                };
                if kind == Kind::Message && !host.may_ask_again(&format!("{node} {room}")) {
                    continue;
                }
                let h = host.clone();
                crate::workload::spawn_carried(async move { h.wake_one(&node, &gateways, handle, kind).await });
            }
        });
    }

    fn may_ask_again(&self, node_and_room: &str) -> bool {
        let mut asked = lock(&self.waking.asked);
        asked.retain(|_, t| t.elapsed() < MESSAGE_EVERY);
        if asked.contains_key(node_and_room) {
            return false;
        }
        asked.insert(node_and_room.to_owned(), Instant::now());
        true
    }

    async fn wake_one(&self, node: &str, gateways: &[String], handle: String, kind: Kind) {
        let Some(mesh) = self.mesh() else { return };
        // From here on, not from when a gateway took it: the app may be closed the
        // moment after a message was sent.
        if kind == Kind::Message {
            crate::node_lifecycle::owes(node, super::waiting::STAY_AWAKE);
        }
        if matches!(mesh.request_of_node(node, HANDLES_KIND, body(&Word::Awake { v: V }), AWAKE_WAIT).await, Ok(Status::Ok)) {
            crate::node_lifecycle::has_it(node);
            return;
        }
        let say = Say::Wake { v: V, target: node.to_owned(), handle, kind };
        // One is enough; those with a link first.
        let mut to: Vec<&String> = gateways.iter().collect();
        to.sort_by_key(|g| !mesh.knows_peer(g));
        for g in to {
            match self.say_to_gateway(g, &say).await {
                Ok(_) => return tracing::info!(?kind, "wake: a device sleeps; a gateway was asked to wake it"),
                Err(why) => tracing::info!(?kind, why = %why, "wake: a gateway did not take a wake; the next is asked"),
            }
        }
        // Nobody wakes it, so nobody comes for it.
        crate::node_lifecycle::has_it(node);
    }

    /// Tell `node` that what it had this device woken for is here.
    pub(super) async fn say_took(&self, node: &str) {
        let Some(mesh) = self.mesh() else { return };
        // A device before this version answers that it does not read: it sleeps
        // when its minute is over.
        let _ = mesh.request_of_node(node, HANDLES_KIND, body(&Word::Took { v: V }), ANSWER_WAIT).await;
    }
}

/// Edge's handler of [`HANDLES_KIND`].
pub(crate) struct WordHandler {
    pub(crate) rooms: RoomsHost,
}

#[async_trait::async_trait]
impl ciris_edge::mesh::node::RequestHandler for WordHandler {
    async fn handle(&self, req: ciris_edge::mesh::node::IncomingRequest) -> (Status, Vec<u8>) {
        (self.rooms.take_word(&req.sender_key_id, &req.payload).await, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notifications::{Span, Until};

    #[test]
    fn a_request_fits_what_edge_takes() {
        let list = vec![handle_entry(&[0xFF; 16], 0x1F); REGISTER_AT_ONCE];
        assert!(body(&Say::Handles { v: V, part: 7, last: false, list }).len() < 8 * 1024);
        let id = |n: usize| format!("group-{n:0>43}");
        let rooms = (0..TELL_AT_ONCE).map(|n| (id(n), b64(&[0xFF; 16]))).collect();
        let gateways = vec!["urn:ietf:params:oauth:ckt:sha-256:VdcBs49hDyipEnVWVs2PlxllzsIaTGXhfNIgEMVX6g0".to_owned(); 8];
        assert!(body(&Word::Handles { v: V, part: 1, theirs: Theirs { gateways, rooms, at_ms: now_ms() } }).len() < 8 * 1024);
    }

    #[test]
    fn the_quiet_times_are_told_beforehand() {
        // 2026-12-30 23:30 UTC, a Wednesday.
        let now = 1_798_673_400_000;
        let h = 3_600_000;
        let mut s = Settings::default();
        assert!(quiet_times(&s, now, 0).is_empty());
        s.dnd.schedule = vec![Span { days: vec![1, 2, 3, 4, 5, 6, 7], from: "22:00".into(), to: "07:00".into() }];
        let q = quiet_times(&s, now, 0);
        assert_eq!(q[0], (now - 3 * h / 2, Some(now + 15 * h / 2)), "the one that holds now");
        assert_eq!(q[1], (now + 45 * h / 2, Some(now + 63 * h / 2)));
        assert_eq!(q.len(), 15);
        assert_eq!(quiet_times(&s, now, -6 * 60)[0].0, now + 9 * h / 2, "17:30 at this device");
        s.dnd.schedule[0].days = vec![5];
        assert_eq!(quiet_times(&s, now, 0).len(), 2, "two Fridays in two weeks");
        s.dnd.now = Some(Until { until_ms: None });
        assert_eq!(quiet_times(&s, now, 0)[0], (now, None));
        s.dnd.now = Some(Until { until_ms: Some(now - 1) });
        assert_eq!(quiet_times(&s, now, 0).len(), 2, "that one is over");
    }
}
