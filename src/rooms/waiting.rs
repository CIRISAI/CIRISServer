//! **Woken by a message that is not here yet** (CIRISServer#1182).
//!
//! A message lies on the devices of the people in a chat and nowhere in between. So
//! a phone that was woken has to fetch it from one of them, and the one who wrote it
//! may close their app meanwhile.
//!
//! WHO WROTE stays awake: from the moment a device is found asleep until it says that
//! it has the message, at most [`STAY_AWAKE`]. The app asks for how long
//! ([`crate::node_lifecycle::stay_awake_for`]) before it puts the node to sleep.
//!
//! WHO WAS WOKEN: the app says so, the node dials everybody who may have the message,
//! and keeps that one is waiting until it is here. What is waiting is never guessed
//! from anything else: without the app's word nothing is shown.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::notify::{Came, News};
use super::{now_ms, RoomsHost};
use crate::own_facts::kept;

/// How long who wrote stays awake for a device that was woken.
pub(crate) const STAY_AWAKE: Duration = Duration::from_secs(60);
/// So long after the app came to the front a message counts as being fetched.
const FETCHING_MS: u64 = 45_000;
/// A message that came so long before the push did is the one it was about: the push
/// service takes its time.
const CAME_BEFORE_MS: u64 = 2 * 60_000;
/// Nothing is said to be waiting for longer.
const KEPT_MS: u64 = 7 * 24 * 3_600_000;
/// The key of what is waiting in a chat that the wake did not name.
const SOME_CHAT: &str = "?";

/// A message a push spoke of and that is not here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Waits {
    /// When the push came.
    pub(crate) since_ms: u64,
    pub(crate) person: Option<String>,
    /// When it was asked for.
    asked_ms: u64,
}

/// What came in since this node runs, by room: when it came, and who wrote it.
#[derive(Default)]
pub(crate) struct Arrived(Mutex<BTreeMap<String, (u64, String)>>);

impl Arrived {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, (u64, String)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether what came into `room` is what the entry `key` waits for.
fn is_it(key: &str, room: &str) -> bool {
    key == SOME_CHAT || key == room
}

/// The word for the app.
fn state(asked_ms: u64, back_ms: u64, now: u64) -> &'static str {
    if now < asked_ms.max(back_ms).saturating_add(FETCHING_MS) { "fetching" } else { "not_reachable" }
}

impl RoomsHost {
    /// The app was woken for a message at `since_ms`, by `handle` where the push
    /// said one: it names the handle by its hash, as the app's own list does.
    pub(crate) async fn woken(&self, person: &str, handle: Option<&str>, since_ms: u64) {
        let now = now_ms();
        let since_ms = since_ms.min(now).max(now.saturating_sub(KEPT_MS));
        let mut of = None;
        if let Some(h) = handle {
            if let Ok(s) = self.notify_settings(person).await {
                of = self.my_handles(person, &s).await.unwrap_or_default().into_iter().find(|m| m.hash() == h);
            }
        }
        if of.as_ref().is_some_and(|m| m.is_of_an_own_device()) {
            return;
        }
        let key = of.as_ref().map_or(SOME_CHAT, |m| m.room.as_str()).to_owned();
        // It may have come before the app said so.
        let here: Vec<(String, String)> = self.arrived.lock().iter()
            .filter(|(room, (at, _))| is_it(&key, room) && *at >= since_ms.saturating_sub(CAME_BEFORE_MS))
            .map(|(room, (_, author))| (room.clone(), author.clone()))
            .collect();
        tracing::info!(chat_known = key != SOME_CHAT, here = !here.is_empty(), "wake: the app was woken for a message");
        if here.is_empty() {
            kept::here().put(kept::WAITING, &key, &Waits { since_ms, person: of.map(|m| m.person), asked_ms: now });
            self.tell_waiting();
        }
        for (room, author) in here {
            self.say_it_is_here(room, author);
        }
        self.fetch_now();
    }

    /// Dial everybody who may have it. Comes back at once.
    fn fetch_now(&self) {
        // Whoever was not reached for a while is tried again now.
        super::redial::changed();
        let host = self.clone();
        crate::workload::spawn_carried(async move {
            let _ = host.want_needed_peers("woken").await;
            let _ = host.redial_contacts(crate::room_mail::CONTACT_REDIAL_WAIT).await;
        });
    }

    /// What is waiting, for the app.
    pub(crate) async fn waiting(&self) -> Vec<serde_json::Value> {
        let (now, back) = (now_ms(), crate::node_lifecycle::back_since_ms());
        let mut out = Vec::new();
        for (key, w) in kept::here().all::<Waits>(kept::WAITING) {
            if w.since_ms.saturating_add(KEPT_MS) < now {
                kept::here().delete(kept::WAITING, &key);
                continue;
            }
            let room = if key == SOME_CHAT { None } else { Some(self.shown_as(&key).await) };
            out.push(serde_json::json!({ "room": room, "person": w.person, "since_ms": w.since_ms, "state": state(w.asked_ms, back, now) }));
        }
        if !out.is_empty() {
            // Somebody looks at it: see whether it came, and not at the idle loop's turn.
            crate::room_mail::wake();
        }
        out
    }

    /// The person wants to hear no more of it.
    pub(crate) fn forget_waiting(&self) {
        for (key, _) in kept::here().all::<Waits>(kept::WAITING) {
            kept::here().delete(kept::WAITING, &key);
        }
        self.tell_waiting();
    }

    /// Messages were taken in: what waited for them waits no more, and who wrote
    /// them may sleep.
    pub(super) async fn no_longer_waiting(&self, came: &[Came]) {
        for c in came {
            let own = match self.voices().await {
                Ok(v) => match v.get(&c.room).await {
                    Ok(Some(v)) => v.iss().await.ok(),
                    _ => None,
                },
                Err(_) => None,
            };
            if own.as_ref() == Some(&c.author) {
                continue;
            }
            self.arrived.lock().insert(c.room.clone(), (now_ms(), c.author.clone()));
            let mut was = false;
            for (key, _) in kept::here().all::<Waits>(kept::WAITING).into_iter().filter(|(k, _)| is_it(k, &c.room)) {
                kept::here().delete(kept::WAITING, &key);
                was = true;
            }
            if was {
                tracing::info!("wake: what the app was woken for is here");
                self.tell_waiting();
                self.say_it_is_here(c.room.clone(), c.author.clone());
            }
        }
    }

    /// Tell the devices of who wrote it, so that they need not stay awake.
    fn say_it_is_here(&self, room: String, author: String) {
        let host = self.clone();
        crate::workload::spawn_carried(async move {
            let by = BTreeSet::from([author]);
            for at in crate::room_binding::nodes_in_room_by(&host.engine, &room, &by).await {
                host.say_took(&at.node).await;
            }
        });
    }

    fn tell_waiting(&self) {
        self.tell(News::Waiting);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wake_that_names_no_chat_is_answered_by_any_and_one_that_does_only_by_its_own() {
        assert!(is_it(SOME_CHAT, "a"));
        assert!(is_it("a", "a"));
        assert!(!is_it("a", "b"));
    }

    #[test]
    fn it_is_being_fetched_for_a_while_after_the_app_opens_and_then_not_reachable() {
        assert_eq!(state(1_000, 0, 2_000), "fetching");
        assert_eq!(state(1_000, 0, 1_000 + FETCHING_MS), "not_reachable");
        // Opened again: tried again.
        assert_eq!(state(1_000, 100_000, 101_000), "fetching");
    }
}
