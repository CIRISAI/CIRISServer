//! **When a contact that could not be reached is dialled again**
//! (CIRISServer#1152).
//!
//! A contact's node is dialled by the address in their code while no link to it
//! is held. It was tried once a minute for as long as the node ran: over 12,700
//! dials in four days at three contacts who were away, each up to 15 s.
//!
//! Now the first tries go once a minute as before, then the gaps double, up to
//! [`LONGEST`]. They begin anew when something has changed: this device's
//! network or its sleep ([`changed`]), a new code, a message or a call to that
//! contact. Whoever comes back dials for themselves at their start, so nobody
//! waits for the long gap of the other side.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::RoomsHost;

/// Tries at the usual minute before the gaps grow.
const AT_THE_USUAL_PACE: u32 = 5;
/// The longest gap between two tries.
const LONGEST: Duration = Duration::from_secs(1800);

/// Counts the times this device's own network changed.
static CHANGES: AtomicU64 = AtomicU64::new(0);

/// This device is on another network, is back on one, or was asleep: what could
/// not be reached before may be reached now.
pub(crate) fn changed() {
    CHANGES.fetch_add(1, Ordering::SeqCst);
}

/// The gap after `failed` tries in a row.
fn gap(failed: u32) -> Duration {
    let usual = crate::room_mail::CONTACT_REDIAL_EVERY;
    let doublings = (failed + 1).saturating_sub(AT_THE_USUAL_PACE).min(10);
    usual.saturating_mul(1 << doublings).min(LONGEST)
}

#[derive(Clone, Copy, Debug)]
struct Tries {
    failed: u32,
    last: Instant,
    since: Instant,
}

/// The contacts' nodes that could not be reached, and when each is due.
#[derive(Debug, Default)]
pub(crate) struct Redials {
    of: BTreeMap<String, Tries>,
    changes: u64,
}

impl Redials {
    /// Whether `node` is to be dialled in this round. A round begins every
    /// minute and a try counts from its end, so one that comes as much early as a
    /// dial takes is in time.
    fn due(&mut self, node: &str, now: Instant, changes: u64) -> bool {
        if self.changes != changes {
            self.changes = changes;
            for t in self.of.values_mut() {
                t.failed = 0;
            }
        }
        self.of.get(node).is_none_or(|t| {
            t.failed < AT_THE_USUAL_PACE || now.duration_since(t.last) + crate::room_mail::CONTACT_REDIAL_WAIT + Duration::from_secs(5) >= gap(t.failed)
        })
    }

    /// It was not reached. `Some(tries)` when the gaps begin to grow: one line
    /// for the log, and none per try.
    fn failed(&mut self, node: &str, now: Instant) -> Option<u32> {
        let t = self.of.entry(node.to_owned()).or_insert(Tries { failed: 0, last: now, since: now });
        t.failed = t.failed.saturating_add(1).min(1000);
        t.last = now;
        (t.failed == AT_THE_USUAL_PACE).then_some(t.failed)
    }

    /// There is a link to it. `Some(for how long there was none)` where the gaps
    /// had begun to grow.
    fn reached(&mut self, node: &str, now: Instant) -> Option<Duration> {
        self.of.remove(node).filter(|t| t.failed >= AT_THE_USUAL_PACE).map(|t| now.duration_since(t.since))
    }

    /// The person wants this node: whether it is to be dialled now, which it is
    /// where its gap has grown and the last try is a minute ago. It begins anew.
    fn wanted(&mut self, node: &str, now: Instant) -> bool {
        let Some(t) = self.of.get_mut(node) else { return false };
        let waits = t.failed >= AT_THE_USUAL_PACE && now.duration_since(t.last) >= gap(0);
        if waits {
            t.failed = 0;
        }
        waits
    }
}

impl RoomsHost {
    fn redials(&self) -> std::sync::MutexGuard<'_, Redials> {
        self.redials.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// **Dial every contact this node holds no link to**, by the code each
    /// was added by. A node dials nobody on its own after a restart, and an
    /// incoming message makes no one dial, so without this a restarted
    /// device is unreachable until someone invites it again. Run at boot and
    /// on a slow tick (the room mail loop); a contact that is not reached is
    /// tried less and less often ([`self`]). Answers how many were dialled
    /// and how many of those opened a link.
    pub async fn redial_contacts(&self, wait: Duration) -> (usize, usize) {
        let Ok(voices) = self.voices().await else {
            return (0, 0);
        };
        let nodes = voices.contact_code_nodes().await.unwrap_or_default();
        let changes = CHANGES.load(Ordering::SeqCst);
        let (mut tried, mut opened) = (0, 0);
        for node in nodes {
            let linked = self.mesh().is_some_and(|m| m.knows_peer(&node));
            if !linked && !self.redials().due(&node, Instant::now(), changes) {
                continue;
            }
            match self.dial_contact(&node, wait).await {
                Some(Ok(())) => {
                    tried += 1;
                    opened += 1;
                }
                Some(Err(_)) => {
                    tried += 1;
                    if let Some(tries) = self.redials().failed(&node, Instant::now()) {
                        tracing::info!(%node, tries, "contacts: not reached by its code; it is tried less often from now on, up to every half hour");
                    }
                    continue;
                }
                None => {}
            }
            if let Some(gone) = self.redials().reached(&node, Instant::now()) {
                tracing::info!(%node, after_secs = gone.as_secs(), "contacts: reached again");
            }
        }
        (tried, opened)
    }

    /// The person writes or calls in `room`: a contact in it who is tried only
    /// now and then is dialled at once, in the background.
    pub(crate) fn reach_now(&self, room: &str) {
        if self.redials().of.values().all(|t| t.failed < AT_THE_USUAL_PACE) {
            return;
        }
        let (host, room) = (self.clone(), room.to_owned());
        tokio::spawn(async move {
            for seat in crate::room_binding::nodes_in_room(&host.engine, &room).await {
                let now = host.redials().wanted(&seat.node, Instant::now());
                if now {
                    let _ = host.dial_contact(&seat.node, crate::room_mail::CONTACT_REDIAL_WAIT).await;
                }
            }
        });
    }

    /// A new code for `node`: what was tried before says nothing any more.
    pub(crate) fn dial_anew(&self, node: &str) {
        self.redials().of.remove(node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    /// The dials of a contact who stays away, one round a minute.
    fn dials(r: &mut Redials, from: Instant, minutes: u32) -> u32 {
        (0..minutes)
            .filter(|m| {
                let now = from + MIN * *m;
                let due = r.due("ben", now, 0);
                if due {
                    r.failed("ben", now);
                }
                due
            })
            .count() as u32
    }

    #[test]
    fn a_contact_who_stays_away_is_tried_less_and_less_often() {
        let (mut r, t) = (Redials::default(), Instant::now());
        assert_eq!(dials(&mut r, t, 5), 5, "the first tries go at the usual pace");
        let day = dials(&mut r, t + MIN * 5, 24 * 60);
        assert!((48..=60).contains(&day), "{day} dials in a day, 1440 before");
    }

    #[test]
    fn another_network_makes_everybody_due_again_and_the_gaps_grow_anew() {
        let (mut r, t) = (Redials::default(), Instant::now());
        dials(&mut r, t, 600);
        let later = t + MIN * 600;
        assert!(!r.due("ben", later, 0));
        assert!(r.due("ben", later, 1), "the network changed");
        r.failed("ben", later);
        assert!(r.due("ben", later + MIN, 1));
    }

    #[test]
    fn a_word_to_them_dials_at_once_but_not_with_every_word() {
        let (mut r, t) = (Redials::default(), Instant::now());
        assert!(!r.wanted("ben", t), "nobody was away");
        dials(&mut r, t, 600);
        let later = t + MIN * 601;
        assert!(r.wanted("ben", later));
        assert!(!r.wanted("ben", later), "the next word within the same try");
        assert!(r.due("ben", later, 0), "and the rounds go at the usual pace again");
    }

    #[test]
    fn it_is_said_once_when_they_are_gone_and_once_when_they_are_back() {
        let (mut r, t) = (Redials::default(), Instant::now());
        let said = (1..100).filter(|m| r.failed("ben", t + MIN * *m).is_some()).count();
        assert_eq!(said, 1);
        assert_eq!(r.reached("ben", t + MIN * 100), Some(MIN * 99));
        assert_eq!(r.reached("ben", t + MIN * 100), None);
        r.failed("ben", t);
        assert_eq!(r.reached("ben", t), None, "one miss is no news");
    }
}
