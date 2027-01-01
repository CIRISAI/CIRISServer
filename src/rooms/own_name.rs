//! **A key of this device's own, where the person's first device is away**
//! (CIRISServer#1178).
//!
//! In a private room one device of a person makes the key they write under, the one
//! they began with there, and gives it to the others. That saves keys and is no rule:
//! each live key of a member may make one under its own name (CC 3.3.2). When
//! somebody leaves, the keys close, and until 0.7.13 a phone could write nothing until
//! the computer had been on again.
//!
//! So a further device waits for the first a little and then makes its own, under its
//! OWN name: no number is given twice. It writes under the first one's again as soon
//! as that is here. The first is waited for longer while it is linked: a member whose
//! Persist is older than 63.9.0 cannot read what is written under a device's own name.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use ciris_edge::rooms::keys::RoomId;

use super::{identity_ref, RoomView, RoomsHost, Writer};

/// So long a device waits for the first one that has no link to it.
const AWAY: Duration = Duration::from_secs(3);
/// And for one that has.
const LINKED: Duration = Duration::from_secs(45);
/// A wait this long ago was for another key.
const FORGOTTEN: Duration = Duration::from_secs(600);
/// A message waits this long, in which a device that is away is given up.
pub(super) const A_MESSAGE_WAITS: Duration = Duration::from_secs(6);

/// Whether the wait is over.
fn given_up(waited: Duration, linked: bool) -> bool {
    waited >= if linked { LINKED } else { AWAY }
}

impl RoomsHost {
    /// The name this device writes under now: [`Self::mints_as`], and its own while it
    /// holds an open key under that and none under the other.
    pub(super) async fn writes_as(&self, group: &str, w: &Writer) -> String {
        let (name, own) = (self.mints_as(group, w).await, identity_ref(&w.pen.kid));
        if name == own {
            return name;
        }
        let rid = RoomId(group.to_owned());
        let Ok(g) = self.keys().await else { return name };
        if g.k().ensure_loaded(&rid).await.is_err() || g.k().current_key(&rid, &name).is_some() || g.k().current_key(&rid, &own).is_none() {
            return name;
        }
        own
    }

    /// Whether this device makes a key of its own now, `first` being the key of the
    /// person's first device in the room. Counts from when it was first asked.
    pub(super) async fn first_device_given_up(&self, room: &RoomView, first: &str) -> bool {
        let voices = BTreeSet::from([first.to_owned()]);
        let at = crate::room_binding::nodes_in_room_by(&self.engine, &room.group, &voices).await;
        let linked = self.linked_nodes();
        let linked = at.iter().any(|a| a.key == first && linked.contains(&a.node));
        let mut since = self.first_waited_for.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        since.retain(|_, t: &mut Instant| t.elapsed() < FORGOTTEN);
        let waited = since.entry(room.group.clone()).or_insert_with(Instant::now).elapsed();
        let over = given_up(waited, linked);
        if over {
            since.remove(&room.group);
            tracing::info!(room = %room.group, linked, waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                "rooms: the person's first device gave no key; this one makes its own");
        }
        over
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_that_is_away_is_given_up_within_one_message_and_a_linked_one_is_not() {
        assert!(!given_up(Duration::ZERO, false) && given_up(AWAY, false));
        assert!(AWAY < A_MESSAGE_WAITS && !given_up(A_MESSAGE_WAITS, true) && given_up(LINKED, true));
    }
}
