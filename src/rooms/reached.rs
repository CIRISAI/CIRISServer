//! Who has every room key already (CIRISServer#1121).
//!
//! After each row that came, this device asked Persist for every room and every key
//! it holds there who still needs it. That reads every grant there is, and a row of
//! the room makes Persist read them again: 1.4 s in a room of eight, on each node, for
//! each of the several rows that seat one person. But who still needs a key depends on
//! who is in the room and on which keys this device holds, and both are quick to read.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ciris_persist::ask::seats::WrapTo;

/// How long a whole look stands while nothing it rests on changes. Short: a grant that
/// was written and does not count after all is written again after this long.
const STANDS: Duration = super::strangers::LATER;

/// What a look at a room's keys rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct State {
    /// This device's key in the room.
    own: String,
    /// The keys held here, by who made them and their number.
    held: Vec<(String, u64)>,
    /// Every key of everybody in the room, with the heads that seat it.
    wrap: Vec<WrapTo>,
}

impl State {
    pub(super) fn new(own: String, mut held: Vec<(String, u64)>, wrap: Vec<WrapTo>) -> Self {
        held.sort_unstable();
        Self { own, held, wrap }
    }

    /// Whether this device can have nobody to give a key to. One that somebody else
    /// made goes from here to further devices of this person only, and there are none
    /// (`grantable_all`; CC 4.4.3.16).
    pub(super) fn gives_nobody(&self, voice: &str) -> bool {
        self.held.iter().all(|(minter, _)| minter != voice && *minter != self.own)
            && !self.wrap.iter().any(|w| w.voice == voice && w.key != self.own)
    }
}

/// The rooms in which the last whole look found nobody without a key, each with what
/// it rested on and when it began.
#[derive(Default)]
pub(super) struct Reached(Mutex<HashMap<String, (State, Instant)>>);

impl Reached {
    /// Whether the last look at `room` still says that nobody needs a key.
    pub(super) fn stands(&self, room: &str, state: &State, now: Instant) -> bool {
        let g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        g.get(room).is_some_and(|(s, at)| s == state && now.duration_since(*at) < STANDS)
    }

    /// A whole look at `room` began at `at`; `done`: it found nobody without a key.
    pub(super) fn looked(&self, room: &str, state: State, done: bool, at: Instant) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if done {
            g.insert(room.to_owned(), (state, at));
        } else {
            g.remove(room);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seat(voice: &str, key: &str) -> WrapTo {
        WrapTo { voice: voice.to_owned(), key: key.to_owned(), roster_heads: Vec::new() }
    }

    fn state(own: &str, held: &[(&str, u64)], wrap: &[(&str, &str)]) -> State {
        State::new(
            own.to_owned(),
            held.iter().map(|(m, e)| ((*m).to_owned(), *e)).collect(),
            wrap.iter().map(|(v, k)| seat(v, k)).collect(),
        )
    }

    #[test]
    fn a_key_somebody_else_made_goes_to_further_devices_of_this_person_only() {
        let room = [("anna", "anna"), ("ben", "ben"), ("cleo", "cleo")];
        assert!(state("ben", &[("anna", 1)], &room).gives_nobody("ben"));
        // Ben's own key goes to everybody, under either of his names.
        assert!(!state("ben", &[("anna", 1), ("ben", 1)], &room).gives_nobody("ben"));
        assert!(!state("ben-2", &[("ben-2", 1)], &[("ben", "ben-2")]).gives_nobody("ben"));
        // And so does Anna's to his second device.
        let two = [("anna", "anna"), ("ben", "ben"), ("ben", "ben-2")];
        assert!(!state("ben", &[("anna", 1)], &two).gives_nobody("ben"));
        assert!(!state("ben-2", &[("anna", 1)], &two).gives_nobody("ben"));
        assert!(state("anna", &[("ben", 1)], &two).gives_nobody("anna"));
    }

    #[test]
    fn a_look_stands_until_somebody_or_a_key_comes_or_goes_and_not_for_long() {
        let (r, t) = (Reached::default(), Instant::now());
        let two = state("anna", &[("anna", 1)], &[("anna", "anna"), ("ben", "ben")]);
        assert!(!r.stands("room", &two, t), "nobody looked yet");
        r.looked("room", two.clone(), true, t);
        assert!(r.stands("room", &two, t + STANDS / 2) && !r.stands("other", &two, t));
        assert!(!r.stands("room", &two, t + STANDS), "it stood for too long");
        for other in [
            state("anna", &[("anna", 1)], &[("anna", "anna"), ("ben", "ben"), ("cleo", "cleo")]),
            state("anna", &[("anna", 1)], &[("anna", "anna")]),
            state("anna", &[("anna", 1), ("anna", 2)], &[("anna", "anna"), ("ben", "ben")]),
            state("anna-2", &[("anna", 1)], &[("anna", "anna"), ("ben", "ben")]),
        ] {
            assert!(!r.stands("room", &other, t), "{other:?}");
        }
        // One that gave somebody a key, or could not tell, is followed by another.
        r.looked("room", two.clone(), false, t);
        assert!(!r.stands("room", &two, t));
    }
}
