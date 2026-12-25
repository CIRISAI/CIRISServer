//! **Which of several calls of one room stays** (CIRISServer#1129).
//!
//! Friends who agreed on a time press call in the same moment, and each device
//! opens a call of its own. Until 0.7.10 two rules decided who gives way: "the
//! lower id stays" for a ring, and "go where somebody is" for a busy. With two
//! devices they agree. With three or four one device went back and forth while
//! another sat alone, and it took up to 32 s until all were together (18 of 20
//! rounds; in two never).
//!
//! Now a call has a RANK that never changes and that every device reads the
//! same way, and a device only ever goes to a call of a better rank. So nobody
//! can move in circles, whatever the order and the delay of the messages.
//!
//! The rank is the call's id itself: its first four bytes are the time it was
//! opened, in spans of [`SPAN_S`] seconds, the rest is random. The lower id
//! stays: the older call, and of those opened together one that nobody chose.
//! Nothing new goes over the wire, and a device before 0.7.10, which knows only
//! "the lower id stays", decides the same.
//!
//! Only a call this device was LET INTO has a rank here. One it is still
//! waiting at may have been given up by everybody. It asks who is in it, and
//! goes elsewhere only when nobody is: being let in takes seconds, one after
//! the other, and a device that lost patience came back to the end of the line
//! (measured 2026-12-25: four who pressed at once took 10 to 19 s).
//!
//! A device hears of several calls one after the other and goes to each better
//! one at once. Listening first, to go only once, saves nothing (simulated: 0.4
//! or 0.8 s of it cost what the shorter way brought).

use std::time::Duration;

/// Calls opened within one span count as opened together.
pub(crate) const SPAN_S: u64 = 15;
/// A device that waits to be let into the better call asks this often who is in
/// it, and takes the other one it heard of when nobody has answered.
pub(crate) const LET_IN_WITHIN: Duration = Duration::from_secs(5);
/// It asks so many times: whoever answers for so long and lets nobody in, can't.
pub(crate) const LET_IN_ASKS: u32 = 6;
/// An id whose first bytes name a time further from now than this names none:
/// it was drawn by a device before 0.7.10.
const NEAR_SPANS: u64 = 2 * 86_400 / SPAN_S;

/// The id of a call opened at `now_ms`; `random` is 32 fresh bytes.
#[must_use]
pub(crate) fn call_id_at(now_ms: u64, random: [u8; 32]) -> [u8; 32] {
    let span = u32::try_from(now_ms / 1000 / SPAN_S).unwrap_or(u32::MAX);
    let mut id = random;
    id[..4].copy_from_slice(&span.to_be_bytes());
    id
}

/// Whether `id` names the time it was opened (a device from 0.7.10 on drew it).
fn dated(id: &[u8; 32], now_ms: u64) -> bool {
    let span = u64::from(u32::from_be_bytes([id[0], id[1], id[2], id[3]]));
    span.abs_diff(now_ms / 1000 / SPAN_S) <= NEAR_SPANS
}

/// How this device stands in its own call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Here {
    /// Not let in yet.
    Waiting,
    /// In it, and `alone`: nobody else is, as far as it can see.
    In { alone: bool },
}

/// What was heard of the other call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Heard {
    /// Its opener rings for it.
    Ring,
    /// A member answered "busy, I am in that one".
    Busy,
}

/// What this device does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Does {
    /// It stays, and says which call it is in.
    Stays,
    /// It goes to the other one.
    Goes,
    /// It waits for its own, the better one, for as long as somebody says that
    /// they are in it ([`LET_IN_WITHIN`]), and goes to the other when nobody does.
    GoesUnlessLetIn,
}

/// Whether a device in call `own` goes to call `other`, which a member of the
/// room is in.
#[must_use]
pub(crate) fn which(own: &[u8; 32], other: &[u8; 32], here: Here, heard: Heard, now_ms: u64) -> Does {
    if own == other {
        return Does::Stays;
    }
    match here {
        _ if other < own => Does::Goes,
        Here::Waiting => Does::GoesUnlessLetIn,
        // Somebody in a call of an older device's does not leave it for ours, and
        // said so. One that is alone goes there, as it always did.
        Here::In { alone: true } if heard == Heard::Busy && !dated(other, now_ms) => Does::Goes,
        Here::In { .. } => Does::Stays,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Reverse;
    use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

    const T0: u64 = 1_798_230_000_000;

    #[test]
    fn an_id_names_when_it_was_opened_and_the_older_one_is_lower() {
        let (a, b) = (call_id_at(T0, [0xFF; 32]), call_id_at(T0 + 15_000, [0; 32]));
        assert!(a < b, "opened a span earlier, whatever was drawn");
        assert_eq!(a[4..], [0xFF; 28], "28 bytes stay random");
        assert!(dated(&a, T0) && dated(&a, T0 + 86_400_000) && !dated(&[0x9A; 32], T0) && !dated(&[0; 32], T0));
    }

    #[test]
    fn who_goes_and_who_stays() {
        let (old, new) = (call_id_at(T0, [1; 32]), call_id_at(T0 + 60_000, [1; 32]));
        let (alone, company) = (Here::In { alone: true }, Here::In { alone: false });
        for heard in [Heard::Ring, Heard::Busy] {
            for here in [alone, company, Here::Waiting] {
                assert_eq!(which(&new, &old, here, heard, T0), Does::Goes, "the older one stays: {here:?} {heard:?}");
                assert_eq!(which(&old, &old, here, heard, T0), Does::Stays, "the same call is no other call");
            }
            assert_eq!(which(&old, &new, alone, heard, T0), Does::Stays);
            assert_eq!(which(&old, &new, company, heard, T0), Does::Stays);
            assert_eq!(which(&old, &new, Here::Waiting, heard, T0), Does::GoesUnlessLetIn, "nobody may be in it any more");
        }
        // A call opened by a device before 0.7.10.
        let theirs = [0x9A; 32];
        assert_eq!(which(&new, &theirs, alone, Heard::Ring, T0), Does::Stays, "its opener knows the same rule and comes");
        assert_eq!(which(&new, &theirs, alone, Heard::Busy, T0), Does::Goes, "it said that it won't");
        assert_eq!(which(&new, &theirs, company, Heard::Busy, T0), Does::Stays);
    }

    // ─── Many devices, any order and delay ──────────────────────────────────

    struct Draw(u64);
    impl Draw {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn between(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.next() % (hi - lo + 1)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Ev {
        Press(usize),
        Ring { from: usize, to: usize, call: [u8; 32] },
        RingAgain { by: usize, call: [u8; 32], n: u8 },
        Busy { from: usize, to: usize, live: [u8; 32] },
        Arrive { who: usize, call: [u8; 32] },
        Joined { from: usize, to: usize, call: [u8; 32] },
        LetIn { who: usize, call: [u8; 32] },
        Ask { from: usize, to: usize, call: [u8; 32] },
        Inside { to: usize, call: [u8; 32] },
        Doubt { who: usize, call: [u8; 32], asked: u32 },
    }

    #[derive(Clone, Default)]
    struct Device {
        call: Option<[u8; 32]>,
        let_in: bool,
        moves: usize,
        /// The other call, for when nobody is in the one it waits at.
        instead: Option<[u8; 32]>,
        /// Somebody said that they are in the call it waits at.
        inside: bool,
        /// Who this one heard is in, or on the way into, a call.
        seen: BTreeMap<[u8; 32], BTreeSet<usize>>,
    }

    struct World {
        now: u64,
        lag: u64,
        draw: Draw,
        dev: Vec<Device>,
        queue: BinaryHeap<Reverse<(u64, u64, Ev)>>,
        n: u64,
        words: usize,
        /// When each call lets the next one in: one after the other.
        door: BTreeMap<[u8; 32], u64>,
        /// How long letting one in takes, up to.
        slow: u64,
    }

    impl World {
        fn new(devices: usize, seed: u64, lag: u64, spread: u64, slow: u64) -> Self {
            let mut w = Self {
                now: 0,
                lag,
                draw: Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
                dev: vec![Device::default(); devices],
                queue: BinaryHeap::new(),
                n: 0,
                words: 0,
                door: BTreeMap::new(),
                slow,
            };
            for i in 0..devices {
                let at = w.draw.between(0, spread);
                w.at(at, Ev::Press(i));
            }
            w
        }
        fn at(&mut self, after: u64, e: Ev) {
            self.n += 1;
            self.queue.push(Reverse((self.now + after, self.n, e)));
        }
        fn say(&mut self, e: Ev) {
            self.words += 1;
            let d = self.draw.between(100, self.lag);
            self.at(d, e);
        }
        fn alone(&self, i: usize) -> bool {
            !self.dev.iter().enumerate().any(|(j, d)| j != i && d.let_in && d.call == self.dev[i].call)
        }
        fn here(&self, i: usize) -> Here {
            if self.dev[i].let_in { Here::In { alone: self.alone(i) } } else { Here::Waiting }
        }
        fn heard_of(&mut self, i: usize, from: usize, other: [u8; 32], heard: Heard) {
            let Some(own) = self.dev[i].call else { return };
            if own == other {
                return;
            }
            match which(&own, &other, self.here(i), heard, T0 + self.now) {
                Does::Stays => self.say(Ev::Busy { from: i, to: from, live: own }),
                Does::Goes => self.go(i, other),
                Does::GoesUnlessLetIn => {
                    let first = self.dev[i].instead.is_none();
                    self.dev[i].instead = Some(self.dev[i].instead.map_or(other, |o| o.min(other)));
                    if first {
                        self.step(Ev::Doubt { who: i, call: own, asked: 0 });
                    }
                }
            }
        }
        fn go(&mut self, i: usize, to: [u8; 32]) {
            let old = self.dev[i].call.take();
            // Whoever is in the call that is left, or on the way into it, hears
            // where this one went.
            for j in old.and_then(|c| self.dev[i].seen.get(&c).cloned()).unwrap_or_default() {
                self.say(Ev::Busy { from: i, to: j, live: to });
            }
            let d = &mut self.dev[i];
            (d.call, d.let_in, d.moves, d.instead, d.inside) = (Some(to), false, d.moves + 1, None, false);
            let t = self.draw.between(400, 2_000);
            self.at(t, Ev::Arrive { who: i, call: to });
            for j in (0..self.dev.len()).filter(|j| *j != i) {
                self.say(Ev::Joined { from: i, to: j, call: to });
            }
        }
        fn step(&mut self, e: Ev) {
            match e {
                Ev::Press(i) => {
                    let mut r = [0u8; 32];
                    r.iter_mut().for_each(|b| *b = self.draw.next() as u8);
                    let id = call_id_at(T0 + self.now, r);
                    (self.dev[i].call, self.dev[i].let_in) = (Some(id), true);
                    self.step(Ev::RingAgain { by: i, call: id, n: 0 });
                }
                Ev::RingAgain { by, call, n } => {
                    if self.dev[by].call == Some(call) && self.alone(by) && n < 5 {
                        for j in (0..self.dev.len()).filter(|j| *j != by) {
                            self.say(Ev::Ring { from: by, to: j, call });
                        }
                        self.at(9_000, Ev::RingAgain { by, call, n: n + 1 });
                    }
                }
                Ev::Ring { from, to, call } => self.heard_of(to, from, call, Heard::Ring),
                Ev::Busy { from, to, live } => self.heard_of(to, from, live, Heard::Busy),
                Ev::Arrive { who, call } => {
                    if self.dev[who].call == Some(call) && !self.dev[who].let_in {
                        if self.dev.iter().any(|d| d.let_in && d.call == Some(call)) {
                            let takes = self.draw.between(self.slow / 3, self.slow);
                            let at = self.door.get(&call).copied().unwrap_or(0).max(self.now) + takes;
                            self.door.insert(call, at);
                            self.at(at - self.now, Ev::LetIn { who, call });
                        } else {
                            self.at(500, Ev::Arrive { who, call });
                        }
                    }
                }
                Ev::Joined { from, to, call } => {
                    self.dev[to].seen.entry(call).or_default().insert(from);
                    // An answer to a call that was given up: the one that stays.
                    if let Some(own) = self.dev[to].call.filter(|c| *c != call && self.dev[to].let_in) {
                        self.say(Ev::Busy { from: to, to: from, live: own });
                    }
                }
                Ev::LetIn { who, call } => {
                    if self.dev[who].call == Some(call) && !self.dev[who].let_in {
                        if self.dev.iter().any(|d| d.let_in && d.call == Some(call)) {
                            self.dev[who].let_in = true;
                        } else {
                            self.at(500, Ev::Arrive { who, call });
                        }
                    }
                }
                Ev::Ask { from, to, call } => {
                    if self.dev[to].let_in && self.dev[to].call == Some(call) {
                        self.say(Ev::Inside { to: from, call });
                    }
                }
                Ev::Inside { to, call } => self.dev[to].inside |= self.dev[to].call == Some(call),
                Ev::Doubt { who, call, asked } => {
                    if self.dev[who].call != Some(call) || self.dev[who].let_in {
                        return;
                    }
                    if asked == LET_IN_ASKS || (asked > 0 && !self.dev[who].inside) {
                        if let Some(to) = self.dev[who].instead {
                            self.go(who, to);
                        }
                        return;
                    }
                    self.dev[who].inside = false;
                    for to in (0..self.dev.len()).filter(|j| *j != who) {
                        self.say(Ev::Ask { from: who, to, call });
                    }
                    self.at(LET_IN_WITHIN.as_millis() as u64, Ev::Doubt { who, call, asked: asked + 1 });
                }
            }
        }
        /// When all were in one call for good, ms.
        fn run(&mut self) -> Option<u64> {
            let mut since = None;
            while let Some(Reverse((at, _, e))) = self.queue.pop() {
                if at > 60_000 {
                    break;
                }
                self.now = at;
                self.step(e);
                let one = self.dev.iter().all(|d| d.let_in && d.call.is_some() && d.call == self.dev[0].call);
                since = if one { since.or(Some(at)) } else { None };
            }
            since
        }
    }

    /// 2 to 8 devices, 3,000 draws each: always one call at the end, soon, with
    /// few moves and few words. Letting one in takes up to 0.5 s on a fast
    /// machine and up to 3 s on a slow one, one after the other.
    #[test]
    fn any_number_of_calls_becomes_one() {
        for (devices, lag, spread, slow, within) in [
            (2, 2_000, 300, 500, 6_000),
            (3, 2_000, 300, 500, 8_000),
            (4, 2_000, 300, 500, 8_000),
            (4, 600, 300, 3_000, 13_000),
            (4, 6_000, 300, 500, 20_000),
            (4, 2_000, 14_000, 500, 22_000),
            (6, 2_000, 300, 500, 9_000),
            (8, 2_000, 300, 500, 10_000),
            (8, 600, 300, 3_000, 26_000),
        ] {
            let (mut all, mut moves, mut words) = (vec![], 0, 0);
            for seed in 1..=3_000 {
                let mut w = World::new(devices, seed, lag, spread, slow);
                let done = w.run();
                assert!(done.is_some(), "{devices} devices, lag {lag}, draw {seed}: never one call: {:?}", w.dev.iter().map(|d| d.call.map(|c| hex(&c))).collect::<Vec<_>>());
                all.push(done.unwrap_or(0));
                moves = moves.max(w.dev.iter().map(|d| d.moves).max().unwrap_or(0));
                words = words.max(w.words);
            }
            all.sort_unstable();
            let (middle, worst) = (all[all.len() / 2], all[all.len() - 1]);
            println!("{devices} devices, a word up to {lag} ms, pressed within {spread} ms, one let in in up to {slow} ms: one call after {middle} ms, {worst} at the latest; {moves} moves of one, {words} words");
            assert!(worst <= within && moves <= devices && words <= 20 * devices * devices, "{devices} devices: {worst} ms, {moves} moves, {words} words");
        }
    }

    fn hex(id: &[u8; 32]) -> String {
        id[..8].iter().map(|b| format!("{b:02x}")).collect()
    }
}
