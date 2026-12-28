//! **A brake on guessing a password** (CIRISServer#1150).
//!
//! `POST /v1/auth/login` checked as many passwords as were sent: 60 wrong ones
//! in under a second. The sign-in is open to whoever reaches the node's
//! interface, which on a home server is the home network.
//!
//! After [`FREE`] wrong tries a wait begins and doubles with each further one,
//! up to a limit. It is counted twice, by the caller's address and by the name
//! that was tried, so that neither one address trying many names nor many
//! addresses trying one get by. The device's own caller has a count of its own
//! and is held to that alone: somebody on the network must not lock the owner
//! out of the device they sit at. It goes by who called, not by the address
//! `127.0.0.1`, which a caller on the home network can write into a forwarding
//! header. A sign-in that is right clears its counts.
//!
//! A try is counted where it is let through, in one step, and not when its
//! answer is known: a password takes a while to check, and a thousand sent at
//! once would all pass before the first was found wrong.
//!
//! Counted before the name is looked up, so a wait says nothing of whether an
//! account exists. In memory: a restart begins anew, which whoever can restart
//! the node may have.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Wrong tries that cost nothing: people mistype.
const FREE: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(2);
/// The longest wait for one address.
const ADDRESS_WAITS_AT_MOST: Duration = Duration::from_secs(900);
/// The longest wait for one name, and for the device's own caller: somebody else
/// (on the network, or another program on the device) holds up its owner for so
/// long at the most.
const NAME_WAITS_AT_MOST: Duration = Duration::from_secs(300);
/// Tries this long ago are forgotten.
const FORGOTTEN_AFTER: Duration = Duration::from_secs(3600);
/// The most counts kept; past it those with the fewest tries go, the oldest of
/// them first. A caller who makes up addresses and names to push the count of the
/// name they are after out of the book has to try each of them as often as that.
const KEPT: usize = 4096;
/// As much of a name as is told apart.
const NAME_CHARS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Of {
    /// Whoever sits at this device (`caller_address::is_own_device`).
    OwnDevice,
    Address(IpAddr),
    Name(String),
}

#[derive(Clone, Copy, Debug)]
struct Tries {
    wrong: u32,
    last: Instant,
}

impl Of {
    fn waits_at_most(&self) -> Duration {
        match self {
            Self::Address(_) => ADDRESS_WAITS_AT_MOST,
            Self::Name(_) | Self::OwnDevice => NAME_WAITS_AT_MOST,
        }
    }
}

/// The address a count goes by. One household or one machine is given a whole
/// IPv6 /64, so its callers can take a new address for every try.
fn network_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::from((u128::from(a) & !u128::from(u64::MAX)).to_be_bytes()),
        v4 => v4,
    }
}

/// How long the next try waits after `wrong` wrong ones.
fn wait_after(wrong: u32, at_most: Duration) -> Duration {
    match wrong.checked_sub(FREE) {
        None => Duration::ZERO,
        Some(over) => FIRST_WAIT.checked_mul(1u32.checked_shl(over).unwrap_or(u32::MAX)).unwrap_or(at_most).min(at_most),
    }
}

#[derive(Default)]
struct Book(HashMap<Of, Tries>);

impl Book {
    fn left(&self, of: &Of, now: Instant) -> Duration {
        let Some(t) = self.0.get(of).filter(|t| now.duration_since(t.last) < FORGOTTEN_AFTER) else { return Duration::ZERO };
        wait_after(t.wrong, of.waits_at_most()).saturating_sub(now.duration_since(t.last))
    }

    fn count(&mut self, of: Of, now: Instant) -> u32 {
        if self.0.len() >= KEPT && !self.0.contains_key(&of) {
            self.0.retain(|_, t| now.duration_since(t.last) < FORGOTTEN_AFTER);
        }
        if self.0.len() >= KEPT && !self.0.contains_key(&of) {
            if let Some(least) = self.0.iter().min_by_key(|(_, t)| (t.wrong, t.last)).map(|(k, _)| k.clone()) {
                self.0.remove(&least);
            }
        }
        let t = self.0.entry(of).or_insert(Tries { wrong: 0, last: now });
        if now.duration_since(t.last) >= FORGOTTEN_AFTER {
            t.wrong = 0;
        }
        t.wrong = t.wrong.saturating_add(1);
        t.last = now;
        t.wrong
    }
}

static BOOK: LazyLock<Mutex<Book>> = LazyLock::new(Mutex::default);

fn book() -> std::sync::MutexGuard<'static, Book> {
    BOOK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One caller trying one name, let through and counted.
#[derive(Debug)]
pub(crate) struct Try {
    counts: Vec<Of>,
    name: Of,
    tries: u32,
}

impl Try {
    /// Let it through and count it, or say how long it has to wait (it is not
    /// counted then). `own_device`: the call came straight from this device.
    pub(crate) fn begin(address: IpAddr, own_device: bool, name: &str) -> Result<Self, Duration> {
        Self::begin_at(&mut book(), Instant::now(), address, own_device, name)
    }

    fn begin_at(book: &mut Book, now: Instant, address: IpAddr, own_device: bool, name: &str) -> Result<Self, Duration> {
        let name = Of::Name(name.trim().chars().take(NAME_CHARS).collect::<String>().to_lowercase());
        let counts = if own_device { vec![Of::OwnDevice] } else { vec![Of::Address(network_of(address)), name.clone()] };
        match counts.iter().map(|of| book.left(of, now)).max().filter(|d| !d.is_zero()) {
            Some(wait) => Err(wait),
            None => {
                let tries = counts.iter().map(|of| book.count(of.clone(), now)).max().unwrap_or_default();
                Ok(Self { counts, name, tries })
            }
        }
    }

    /// It was wrong; it is counted already. One line in the log where the waiting
    /// begins, then at each doubling of the tries.
    pub(crate) fn was_wrong(&self) {
        if self.tries == FREE || (self.tries > FREE && self.tries.is_power_of_two()) {
            tracing::warn!(wrong = self.tries, "sign-in: many wrong passwords in a row; the next try has to wait");
        }
    }

    /// It was right: its counts are cleared, and the name's.
    pub(crate) fn was_right(&self) {
        self.was_right_at(&mut book());
    }

    fn was_right_at(&self, book: &mut Book) {
        for of in self.counts.iter().chain([&self.name]) {
            book.0.remove(of);
        }
    }

    /// The password was not looked at (the store did not answer): not a try.
    pub(crate) fn was_none(&self) {
        self.was_none_at(&mut book());
    }

    fn was_none_at(&self, book: &mut Book) {
        for of in &self.counts {
            if let Some(t) = book.0.get_mut(of) {
                t.wrong = t.wrong.saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 168, 1, n])
    }

    /// As many tries of one caller at one name as are let through at `now`.
    fn let_through(book: &mut Book, now: Instant, address: IpAddr, own: bool, name: &str, sent: u32) -> u32 {
        (0..sent).filter(|_| Try::begin_at(book, now, address, own, name).is_ok()).count() as u32
    }

    #[test]
    fn a_few_slips_cost_nothing_and_then_the_wait_doubles_up_to_a_limit() {
        let (mut book, mut now) = (Book::default(), Instant::now());
        assert_eq!(let_through(&mut book, now, ip(7), false, "Ada", FREE), FREE);
        let mut waits = Vec::new();
        for _ in 0..12 {
            let wait = Try::begin_at(&mut book, now, ip(7), false, "Ada").unwrap_err();
            waits.push(wait.as_secs());
            now += wait;
            Try::begin_at(&mut book, now, ip(7), false, "Ada").expect("the wait has an end");
        }
        assert_eq!(&waits[..5], [2, 4, 8, 16, 32]);
        assert_eq!(waits[11], ADDRESS_WAITS_AT_MOST.as_secs());
    }

    #[test]
    fn a_right_one_begins_anew_and_one_nobody_looked_at_is_none() {
        let (mut book, now) = (Book::default(), Instant::now());
        for _ in 0..FREE - 1 {
            Try::begin_at(&mut book, now, ip(7), false, "ada").unwrap();
        }
        Try::begin_at(&mut book, now, ip(7), false, "ada").unwrap().was_right_at(&mut book);
        assert_eq!(let_through(&mut book, now, ip(7), false, "ada", 50), FREE);
        let mut book = Book::default();
        for _ in 0..50 {
            Try::begin_at(&mut book, now, ip(7), false, "ada").unwrap().was_none_at(&mut book);
        }
    }

    /// Each is counted where it is let through: no answer is known yet.
    #[test]
    fn a_thousand_sent_at_once_are_five() {
        let (mut book, now) = (Book::default(), Instant::now());
        assert_eq!(let_through(&mut book, now, ip(7), false, "ada", 1000), FREE);
        assert_eq!(let_through(&mut book, now, ip(8), true, "ada", 1000), FREE);
    }

    #[test]
    fn many_addresses_at_one_name_and_one_address_at_many_names_both_wait() {
        let (mut book, now) = (Book::default(), Instant::now());
        let past = (0..99).filter(|n| Try::begin_at(&mut book, now, ip(*n), false, "ada").is_ok()).count();
        assert_eq!(past as u32, FREE);
        assert!(Try::begin_at(&mut book, now, ip(200), false, " ADA ").is_err(), "a new address got by");
        let mut book = Book::default();
        let past = (0..99).filter(|n| Try::begin_at(&mut book, now, ip(1), false, &format!("name{n}")).is_ok()).count();
        assert_eq!(past as u32, FREE);
        assert!(Try::begin_at(&mut book, now, ip(2), false, "another").is_ok(), "somebody else was held up");
    }

    #[test]
    fn a_new_ipv6_address_out_of_the_same_network_is_the_same_caller() {
        let (mut book, now) = (Book::default(), Instant::now());
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        let past = (0..99).filter(|n| Try::begin_at(&mut book, now, v6(&format!("2001:db8:1:2::{n:x}")), false, &format!("name{n}")).is_ok()).count();
        assert_eq!(past as u32, FREE);
        assert!(Try::begin_at(&mut book, now, v6("2001:db8:1:3::1"), false, "x").is_ok());
        assert_eq!(network_of(v6("::ffff:192.168.1.7")), ip(7));
    }

    /// Nor by somebody who writes the device's own address into a header.
    #[test]
    fn whoever_sits_at_the_device_is_not_locked_out_by_the_network() {
        let (mut book, now) = (Book::default(), Instant::now());
        let here = IpAddr::from([127, 0, 0, 1]);
        for n in 0..40 {
            let _ = Try::begin_at(&mut book, now, ip(n), false, "ada");
            let _ = Try::begin_at(&mut book, now, here, false, "ada");
        }
        assert_eq!(let_through(&mut book, now, here, true, "ada", 50), FREE, "the device's own caller has a count, too");
    }

    #[test]
    fn made_up_callers_do_not_push_a_name_out_of_the_book() {
        let (mut book, now) = (Book::default(), Instant::now());
        assert_eq!(let_through(&mut book, now, ip(1), false, "ada", 50), FREE);
        for n in 0..KEPT as u32 {
            let at = now + Duration::from_micros(u64::from(n));
            let _ = Try::begin_at(&mut book, at, IpAddr::from([10, 1, (n >> 8) as u8, n as u8]), false, &format!("n{n}"));
        }
        assert!(book.0.len() <= KEPT);
        assert!(Try::begin_at(&mut book, now + Duration::from_secs(1), ip(9), false, "ada").is_err(), "the count of the name was pushed out");
    }

    #[test]
    fn it_forgets_and_a_long_name_is_cut() {
        let (mut book, now) = (Book::default(), Instant::now());
        let _ = Try::begin_at(&mut book, now, ip(1), false, &"x".repeat(1_000_000));
        assert!(book.0.keys().all(|k| !matches!(k, Of::Name(n) if n.len() > NAME_CHARS)));
        let later = now + FORGOTTEN_AFTER * 2;
        assert_eq!(let_through(&mut book, now, ip(1), false, "ada", 50), FREE - 1);
        assert_eq!(let_through(&mut book, later, ip(1), false, "ada", 50), FREE);
    }
}
