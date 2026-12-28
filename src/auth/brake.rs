//! **A brake on guessing a password** (CIRISServer#1150).
//!
//! `POST /v1/auth/login` checked as many passwords as were sent: 60 wrong ones
//! in under a second. The sign-in is open to whoever reaches the node's
//! interface, which on a home server is the home network.
//!
//! After [`FREE`] wrong tries a wait begins and doubles with each further one,
//! up to a limit. It is counted twice, by the caller's address and by the name
//! that was tried, so that neither one address trying many names nor many
//! addresses trying one get by. The device's own caller is held to its own
//! count alone: somebody on the network must not lock the owner out of the
//! device they sit at. A sign-in that is right clears both.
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
/// The longest wait for one name: whoever tries it from elsewhere holds up its
/// owner on the network for so long at the most.
const NAME_WAITS_AT_MOST: Duration = Duration::from_secs(300);
/// Tries this long ago are forgotten.
const FORGOTTEN_AFTER: Duration = Duration::from_secs(3600);
/// The most counts kept; past it the oldest go.
const KEPT: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Of {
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
            Self::Name(_) => NAME_WAITS_AT_MOST,
        }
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

    fn wrong(&mut self, of: Of, now: Instant) -> u32 {
        self.0.retain(|_, t| now.duration_since(t.last) < FORGOTTEN_AFTER);
        if self.0.len() >= KEPT && !self.0.contains_key(&of) {
            if let Some(oldest) = self.0.iter().min_by_key(|(_, t)| t.last).map(|(k, _)| k.clone()) {
                self.0.remove(&oldest);
            }
        }
        let t = self.0.entry(of).or_insert(Tries { wrong: 0, last: now });
        t.wrong = t.wrong.saturating_add(1);
        t.last = now;
        t.wrong
    }
}

static BOOK: LazyLock<Mutex<Book>> = LazyLock::new(Mutex::default);

/// One caller trying one name.
pub(crate) struct Try {
    counts: Vec<Of>,
    address: IpAddr,
    name: String,
}

impl Try {
    /// `own_device`: the call came straight from this device
    /// (`caller_address::is_own_device`).
    pub(crate) fn of(address: IpAddr, own_device: bool, name: &str) -> Self {
        let name = name.trim().to_lowercase();
        let mut counts = vec![Of::Address(address)];
        if !own_device {
            counts.push(Of::Name(name.clone()));
        }
        Self { counts, address, name }
    }

    /// How long this try has to wait, if it does.
    pub(crate) fn must_wait(&self) -> Option<Duration> {
        self.must_wait_at(&BOOK.lock().unwrap_or_else(std::sync::PoisonError::into_inner), Instant::now())
    }

    fn must_wait_at(&self, book: &Book, now: Instant) -> Option<Duration> {
        self.counts.iter().map(|of| book.left(of, now)).max().filter(|d| !d.is_zero())
    }

    /// It was wrong.
    pub(crate) fn was_wrong(&self) {
        let most = self.was_wrong_at(&mut BOOK.lock().unwrap_or_else(std::sync::PoisonError::into_inner), Instant::now());
        // One line where the waiting begins, then at each doubling of the tries.
        if most == FREE || (most > FREE && most.is_power_of_two()) {
            tracing::warn!(wrong = most, "sign-in: many wrong passwords in a row; the next try has to wait");
        }
    }

    fn was_wrong_at(&self, book: &mut Book, now: Instant) -> u32 {
        self.counts.iter().map(|of| book.wrong(of.clone(), now)).max().unwrap_or_default()
    }

    /// It was right: both counts are cleared.
    pub(crate) fn was_right(&self) {
        self.was_right_at(&mut BOOK.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    }

    fn was_right_at(&self, book: &mut Book) {
        book.0.remove(&Of::Address(self.address));
        book.0.remove(&Of::Name(self.name.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 168, 1, n])
    }

    #[test]
    fn a_few_slips_cost_nothing_and_then_the_wait_doubles_up_to_a_limit() {
        let (mut book, now) = (Book::default(), Instant::now());
        let t = Try::of(ip(7), false, "Ada");
        for _ in 0..FREE - 1 {
            t.was_wrong_at(&mut book, now);
            assert_eq!(t.must_wait_at(&book, now), None);
        }
        let waits: Vec<u64> = (0..12).map(|_| { t.was_wrong_at(&mut book, now); t.must_wait_at(&book, now).unwrap().as_secs() }).collect();
        assert_eq!(&waits[..5], [2, 4, 8, 16, 32]);
        assert_eq!(waits[11], ADDRESS_WAITS_AT_MOST.as_secs());
        assert_eq!(t.must_wait_at(&book, now + ADDRESS_WAITS_AT_MOST), None, "the wait has an end");
        t.was_right_at(&mut book);
        assert_eq!(t.must_wait_at(&book, now), None);
    }

    #[test]
    fn many_addresses_at_one_name_and_one_address_at_many_names_both_wait() {
        let (mut book, now) = (Book::default(), Instant::now());
        for n in 0..9 {
            Try::of(ip(n), false, "ada").was_wrong_at(&mut book, now);
        }
        assert!(Try::of(ip(200), false, " ADA ").must_wait_at(&book, now).is_some(), "a new address got by");
        let mut book = Book::default();
        for n in 0..9 {
            Try::of(ip(1), false, &format!("name{n}")).was_wrong_at(&mut book, now);
        }
        assert!(Try::of(ip(1), false, "another").must_wait_at(&book, now).is_some(), "a new name got by");
        assert_eq!(Try::of(ip(2), false, "another").must_wait_at(&book, now), None, "somebody else was held up");
    }

    #[test]
    fn whoever_sits_at_the_device_is_not_locked_out_by_the_network() {
        let (mut book, now) = (Book::default(), Instant::now());
        for n in 0..40 {
            Try::of(ip(n), false, "ada").was_wrong_at(&mut book, now);
        }
        let owner = Try::of(IpAddr::from([127, 0, 0, 1]), true, "ada");
        assert_eq!(owner.must_wait_at(&book, now), None);
        for _ in 0..FREE {
            owner.was_wrong_at(&mut book, now);
        }
        assert!(owner.must_wait_at(&book, now).is_some(), "the device's own caller has a count, too");
    }

    #[test]
    fn the_book_does_not_grow_without_end_and_forgets() {
        let (mut book, now) = (Book::default(), Instant::now());
        for n in 0..(KEPT as u32 + 50) {
            book.wrong(Of::Name(n.to_string()), now + Duration::from_millis(u64::from(n)));
        }
        assert!(book.0.len() <= KEPT);
        book.wrong(Of::Name("late".into()), now + FORGOTTEN_AFTER * 2);
        assert_eq!(book.0.len(), 1);
    }
}
