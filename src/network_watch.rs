//! **The node notices that its network changed** (asked for by Edge, 12-16).
//!
//! Edge waits longer after each failed attempt to reach a peer, up to an hour.
//! What failed on one network may work on the next, so the wait ends when the
//! host says the network changed (`MeshHandle::resume`, which on a running
//! mesh announces and dials again every peer without a link). Before this, only
//! a phone app coming to the foreground said so: a laptop that changed Wi-Fi or
//! woke from sleep waited the hour out.
//!
//! The server finds out by itself, the same way on every platform: it asks the
//! operating system which of its addresses traffic to the internet would leave
//! from ([`Way::now`]; nothing is sent). That address changes between Wi-Fi and
//! mobile data, between two Wi-Fi networks, with a VPN, and is gone while there
//! is no network. A sleep is seen as time that passed on the wall clock only.
//!
//! What it cannot see: two networks that give the same address, and a router
//! that loses the internet while the Wi-Fi stays up. Edge's own retries cover
//! those.
//!
//! Not run on a canonical: its address is fixed, and a redial of every peer is
//! work it should not do because a clock was set.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime};

use ciris_edge::mesh::MeshHandle;

/// Between two looks.
const EVERY: Duration = Duration::from_secs(5);
/// Time that passed only on the wall clock before it is taken for a sleep.
const SLEPT_AFTER: Duration = Duration::from_secs(30);

/// Edge is told a second time this long after the first. Its links over the old
/// network still count as alive at first (the TCP connection about 24 s, the
/// link on it about 65 s), and `resume` dials only peers without a link.
///
/// UNTIL edge has `MeshHandle::network_changed()` (announced 12-16), which
/// tests every link at once: then call that here, and drop the second telling.
const AGAIN_AFTER: Duration = Duration::from_secs(70);

/// Why edge is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Traffic leaves from another address.
    Moved,
    /// There was no network, and there is one again.
    Back,
    /// The machine slept.
    Slept,
    /// The second telling ([`AGAIN_AFTER`]).
    Again,
}

impl Why {
    fn as_str(self) -> &'static str {
        match self {
            Self::Moved => "another network",
            Self::Back => "the network is back",
            Self::Slept => "the machine slept",
            Self::Again => "again, now that links over the old network count as dead",
        }
    }
}

/// Where this machine's traffic to the internet leaves from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Way {
    v4: Option<Ipv4Addr>,
    /// The network half only: the other half is changed daily by many systems
    /// on one and the same network.
    v6: Option<[u16; 4]>,
}

impl Way {
    /// Ask the operating system. `connect` on a UDP socket picks the route and
    /// the address and sends nothing; the targets are documentation addresses
    /// (RFC 5737, RFC 3849) that nobody has.
    fn now() -> Self {
        let from = |bind: &str, to: &str| -> Option<IpAddr> {
            let (bind, to): (SocketAddr, SocketAddr) = (bind.parse().ok()?, to.parse().ok()?);
            let s = UdpSocket::bind(bind).ok()?;
            s.connect(to).ok()?;
            let ip = s.local_addr().ok()?.ip();
            (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
        };
        Self {
            v4: from("0.0.0.0:0", "192.0.2.1:9").and_then(|ip| match ip {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            }),
            v6: from("[::]:0", "[2001:db8::1]:9").and_then(|ip| match ip {
                IpAddr::V6(a) => {
                    let s = a.segments();
                    Some([s[0], s[1], s[2], s[3]])
                }
                IpAddr::V4(_) => None,
            }),
        }
    }

    fn any(self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }
}

/// [`AGAIN_AFTER`] in looks.
#[allow(clippy::cast_possible_truncation)]
const AGAIN_LOOKS: u32 = (AGAIN_AFTER.as_secs() / EVERY.as_secs()) as u32;

/// What was seen, and what edge was told last.
struct Watch {
    /// The way edge knows about.
    told: Way,
    /// The way at the last look.
    seen: Way,
    /// There was no network since edge was told.
    lost: bool,
    /// The machine slept since edge was told.
    slept: bool,
    /// Looks left until edge is told a second time.
    again_in: Option<u32>,
}

impl Watch {
    fn new(way: Way) -> Self {
        Self {
            told: way,
            seen: way,
            lost: !way.any(),
            slept: false,
            again_in: None,
        }
    }

    /// One look. `Some` when edge is to be told now: something changed, there
    /// is a network, and it looked the same twice (an address is often given
    /// in steps, and each telling redials).
    fn look(&mut self, way: Way, slept: bool) -> Option<Why> {
        let settled = way == self.seen;
        self.seen = way;
        self.slept |= slept;
        self.lost |= !way.any();
        if !settled || !way.any() {
            return None;
        }
        let why = if way != self.told {
            Why::Moved
        } else if self.lost {
            Why::Back
        } else if self.slept {
            Why::Slept
        } else {
            // Counted in looks, so it does not run while the node is paused.
            return match self.again_in {
                Some(0 | 1) => {
                    self.again_in = None;
                    Some(Why::Again)
                }
                Some(n) => {
                    self.again_in = Some(n - 1);
                    None
                }
                None => None,
            };
        };
        *self = Self::new(way);
        self.again_in = Some(AGAIN_LOOKS);
        Some(why)
    }
}

/// Did the machine sleep between two looks? `wall` and `running` are the time
/// that passed on the wall clock and on the monotonic one. The monotonic clock
/// stands still in a sleep on Linux, Android, macOS and iOS; on Windows it runs
/// on, so there a look that came far too late is taken for one.
fn slept(wall: Duration, running: Duration) -> bool {
    let hidden = if cfg!(windows) {
        wall.saturating_sub(EVERY)
    } else {
        wall.saturating_sub(running)
    };
    hidden > SLEPT_AFTER
}

/// Watch until the mesh is gone.
pub fn spawn(cell: std::sync::Weak<tokio::sync::RwLock<Option<MeshHandle>>>) {
    crate::workload::spawn_loop("network_watch", async move {
        let mut watch = Watch::new(Way::now());
        let mut at = (SystemTime::now(), Instant::now());
        loop {
            tokio::time::sleep(EVERY).await;
            if crate::node_lifecycle::phase() == crate::node_lifecycle::Phase::Background {
                // Coming to the foreground tells edge by itself.
                crate::node_lifecycle::foreground().await;
                crate::rooms::redial::changed();
                watch = Watch::new(Way::now());
                at = (SystemTime::now(), Instant::now());
                continue;
            }
            let now = (SystemTime::now(), Instant::now());
            let away = slept(now.0.duration_since(at.0).unwrap_or_default(), now.1 - at.1);
            at = now;
            let Some(why) = watch.look(Way::now(), away) else {
                continue;
            };
            // A background that starts now waits for this pass to end before it
            // closes the transport; one that has started is left alone, because
            // a resume would open the transport again.
            let _pass = crate::node_lifecycle::PassGuard::begin();
            if crate::node_lifecycle::phase() == crate::node_lifecycle::Phase::Background {
                continue;
            }
            let Some(cell) = cell.upgrade() else { break };
            let g = cell.read().await;
            let Some(h) = g.as_ref() else { break };
            h.resume().await;
            crate::rooms::redial::changed();
            // The addresses themselves are not logged.
            tracing::info!(
                why = why.as_str(),
                "network changed: edge announces and dials again every peer without a link"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(a: [u8; 4]) -> Way {
        Way {
            v4: Some(a.into()),
            v6: None,
        }
    }
    const HOME: [u8; 4] = [192, 168, 1, 20];
    const PHONE: [u8; 4] = [10, 60, 3, 7];

    #[test]
    fn nothing_is_told_while_nothing_changes() {
        let mut w = Watch::new(way(HOME));
        for _ in 0..5 {
            assert_eq!(w.look(way(HOME), false), None);
        }
    }

    #[test]
    fn another_network_is_told_once_and_only_when_it_settled() {
        let mut w = Watch::new(way(HOME));
        assert_eq!(w.look(way(PHONE), false), None, "seen once");
        assert_eq!(w.look(way(PHONE), false), Some(Why::Moved));
        assert_eq!(w.look(way(PHONE), false), None, "told already");
        w.again_in = None;
        // Wi-Fi that comes and goes: each address is seen once, none is told.
        for _ in 0..3 {
            assert_eq!(w.look(way(HOME), false), None);
            assert_eq!(w.look(way(PHONE), false), None);
        }
        // Back on the one edge knows: nothing to tell.
        assert_eq!(w.look(way(PHONE), false), None);
    }

    #[test]
    fn edge_is_told_a_second_time_once_the_old_links_count_as_dead() {
        let mut w = Watch::new(way(HOME));
        w.look(way(PHONE), false);
        assert_eq!(w.look(way(PHONE), false), Some(Why::Moved));
        for _ in 1..AGAIN_LOOKS {
            assert_eq!(w.look(way(PHONE), false), None);
        }
        assert_eq!(
            w.look(way(PHONE), false),
            Some(Why::Again),
            "{AGAIN_AFTER:?} after the first"
        );
        for _ in 0..3 * AGAIN_LOOKS {
            assert_eq!(w.look(way(PHONE), false), None, "twice, and no more");
        }
    }

    #[test]
    fn a_further_change_starts_the_second_telling_anew() {
        let mut w = Watch::new(way(HOME));
        w.look(way(PHONE), false);
        assert_eq!(w.look(way(PHONE), false), Some(Why::Moved));
        for _ in 0..AGAIN_LOOKS - 2 {
            assert_eq!(w.look(way(PHONE), false), None);
        }
        w.look(way(HOME), false);
        assert_eq!(w.look(way(HOME), false), Some(Why::Moved));
        for _ in 1..AGAIN_LOOKS {
            assert_eq!(w.look(way(HOME), false), None);
        }
        assert_eq!(w.look(way(HOME), false), Some(Why::Again));
    }

    #[test]
    fn the_same_network_after_none_is_told() {
        let mut w = Watch::new(way(HOME));
        assert_eq!(w.look(Way::default(), false), None);
        assert_eq!(
            w.look(Way::default(), false),
            None,
            "no network: nothing to dial over"
        );
        assert_eq!(w.look(way(HOME), false), None, "seen once");
        assert_eq!(w.look(way(HOME), false), Some(Why::Back));
        assert_eq!(w.look(way(HOME), false), None);
    }

    #[test]
    fn a_node_started_without_a_network_tells_the_first_one() {
        let mut w = Watch::new(Way::default());
        assert_eq!(w.look(Way::default(), false), None);
        assert_eq!(w.look(way(HOME), false), None);
        // It had no way at all before, so this is another one.
        assert_eq!(w.look(way(HOME), false), Some(Why::Moved));
    }

    #[test]
    fn a_sleep_is_told_even_on_the_same_network() {
        let mut w = Watch::new(way(HOME));
        assert_eq!(w.look(way(HOME), true), Some(Why::Slept));
        // Woken before the network is there: told when it is.
        assert_eq!(w.look(Way::default(), true), None);
        assert_eq!(w.look(way(HOME), false), None);
        assert_eq!(w.look(way(HOME), false), Some(Why::Back));
        assert_eq!(
            w.look(way(HOME), false),
            None,
            "one telling for both reasons"
        );
    }

    #[test]
    fn a_daily_change_of_the_own_half_of_an_ipv6_address_is_no_new_network() {
        // `Way::now` keeps the first four groups only; the type cannot hold more.
        let net = Way {
            v4: None,
            v6: Some([0x2001, 0xdb8, 1, 2]),
        };
        let mut w = Watch::new(net);
        assert_eq!(w.look(net, false), None);
        let other = Way {
            v4: None,
            v6: Some([0x2001, 0xdb8, 1, 3]),
        };
        assert_eq!(w.look(other, false), None);
        assert_eq!(w.look(other, false), Some(Why::Moved));
    }

    #[test]
    fn a_late_look_is_no_sleep_where_the_clock_tells_them_apart() {
        let s = Duration::from_secs;
        assert!(!slept(s(5), s(5)));
        assert!(slept(s(3600), s(5)), "an hour on the wall clock alone");
        assert!(!slept(s(0), s(5)), "the wall clock was set back");
        if cfg!(windows) {
            assert!(slept(s(90), s(90)));
        } else {
            assert!(!slept(s(90), s(90)), "a busy machine, not a sleeping one");
        }
    }

    #[test]
    fn asking_for_the_way_never_fails() {
        // With or without a network: an answer, and never a loopback address.
        let w = Way::now();
        assert!(w.v4.is_none_or(|a| !a.is_loopback() && !a.is_unspecified()));
    }
}
