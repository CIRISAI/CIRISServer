//! Who is asking, for a per-address limiter (CIRISServer#1012).
//!
//! A node may run behind a reverse proxy on its own host or its container
//! network. The socket's peer is then the proxy, the same for every caller,
//! so the address is read from what that proxy wrote:
//!
//! - a peer outside the private and loopback ranges is the caller; any
//!   forwarding header it sends is its own claim and is ignored;
//! - from a peer inside them, the caller is the rightmost `X-Forwarded-For`
//!   hop that is not itself in those ranges (the hops to its left are the
//!   caller's claim), then `X-Real-IP`, then the peer.
//!
//! `CF-Connecting-IP` is not read: no CDN stands in front of these nodes, and
//! a proxy passes the header through as the caller sent it, so a limiter that
//! read it would give a caller a new address on every request.

use std::net::{IpAddr, Ipv4Addr};

use axum::http::header::{HOST, ORIGIN};
use axum::http::HeaderMap;

/// Headers a proxy adds. A request carrying any of them did not come straight
/// from this device.
pub(crate) const FORWARDING: [&str; 4] = ["x-forwarded-for", "x-real-ip", "forwarded", "via"];

/// Loopback, RFC 1918 and IPv6 unique-local: where a node's own proxy is.
pub(crate) fn is_trusted_proxy(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The caller's address, by the rule in the module header.
pub(crate) fn caller_address(headers: &HeaderMap, peer: Option<IpAddr>) -> IpAddr {
    let peer = peer.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |p| p.to_canonical());
    if !is_trusted_proxy(peer) {
        return peer;
    }
    let parse = |s: &str| s.trim().parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    // Every X-Forwarded-For line, in order: a second line continues the first.
    let hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(parse)
        .collect();
    hops.iter()
        .rev()
        .find(|ip| !is_trusted_proxy(**ip))
        // Every hop is private: the one the nearest proxy wrote.
        .or_else(|| hops.last())
        .copied()
        .or_else(|| headers.get("x-real-ip").and_then(|h| h.to_str().ok()).and_then(parse))
        .unwrap_or(peer)
}

/// Whether the request came straight from this device: a loopback peer, no
/// proxy in between, and a request that means this device by the name it uses.
pub(crate) fn is_own_device(headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
    peer.is_some_and(|p| p.to_canonical().is_loopback())
        && !FORWARDING.iter().any(|n| headers.contains_key(*n))
        && headers.get_all(HOST).iter().all(|h| h.to_str().is_ok_and(names_this_device))
        && headers.get_all(ORIGIN).iter().all(|o| o.to_str().is_ok_and(is_a_page_of_this_device))
}

/// Whether `host` (a `Host` header, with or without a port) can only mean the
/// machine it is asked on: an address, `localhost`, or a name without a dot. A
/// name with a dot belongs to whoever runs its zone, wherever it points today.
fn names_this_device(host: &str) -> bool {
    let host = host.trim();
    // `[::1]:4243`, `[::1]`
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split_once(']').is_some_and(|(ip, port)| {
            ip.parse::<std::net::Ipv6Addr>().is_ok() && (port.is_empty() || is_port(port))
        });
    }
    let name = match host.split_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return false,
        None => host,
    };
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    name.parse::<Ipv4Addr>().is_ok()
        || name.ends_with(".localhost")
        || (!name.contains('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

fn is_port(s: &str) -> bool {
    s.strip_prefix(':').is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `origin` (an `Origin` header, which a browser writes for a page and
/// a program does not) is a page served by this device itself.
fn is_a_page_of_this_device(origin: &str) -> bool {
    let Some(host) = origin.trim().strip_prefix("http://").or_else(|| origin.trim().strip_prefix("https://")) else {
        return false;
    };
    if !names_this_device(host) {
        return false;
    }
    // An address in the network is another machine's page.
    let bare = host.strip_prefix('[').and_then(|r| r.split_once(']')).map_or_else(
        || host.split_once(':').map_or(host, |(n, _)| n),
        |(ip, _)| ip,
    );
    bare.parse::<IpAddr>().map_or(true, |ip| ip.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn with(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn a_proxys_callers_are_told_apart() {
        // Caddy in front of the node's container: the peer is the bridge gateway.
        let gateway = Some(ip("172.18.0.1"));
        assert_eq!(caller_address(&with(&[("x-forwarded-for", "198.51.100.7")]), gateway), ip("198.51.100.7"));
        assert_eq!(caller_address(&with(&[("x-forwarded-for", "203.0.113.9")]), gateway), ip("203.0.113.9"));
        // A dual-stack listener records the gateway as an IPv4-mapped address.
        let mapped = Some(ip("::ffff:172.18.0.1"));
        assert_eq!(caller_address(&with(&[("x-forwarded-for", "198.51.100.7")]), mapped), ip("198.51.100.7"));
        assert_eq!(caller_address(&with(&[("x-real-ip", "198.51.100.7")]), gateway), ip("198.51.100.7"));
        assert_eq!(caller_address(&HeaderMap::new(), gateway), ip("172.18.0.1"));
    }

    #[test]
    fn a_caller_cannot_name_its_own_address() {
        let public = Some(ip("203.0.113.1"));
        let claim = with(&[("x-forwarded-for", "198.51.100.7"), ("x-real-ip", "198.51.100.7"), ("cf-connecting-ip", "198.51.100.7")]);
        assert_eq!(caller_address(&claim, public), ip("203.0.113.1"));
        // Through a proxy that appends: only the hop the proxy wrote counts,
        // on one header line or on two.
        let gateway = Some(ip("172.18.0.1"));
        assert_eq!(caller_address(&with(&[("x-forwarded-for", "198.51.100.7, 203.0.113.1")]), gateway), ip("203.0.113.1"));
        let two = with(&[("x-forwarded-for", "198.51.100.7"), ("x-forwarded-for", "203.0.113.1")]);
        assert_eq!(caller_address(&two, gateway), ip("203.0.113.1"));
        // A CDN header passed through by the proxy is the caller's claim.
        let cdn = with(&[("cf-connecting-ip", "198.51.100.7"), ("x-forwarded-for", "203.0.113.1")]);
        assert_eq!(caller_address(&cdn, gateway), ip("203.0.113.1"));
    }

    #[test]
    fn a_request_through_a_proxy_is_never_this_devices_own() {
        let lo = Some(ip("127.0.0.1"));
        assert!(is_own_device(&HeaderMap::new(), lo));
        assert!(is_own_device(&HeaderMap::new(), Some(ip("::1"))));
        assert!(!is_own_device(&with(&[("x-forwarded-for", "127.0.0.1")]), lo));
        assert!(!is_own_device(&with(&[("via", "2.0 Caddy")]), lo));
        assert!(!is_own_device(&HeaderMap::new(), Some(ip("172.18.0.1"))));
        assert!(!is_own_device(&HeaderMap::new(), None));
        for mine in ["127.0.0.1:4243", "localhost:4243", "LOCALHOST", "[::1]:4243", "[::1]", "0.0.0.0:4243", "app.localhost:4243", "laptop:4243", "10.0.2.2:4243"] {
            assert!(is_own_device(&with(&[("host", mine)]), lo), "{mine}");
        }
        for not_mine in ["node.example:4243", "node.example.", "127.0.0.1.example", "", ":4243", "a b", "127.0.0.1:4243@x", "[::1", "[::1]x", "x:y:z"] {
            assert!(!is_own_device(&with(&[("host", not_mine)]), lo), "{not_mine:?}");
        }
        for page in ["http://127.0.0.1:8080", "http://localhost:8080", "https://localhost", "http://[::1]:8080"] {
            assert!(is_own_device(&with(&[("host", "127.0.0.1:4243"), ("origin", page)]), lo), "{page}");
        }
        for page in ["https://page.example", "null", "", "http://192.0.2.7:8080", "http://localhost.example", "file://"] {
            assert!(!is_own_device(&with(&[("host", "127.0.0.1:4243"), ("origin", page)]), lo), "{page:?}");
        }
    }
}
