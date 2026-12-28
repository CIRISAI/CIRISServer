//! The read API's listener: IPv4 and IPv6 both (CIRISServer#1044).
//!
//! A node listened on `0.0.0.0` only. In Docker with its port published it was
//! still reached over IPv6, through Docker's proxy, which hands each connection
//! to the container over IPv4: every caller that came over IPv6 then read as
//! the Docker gateway, a private address (so its own `X-Forwarded-For` was
//! believed by the per-address limiter, `caller_address`). Listening on IPv6
//! as well is what lets a host give the container's network IPv6 and have
//! those callers arrive with their own address.
//!
//! When the configured address is a wildcard (`0.0.0.0` or `[::]`), the
//! listener binds `[::]` on the port and then `0.0.0.0` on the same port.
//! Whether one IPv6 socket also takes IPv4 is the host's default (Linux: yes,
//! unless `net.ipv6.bindv6only` is set; Windows: no). The IPv4 bind answers
//! it: "in use" means the IPv6 socket already holds IPv4 too, and one socket
//! serves both; a success means two sockets, served together. A host where
//! IPv6 cannot be bound (IPv6 disabled) falls back to IPv4 alone, as before,
//! and says so in one line. A specific address (`127.0.0.1`, an API host) is
//! bound as it is.
//!
//! An IPv4 caller on a dual-stack socket arrives as an IPv4-mapped IPv6
//! address (`::ffff:127.0.0.1`). Every peer address is put back in its
//! canonical form at accept, so the loopback guard, the limiter and the logs
//! read `127.0.0.1` as before.
//!
//! The mesh listener is not here: edge binds its TCP server from the address
//! it is given, with no say over the IPv4 half of an IPv6 socket, so a node's
//! mesh stays on the configured address (CIRISEdge owes the dual-stack bind).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpListener, TcpStream};

/// What the listener holds, for the boot's log line and the tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Families {
    /// One IPv6 socket that takes IPv4 too (the host's default).
    DualStack,
    /// An IPv6 socket and an IPv4 socket on the same port.
    TwoSockets,
    /// IPv6 could not be bound here; IPv4 only, as before 0.7.7. The cause.
    Ipv4Only(String),
    /// A specific address, bound as configured.
    AsConfigured,
}

/// The read API's listener (an [`axum::serve::Listener`]).
pub struct ReadListener {
    first: TcpListener,
    second: Option<TcpListener>,
    /// The configured address with the bound port: what the node records and
    /// probes (`node_control`, the serve marker). With a wildcard, a bind of
    /// it succeeds only once every socket here is closed.
    addr: SocketAddr,
}

impl ReadListener {
    /// The configured address with the port that was bound.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Every address a socket here is bound to.
    ///
    /// # Errors
    /// The socket's own.
    pub fn bound(&self) -> io::Result<Vec<SocketAddr>> {
        let mut v = vec![self.first.local_addr()?];
        if let Some(s) = &self.second {
            v.push(s.local_addr()?);
        }
        Ok(v)
    }
}

/// Bind the read API on `addr`, both families when `addr` is a wildcard.
///
/// # Errors
/// The bind's: the port is held, or not even IPv4 could be bound.
pub async fn bind(addr: SocketAddr) -> io::Result<(ReadListener, Families)> {
    if !addr.ip().is_unspecified() {
        let first = TcpListener::bind(addr).await?;
        let addr = first.local_addr()?;
        return Ok((ReadListener { first, second: None, addr }, Families::AsConfigured));
    }
    let v6 = std::net::TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port()));
    bind_with_v6(addr, v6).await
}

/// [`bind`] from the outcome of its IPv6 bind (a test hands in the refusal a
/// host with IPv6 disabled gives). `addr` is the configured wildcard.
///
/// # Errors
/// As [`bind`].
#[doc(hidden)]
pub async fn bind_with_v6(
    addr: SocketAddr,
    v6: io::Result<std::net::TcpListener>,
) -> io::Result<(ReadListener, Families)> {
    let v4_any = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let v6 = match v6 {
        Ok(l) => l,
        Err(e) => {
            let first = TcpListener::bind(v4_any(addr.port())).await?;
            let port = first.local_addr()?.port();
            tracing::warn!(
                error = %e,
                port,
                "read API: IPv6 could not be bound on this host; listening on IPv4 only (as before \
                 0.7.7). Callers that reach the node over IPv6 through a proxy read as the proxy"
            );
            let addr = SocketAddr::new(addr.ip(), port);
            return Ok((ReadListener { first, second: None, addr }, Families::Ipv4Only(e.to_string())));
        }
    };
    v6.set_nonblocking(true)?;
    let port = v6.local_addr()?.port();
    let first = TcpListener::from_std(v6)?;
    let addr = SocketAddr::new(addr.ip(), port);
    match std::net::TcpListener::bind(v4_any(port)) {
        // The IPv6 socket is IPv6 only on this host: IPv4 gets its own.
        Ok(v4) => {
            v4.set_nonblocking(true)?;
            let second = TcpListener::from_std(v4)?;
            Ok((ReadListener { first, second: Some(second), addr }, Families::TwoSockets))
        }
        // The IPv6 socket holds the IPv4 port too: it takes both.
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            Ok((ReadListener { first, second: None, addr }, Families::DualStack))
        }
        Err(e) => Err(e),
    }
}

/// A peer address in its canonical form: an IPv4 caller on a dual-stack
/// socket (`::ffff:a.b.c.d`) reads as the IPv4 address it is.
#[must_use]
pub fn canonical(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

impl axum::serve::Listener for ReadListener {
    type Io = crate::read_conn::Kept<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let got = match &self.second {
                None => self.first.accept().await,
                Some(second) => tokio::select! {
                    r = self.first.accept() => r,
                    r = second.accept() => r,
                },
            };
            match got {
                Ok((io, peer)) => return (crate::read_conn::Kept::new(io), canonical(peer)),
                Err(e) => accept_error(e).await,
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.addr)
    }
}

/// As axum's own TCP listener does: a connection that failed before it was
/// accepted is passed over; anything else (out of file handles) is logged
/// and the accept waits a second before it tries again.
async fn accept_error(e: io::Error) {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
    ) {
        return;
    }
    tracing::error!(error = %e, "read API: accept failed; trying again in a second");
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::ConnectInfo;
    use axum::serve::ListenerExt as _;

    /// Serve "who is asking" on `listener`: each answer is the peer address
    /// the node's routes see (`ConnectInfo<SocketAddr>`).
    fn serve_peer_echo(listener: ReadListener) {
        let app = axum::Router::new().route(
            "/peer",
            axum::routing::get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );
        let listener = listener.tap_io(|_: &mut crate::read_conn::Kept<TcpStream>| {});
        tokio::spawn(async move {
            let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
        });
    }

    async fn peer_seen(url: String) -> String {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
            .expect("the request reaches the listener")
            .text()
            .await
            .unwrap()
    }

    /// CIRISServer#1044: on a wildcard address the read API answers over
    /// IPv4 and over IPv6, and an IPv4 caller reads as its IPv4 address, not
    /// as `::ffff:127.0.0.1` (the loopback guard and the limiter compare it).
    #[tokio::test]
    async fn a_wildcard_address_listens_on_both_families() {
        let (l, families) = bind("0.0.0.0:0".parse().unwrap()).await.expect("bind");
        let port = l.addr().port();
        assert_eq!(l.addr().ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED), "the configured address is kept");
        if let Families::Ipv4Only(why) = &families {
            // A test host without IPv6 shows the fallback, not a failure.
            println!("this host binds no IPv6 ({why}); only the IPv4 half is checked");
        } else {
            assert!(matches!(families, Families::DualStack | Families::TwoSockets), "{families:?}");
            assert!(l.bound().unwrap().iter().any(SocketAddr::is_ipv6), "an IPv6 socket is bound");
        }
        let v6 = !matches!(families, Families::Ipv4Only(_));
        serve_peer_echo(l);
        assert_eq!(peer_seen(format!("http://127.0.0.1:{port}/peer")).await, "127.0.0.1");
        if v6 {
            assert_eq!(peer_seen(format!("http://[::1]:{port}/peer")).await, "::1");
        }
    }

    /// A host where IPv6 cannot be bound: the read API listens on IPv4 alone,
    /// as before, and says why (the refusal is the one such a host gives).
    #[tokio::test]
    async fn a_host_without_ipv6_falls_back_to_ipv4() {
        let refused = Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "IPv6 is disabled on this host"));
        let (l, families) = bind_with_v6("0.0.0.0:0".parse().unwrap(), refused).await.expect("the IPv4 bind");
        match &families {
            Families::Ipv4Only(why) => assert!(why.contains("IPv6 is disabled"), "{why}"),
            other => panic!("expected the IPv4 fallback, got {other:?}"),
        }
        assert!(l.bound().unwrap().iter().all(SocketAddr::is_ipv4), "only IPv4 is bound");
        let port = l.addr().port();
        assert_ne!(port, 0, "the bound port is reported");
        serve_peer_echo(l);
        assert_eq!(peer_seen(format!("http://127.0.0.1:{port}/peer")).await, "127.0.0.1");
    }

    /// A specific address is bound as configured, one socket.
    #[tokio::test]
    async fn a_specific_address_is_bound_as_it_is() {
        let (l, families) = bind("127.0.0.1:0".parse().unwrap()).await.expect("bind");
        assert_eq!(families, Families::AsConfigured);
        assert_eq!(l.bound().unwrap(), vec![l.addr()]);
    }

    #[test]
    fn a_mapped_ipv4_peer_reads_as_ipv4() {
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:5000".parse().unwrap();
        assert_eq!(canonical(mapped), "192.0.2.7:5000".parse::<SocketAddr>().unwrap());
        let v6: SocketAddr = "[2001:db8::1]:5000".parse().unwrap();
        assert_eq!(canonical(v6), v6);
    }
}
