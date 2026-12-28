//! **A connection to the read API that asks nothing any more is closed**
//! (CIRISServer#1151).
//!
//! The node kept every connection for as long as the other side did. An app that
//! never closed any held 18,957 of them after four days, each a file descriptor
//! here and a port on the machine.
//!
//! Closed is what is certain to wait for nothing: a connection that has not
//! asked anything within [`NEVER_ASKED`], and one whose last answer went out
//! [`ANSWERED`] ago. Never one with a request inside, whatever it takes (its
//! last bytes were read, none written since), nor a WebSocket, nor a stream of
//! events: those are quiet for as long as nothing happens. [`ANSWERED`] is
//! longer than the five minutes for which HTTP clients keep a connection to use
//! it again, so a request hardly ever meets a connection that is being closed.
//!
//! It is closed as if the other side had: the reader sees its end, and hyper
//! ends the connection as after any other.

use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// How long a connection may take to ask its first question.
const NEVER_ASKED: Duration = Duration::from_secs(60);
/// How long an answered connection is kept for the next one.
const ANSWERED: Duration = Duration::from_secs(360);

static OPEN: AtomicU64 = AtomicU64::new(0);
static CLOSED_IDLE: AtomicU64 = AtomicU64::new(0);

/// `(open now, closed by the node because they asked nothing)`.
pub(crate) fn counts() -> (u64, u64) {
    (OPEN.load(Ordering::Relaxed), CLOSED_IDLE.load(Ordering::Relaxed))
}

/// Where a connection stands, by the bytes that went over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stands {
    /// Nothing was read yet.
    New,
    /// Something was read and nothing written since: a request is inside.
    Asked,
    /// An answer is going out or has gone out.
    Answered,
    /// A WebSocket: it is no more ours to judge.
    Upgraded,
    /// A stream of events, until the next request.
    Events,
    /// Closed by the node. It says so at every further read: hyper looks at a
    /// new connection twice, for its version and then for its first request.
    Ended,
}

impl Stands {
    /// How long it may be quiet; `None`: for as long as it likes.
    fn quiet_for(self, (never_asked, answered): (Duration, Duration)) -> Option<Duration> {
        match self {
            Self::New => Some(never_asked),
            Self::Answered => Some(answered),
            Self::Asked | Self::Upgraded | Self::Events | Self::Ended => None,
        }
    }

    fn after_a_read(self) -> Self {
        if self == Self::Upgraded { self } else { Self::Asked }
    }

    /// `bytes`: what is written; where an answer begins, its head.
    fn after_a_write(self, bytes: &[u8]) -> Self {
        if self != Self::Asked && self != Self::New {
            return self;
        }
        let head = &bytes[..bytes.len().min(2048)];
        if head.starts_with(b"HTTP/1.1 101") {
            Self::Upgraded
        } else if head.windows(17).any(|w| w.eq_ignore_ascii_case(b"text/event-stream")) {
            Self::Events
        } else {
            Self::Answered
        }
    }
}

/// A connection of the read API.
pub struct Kept<Io> {
    io: Io,
    stands: Stands,
    since: Instant,
    wake: Pin<Box<Sleep>>,
    limits: (Duration, Duration),
}

impl<Io> Kept<Io> {
    pub(crate) fn new(io: Io) -> Self {
        Self::with_limits(io, (NEVER_ASKED, ANSWERED))
    }

    fn with_limits(io: Io, limits: (Duration, Duration)) -> Self {
        OPEN.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        Self { io, stands: Stands::New, since: now, wake: Box::pin(tokio::time::sleep_until(now + limits.0)), limits }
    }

    /// Something was written. Where that begins an answer, the clock is set here:
    /// the reader was asked while the request was inside and is not asked again
    /// by itself, so an answered connection stayed open for good.
    fn wrote(&mut self, cx: &mut Context<'_>, bytes: &[u8]) {
        let before = self.stands;
        self.stands = before.after_a_write(bytes);
        self.since = Instant::now();
        if self.stands != before || self.wake.is_elapsed() {
            let _ = self.quiet_too_long(cx);
        }
    }

    /// Whether it has been quiet for too long. Else the connection's task is
    /// woken when that would be so, and its reader asks again.
    fn quiet_too_long(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(until) = self.stands.quiet_for(self.limits).map(|d| self.since + d) else { return false };
        if Instant::now() >= until {
            return true;
        }
        if self.wake.deadline() != until {
            self.wake.as_mut().reset(until);
        }
        // Ready only at `until`, which is still ahead: this leaves the waker.
        self.wake.as_mut().poll(cx).is_ready()
    }
}

impl<Io> Drop for Kept<Io> {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Kept<Io> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.stands == Stands::Ended {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut me.io).poll_read(cx, buf) {
            Poll::Ready(r) => {
                if buf.filled().len() > before {
                    me.stands = me.stands.after_a_read();
                    me.since = Instant::now();
                }
                Poll::Ready(r)
            }
            Poll::Pending if me.quiet_too_long(cx) => {
                CLOSED_IDLE.fetch_add(1, Ordering::Relaxed);
                me.stands = Stands::Ended;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Kept<Io> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.wrote(cx, buf);
        }
        r
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.wrote(cx, bufs.iter().find(|b| !b.is_empty()).map_or(&[][..], |b| &b[..]));
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const SHORT: (Duration, Duration) = (Duration::from_millis(100), Duration::from_millis(300));

    /// A connection on which this went over: how long until the node's side sees
    /// its end, `None` where it does not within three times the longer limit.
    async fn ends_after(went: &[(&str, &[u8])]) -> Option<Duration> {
        let (mut far, near) = tokio::io::duplex(4096);
        let mut near = Kept::with_limits(near, SHORT);
        let mut buf = [0u8; 4096];
        for (who, bytes) in went {
            if *who == "asks" {
                far.write_all(bytes).await.unwrap();
                assert_eq!(near.read(&mut buf).await.unwrap(), bytes.len());
            } else {
                near.write_all(bytes).await.unwrap();
                far.read_exact(&mut buf[..bytes.len()]).await.unwrap();
            }
        }
        let t0 = Instant::now();
        match tokio::time::timeout(SHORT.1 * 3, near.read(&mut buf)).await {
            Ok(n) => {
                assert_eq!(n.unwrap(), 0);
                Some(t0.elapsed())
            }
            Err(_) => None,
        }
    }

    const GET: (&str, &[u8]) = ("asks", b"GET /health HTTP/1.1\r\n\r\n");
    const OK: (&str, &[u8]) = ("says", b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");

    #[tokio::test]
    async fn what_asks_nothing_is_closed() {
        assert!(ends_after(&[]).await.is_some());
        let (_far, near) = tokio::io::duplex(16);
        let mut near = Kept::with_limits(near, SHORT);
        for look in 1..=3 {
            let n = tokio::time::timeout(SHORT.1 * 20, near.read(&mut [0u8; 4])).await;
            assert!(matches!(n, Ok(Ok(0))), "look {look}: {n:?}");
        }
        let one = ends_after(&[GET, OK]).await.expect("closed after its answer");
        assert!(one > SHORT.1 / 2, "kept for the next request: {one:?}");
        assert!(ends_after(&[GET, OK, GET, OK]).await.is_some());
    }

    #[tokio::test]
    async fn what_waits_for_something_is_left_alone() {
        assert_eq!(ends_after(&[GET]).await, None, "a request is inside");
        assert_eq!(ends_after(&[GET, OK, GET]).await, None, "the second one is");
        let up: (&str, &[u8]) = ("says", b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n");
        assert_eq!(ends_after(&[GET, up]).await, None);
        assert_eq!(ends_after(&[GET, up, ("asks", b"\x81\x02hi"), ("says", b"\x81\x02ho")]).await, None, "a quiet WebSocket");
        let events: (&str, &[u8]) = ("says", b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n");
        assert_eq!(ends_after(&[GET, events, ("says", b"data: 1\n\n")]).await, None, "a stream of events");
        assert!(ends_after(&[GET, events, GET, OK]).await.is_some(), "until the next request");
    }

    struct Short(tokio::net::TcpListener);

    impl axum::serve::Listener for Short {
        type Io = Kept<tokio::net::TcpStream>;
        type Addr = std::net::SocketAddr;
        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            let (io, from) = self.0.accept().await.unwrap();
            (Kept::with_limits(io, SHORT), from)
        }
        fn local_addr(&self) -> io::Result<Self::Addr> {
            self.0.local_addr()
        }
    }

    /// Through the server itself: it takes the end for the other side's and
    /// closes, and a request that takes longer than the limits is answered.
    #[tokio::test]
    async fn the_server_closes_it_and_a_long_request_is_answered() {
        let late = SHORT.1 * 3;
        let app = axum::Router::new().route("/slow", axum::routing::get(move || async move {
            tokio::time::sleep(late).await;
            "late"
        }));
        let l = Short(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let at = l.0.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await });
        let mut far = tokio::net::TcpStream::connect(at).await.unwrap();
        let t0 = Instant::now();
        far.write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), far.read_to_end(&mut got)).await.expect("the node closes it").unwrap();
        assert!(String::from_utf8_lossy(&got).ends_with("late"), "{}", String::from_utf8_lossy(&got));
        assert!(t0.elapsed() >= late + SHORT.1 / 2, "closed too early: {:?}", t0.elapsed());
        // One that never asks.
        let mut quiet = tokio::net::TcpStream::connect(at).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(20), quiet.read_to_end(&mut got)).await.expect("closed, too").unwrap();
        assert_eq!(n, 0);
    }
}
