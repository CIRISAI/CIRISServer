//! No answer is lost because a route did not read what was sent with the
//! request (0.7.7, found by the Client).
//!
//! A route that needs no body answers without reading it (announce, ignore,
//! log out; any route that refuses at the session). The HTTP layer then closes
//! the connection behind the answer, since it cannot tell where the next
//! request begins; and a socket closed with bytes unread resets the other end,
//! which can throw away the answer it had not read yet. The app read
//! "Connection reset" and told the person that it failed, after it had worked.
//!
//! So a small body is read before the route runs, whether the route wants it
//! or not. A large one is left alone: only the routes that take files get one,
//! and they read it.

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The largest body read ahead.
const AHEAD_MAX: usize = 256 * 1024;
/// How long the sender has for it.
const WITHIN: Duration = Duration::from_secs(30);

/// The length a request states, where it is one that is read ahead.
fn small(req: &Request) -> Option<usize> {
    let n: usize = req.headers().get(header::CONTENT_LENGTH)?.to_str().ok()?.parse().ok()?;
    (n > 0 && n <= AHEAD_MAX).then_some(n)
}

/// The layer over every route.
pub async fn layer(req: Request, next: Next) -> Response {
    if small(&req).is_none() {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    match tokio::time::timeout(WITHIN, to_bytes(body, AHEAD_MAX)).await {
        Ok(Ok(bytes)) => next.run(Request::from_parts(parts, Body::from(bytes))).await,
        // The sender went away or sent something else than it said.
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "a request's body did not arrive");
            StatusCode::BAD_REQUEST.into_response()
        }
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::post;
    use axum::Router;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The body comes after the headers, as it does from an app; the route does
    /// not read it. The answer arrives, and the connection serves the next
    /// request. Without the layer the second one meets a closed connection.
    #[tokio::test]
    async fn an_answer_survives_a_body_nobody_read() {
        async fn serve(layered: bool) -> std::net::SocketAddr {
            let app = Router::new()
                .route("/unread", post(|| async { "done" }))
                .route("/read", post(|body: String| async move { body }));
            let app = if layered { app.layer(axum::middleware::from_fn(super::layer)) } else { app };
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, app).await });
            at
        }
        async fn ask(s: &mut tokio::net::TcpStream, path: &str, body: &str) -> String {
            let head = format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len());
            if s.write_all(head.as_bytes()).await.is_err() {
                return String::new();
            }
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let _ = s.write_all(body.as_bytes()).await;
            let mut got = vec![0u8; 4096];
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut got)).await;
            n.ok().and_then(Result::ok).map(|n| String::from_utf8_lossy(&got[..n]).into_owned()).unwrap_or_default()
        }
        let mut s = tokio::net::TcpStream::connect(serve(true).await).await.unwrap();
        for _ in 0..3 {
            let a = ask(&mut s, "/unread", "{\"a\":1}").await;
            assert!(a.starts_with("HTTP/1.1 200") && a.ends_with("done"), "{a:?}");
        }
        assert!(ask(&mut s, "/read", "what was sent").await.ends_with("what was sent"), "a route that wants it gets it whole");
        let mut bare = tokio::net::TcpStream::connect(serve(false).await).await.unwrap();
        ask(&mut bare, "/unread", "{\"a\":1}").await;
        assert!(!ask(&mut bare, "/unread", "{\"a\":1}").await.starts_with("HTTP/1.1 200"), "premise: this is what the layer cures");
    }
}
