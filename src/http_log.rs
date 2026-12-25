//! HTTP error-response logging — the "never guess" middleware.
//!
//! Every 4xx/5xx the node returns is logged to the node log file
//! (`<home>/logs/ciris-server.log`, see [`crate::init_tracing_with`]) with the
//! request method + path + status + the **full** JSON error body. So a failed
//! request always leaves a complete trace on disk — even when the client
//! truncates the HTTP body in its own logs (the createDelegation-500 lesson,
//! where the load-bearing `verify_hybrid_required` / `attesting_key_id` detail
//! was cut off client-side and we had to reproduce by hand).
//!
//! There are 22 per-module `err(...)` helpers + inline error responses across
//! the handlers; none log. Rather than touch all of them, this single layer wraps
//! the whole router so coverage is total and uniform — and any future handler is
//! covered for free. Success responses stream through untouched; only the error
//! path buffers the (tiny) body.

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

/// Cap the error body we buffer for logging. Error JSON is tiny; this is just a
/// safety bound so a pathological body can't blow up memory.
const MAX_LOG_BODY: usize = 64 * 1024;

/// Axum middleware: log every 4xx/5xx response with its full body. Wire as a
/// top-level `.layer(axum::middleware::from_fn(log_error_responses))` on the
/// final merged router (see `compose.rs`).
/// Requests this node is answering now (a slow read says how many were in
/// flight beside it).
static IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The whole process's CPU time so far, in ms (user + system): a slow
/// request that used little of it waited (a lock, a core, the disk); one
/// that used much of it computed. `None` where the host cannot say.
fn process_cpu_ms() -> Option<u64> {
    #[cfg(unix)]
    {
        // SAFETY: getrusage writes only into the struct we pass.
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } == 0 {
            let ms = |t: libc::timeval| (t.tv_sec as u64) * 1000 + (t.tv_usec as u64) / 1000;
            return Some(ms(ru.ru_utime) + ms(ru.ru_stime));
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Persist's read counters this process has run so far (process-wide: a
/// slow request's delta includes what ran beside it, which `in_flight`
/// sizes).
fn store_reads() -> [u64; 5] {
    let c = ciris_persist::ask::counters();
    [c.rows_read, c.scans_built, c.contexts_built, c.standings_read, c.seat_gathers]
}

tokio::task_local! {
    /// What the handler that runs now has got to, for the line a caller who
    /// goes away leaves ([`Gone`]).
    static NOTE: std::sync::Arc<std::sync::Mutex<String>>;
}

/// Say how far this request has got. Outside a request it says nothing.
pub(crate) fn note(got_to: String) {
    let _ = NOTE.try_with(|n| *n.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = got_to);
}

/// The routes that begin a connection with a person. Each leaves a line when it
/// STARTS and one when its caller goes away, both under the target the log
/// never collapses: an app gave up on such calls and the node's log held no
/// trace of any (a person's phone, December 2026).
const CONNECT_ROUTES: &[&str] = &["/v1/chat", "/v1/contacts"];

/// A caller who went away before the answer: the handler is dropped with the
/// connection, so nothing after `next.run` runs, and this is said on drop.
struct Gone {
    method: axum::http::Method,
    path: String,
    t0: std::time::Instant,
    note: std::sync::Arc<std::sync::Mutex<String>>,
    /// The request id of a [`CONNECT_ROUTES`] call.
    id: Option<String>,
    answered: bool,
}

impl Gone {
    /// The line, or `None` once the request was answered.
    fn line(&self) -> Option<String> {
        if self.answered {
            return None;
        }
        let note = self.note.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        Some(format!(
            "{} {}{}: the caller went away before the answer, after {} ms{}",
            self.method,
            self.path,
            self.id.as_deref().map(|i| format!(" (call {i})")).unwrap_or_default(),
            self.t0.elapsed().as_millis(),
            if note.is_empty() { String::new() } else { format!("; {note}, and it goes on") },
        ))
    }
}

impl Drop for Gone {
    fn drop(&mut self) {
        let Some(line) = self.line() else { return };
        if self.id.is_some() {
            tracing::info!(target: crate::connect_requests::LOG_TARGET, "{line}");
        } else {
            tracing::info!("{line}");
        }
    }
}

struct InFlight;
impl InFlight {
    fn enter() -> (Self, usize) {
        (InFlight, IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1)
    }
}
impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// An address as a log may hold it: the path, and of the query the names
/// only. A query's values can be a sign-in's one-time code or a token.
pub(crate) fn shown(uri: &axum::http::Uri) -> String {
    let Some(q) = uri.query().filter(|q| !q.is_empty()) else {
        return uri.path().to_owned();
    };
    let plain = |n: &str| !n.is_empty() && n.len() <= 40 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    let names: Vec<String> = q
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((n, _)) if plain(n) => format!("{n}=…"),
            _ => "…".to_owned(),
        })
        .collect();
    format!("{}?{}", uri.path(), names.join("&"))
}

pub async fn log_error_responses(mut req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let t0 = std::time::Instant::now();
    let id = (method == axum::http::Method::POST && CONNECT_ROUTES.contains(&uri.path())).then(|| {
        let id = crate::connect_requests::id_of(req.headers());
        // One id for this line and for the handler, also when the app sent
        // none (or one of another shape).
        if let Ok(v) = axum::http::HeaderValue::from_str(&id) {
            req.headers_mut().insert(crate::connect_requests::HEADER, v);
        }
        tracing::info!(target: crate::connect_requests::LOG_TARGET, "POST {} (call {id}): started", uri.path());
        id
    });
    let note = std::sync::Arc::<std::sync::Mutex<String>>::default();
    let mut gone =
        Gone { method: method.clone(), path: uri.path().to_owned(), t0, note: std::sync::Arc::clone(&note), id, answered: false };
    let (guard, in_flight_at_start) = InFlight::enter();
    let cpu0 = process_cpu_ms();
    let reads0 = store_reads();
    let keys0 = crate::owner_signer_capsule::key_open_totals();
    let resp = NOTE.scope(note, next.run(req)).await;
    gone.answered = true;
    drop(guard);
    let status = resp.status();
    if !(status.is_client_error() || status.is_server_error()) {
        // A WRITE that succeeded leaves one line too, with how long it took
        // (client dial 12-12: an accept the client saw reset had been done,
        // and the node's log could not say when it answered). Path only:
        // a query string is never logged.
        let took = t0.elapsed();
        // A slow READ leaves a line too (owner's phone, 2026-12-21: list
        // routes took 10 to 30 s and the log named none of them).
        if took >= std::time::Duration::from_secs(1)
            && (method == axum::http::Method::GET || method == axum::http::Method::HEAD)
        {
            let reads1 = store_reads();
            let d = |i: usize| reads1[i].saturating_sub(reads0[i]);
            let cpu_ms = match (cpu0, process_cpu_ms()) {
                (Some(a), Some(b)) => b.saturating_sub(a) as i64,
                _ => -1,
            };
            tracing::warn!(
                method = %method,
                path = uri.path(),
                status = status.as_u16(),
                took_ms = took.as_millis() as u64,
                in_flight_at_start,
                in_flight_at_end = IN_FLIGHT.load(std::sync::atomic::Ordering::Relaxed),
                // Process-wide during the request (every thread, the agent's
                // too when embedded): near took_ms × cores = computing; far
                // below took_ms = waiting (a lock, a core, the disk, the mesh).
                process_cpu_ms = cpu_ms,
                store_rows_read = d(0),
                store_scans_built = d(1),
                store_contexts_built = d(2),
                store_standings_read = d(3),
                store_seat_gathers = d(4),
                // The owner's key opened for requests meanwhile (a sealed
                // key costs a TPM round trip each time), and the time in it.
                owner_key_opens = crate::owner_signer_capsule::key_open_totals().0.saturating_sub(keys0.0),
                owner_key_open_ms = crate::owner_signer_capsule::key_open_totals().1.saturating_sub(keys0.1),
                "request slow (counts are process-wide over the request; in_flight sizes what ran beside it)"
            );
        }
        if method != axum::http::Method::GET && method != axum::http::Method::HEAD && method != axum::http::Method::OPTIONS {
            tracing::info!(
                method = %method,
                path = uri.path(),
                status = status.as_u16(),
                took_ms = t0.elapsed().as_millis() as u64,
                "request answered"
            );
        }
        return resp;
    }
    let asked = shown(&uri);
    // Buffer the body so we can log it, then rebuild the response unchanged.
    let (parts, body) = resp.into_parts();
    let bytes = match to_bytes(body, MAX_LOG_BODY).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(
                %method, uri = %asked, status = status.as_u16(),
                "request failed ({}); error body was unreadable: {e}", status.as_u16()
            );
            return Response::from_parts(parts, Body::empty());
        }
    };
    let body_str = String::from_utf8_lossy(&bytes);
    if status.is_server_error() {
        tracing::error!(
            %method, uri = %asked, status = status.as_u16(), body = %body_str,
            "request FAILED (5xx) — full error body above"
        );
    } else {
        tracing::warn!(
            %method, uri = %asked, status = status.as_u16(), body = %body_str,
            "request rejected (4xx) — full error body above"
        );
    }
    Response::from_parts(parts, Body::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use tower::ServiceExt as _;

    fn gone(id: Option<&str>, note: &str, answered: bool) -> Gone {
        Gone {
            method: axum::http::Method::POST,
            path: "/v1/chat".into(),
            t0: std::time::Instant::now(),
            note: std::sync::Arc::new(std::sync::Mutex::new(note.to_owned())),
            id: id.map(str::to_owned),
            answered,
        }
    }

    /// A failed request's address in the log: the names of its query, never
    /// their values.
    #[test]
    fn a_logged_address_holds_no_value_of_its_query() {
        let of = |s: &str| shown(&s.parse::<axum::http::Uri>().expect("an address"));
        assert_eq!(of("/v1/chat?limit=50&before=abc"), "/v1/chat?limit=…&before=…");
        assert_eq!(of("/v1/auth/oauth/google/callback?code=4/SECRET&state=SECRET"), "/v1/auth/oauth/google/callback?code=…&state=…");
        assert_eq!(of("/v1/x?SECRET"), "/v1/x?…");
        assert_eq!(of("/v1/x?SEC%20RET=1"), "/v1/x?…");
        assert_eq!(of("/v1/x"), "/v1/x");
        assert!(!include_str!("http_log.rs").contains(&["%", "uri,"].concat()), "a line logs the whole address");
    }

    /// The line of a caller who went away: the route, the call's id, how long,
    /// and how far the work had got. An answered request leaves none.
    #[test]
    fn a_caller_who_went_away_leaves_a_line() {
        let l = gone(Some("ab12cd34"), "connect request ab12cd34 at finding_keys", false).line().expect("a line");
        assert!(l.starts_with("POST /v1/chat (call ab12cd34): the caller went away before the answer, after "), "{l}");
        assert!(l.ends_with(" ms; connect request ab12cd34 at finding_keys, and it goes on"), "{l}");
        let l = gone(None, "", false).line().expect("a line");
        assert!(l.ends_with(" ms"), "{l}");
        assert!(gone(None, "", true).line().is_none());
    }

    /// The handler reads the id the line names, made here when the app sent
    /// none; a route that begins no connection gets none; a note outside a
    /// request is nothing.
    #[tokio::test]
    async fn the_handler_and_the_line_share_one_id() {
        async fn echo(h: axum::http::HeaderMap) -> String {
            note("here".into());
            h.get(crate::connect_requests::HEADER).and_then(|v| v.to_str().ok()).unwrap_or("none").to_owned()
        }
        let app = axum::Router::new()
            .route("/v1/chat", post(echo))
            .route("/v1/other", get(echo))
            .layer(axum::middleware::from_fn(log_error_responses));
        let ask = |method: &str, path: &str, id: Option<&str>| {
            let mut b = axum::http::Request::builder().method(method).uri(path);
            if let Some(i) = id {
                b = b.header(crate::connect_requests::HEADER, i);
            }
            let app = app.clone();
            let req = b.body(Body::empty()).unwrap();
            async move {
                let r = app.oneshot(req).await.unwrap();
                String::from_utf8(to_bytes(r.into_body(), 1024).await.unwrap().to_vec()).unwrap()
            }
        };
        assert_eq!(ask("POST", "/v1/chat", Some("ab12cd34")).await, "ab12cd34");
        let made = ask("POST", "/v1/chat", None).await;
        assert!(crate::connect_requests::read_id(&made).is_some(), "{made}");
        let made = ask("POST", "/v1/chat", Some("<script>")).await;
        assert!(crate::connect_requests::read_id(&made).is_some(), "{made}");
        assert_eq!(ask("GET", "/v1/other", None).await, "none");
        note("nobody listens".into());
    }
}
