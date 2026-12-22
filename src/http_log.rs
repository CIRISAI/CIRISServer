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

pub async fn log_error_responses(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let t0 = std::time::Instant::now();
    let (guard, in_flight_at_start) = InFlight::enter();
    let cpu0 = process_cpu_ms();
    let reads0 = store_reads();
    let keys0 = crate::owner_signer_capsule::key_open_totals();
    let resp = next.run(req).await;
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
    // Buffer the body so we can log it, then rebuild the response unchanged.
    let (parts, body) = resp.into_parts();
    let bytes = match to_bytes(body, MAX_LOG_BODY).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(
                %method, %uri, status = status.as_u16(),
                "request failed ({}); error body was unreadable: {e}", status.as_u16()
            );
            return Response::from_parts(parts, Body::empty());
        }
    };
    let body_str = String::from_utf8_lossy(&bytes);
    if status.is_server_error() {
        tracing::error!(
            %method, %uri, status = status.as_u16(), body = %body_str,
            "request FAILED (5xx) — full error body above"
        );
    } else {
        tracing::warn!(
            %method, %uri, status = status.as_u16(), body = %body_str,
            "request rejected (4xx) — full error body above"
        );
    }
    Response::from_parts(parts, Body::from(bytes))
}
