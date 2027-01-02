//! Localhost-only guard for the setup/apex routes.
//!
//! The setup/bootstrap routes (`/v1/self/identity`, `/v1/setup/claim-remote`,
//! `/v1/setup/root`, `/v1/setup/status`) open during first-run WITHOUT an owner
//! session (see [`super::bootstrap::is_first_run`]). To keep that bootstrap window
//! from being reachable off-box, these routes are additionally restricted to
//! **loopback peers** — the same posture as the agent's default `127.0.0.1` setup
//! bind. The read API itself binds `0.0.0.0:<port+1>` (federation reads are
//! public), so this per-route guard is what scopes the privileged routes to the
//! local operator.
//!
//! Requires the listener to have been served with
//! `into_make_service_with_connect_info::<SocketAddr>()` (done in
//! `ciris-lens-core` `read_api_with_extra`). If peer info is somehow absent, the
//! guard fails CLOSED (403).

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{extract::Request, middleware::Next};

/// Axum middleware: allow the request only when the peer address is loopback
/// (`127.0.0.0/8` or `::1`). Apply via
/// `.layer(axum::middleware::from_fn(require_loopback))` on the setup routers.
/// Is THIS caller on the loopback interface?
///
/// Extracted so the gate and anything that REPORTS the gate read one predicate.
/// `/v1/auth/signin-state` tells a caller which session-delivery route is open
/// to it, and a second copy of this rule there would eventually disagree with
/// the layer that actually enforces it — which is precisely how the
/// loopback-only hand-off became invisible to remote browsers in the first
/// place.
///
/// Missing `ConnectInfo` reads NOT loopback: the permissive direction here
/// would hand a bearer to a caller whose address we could not establish.
///
/// `headers` are asked for on purpose (0.7.8): a program on this machine that
/// passes a request on is a loopback peer too, so the peer alone does not say
/// that the CALLER is here. A request that carries a forwarding header is
/// never one of this device's own.
///
/// On a phone every other app is a loopback peer as well: once CIRIS's own app has shown
/// that it can, a caller without the proof isn't this device's own either
/// ([`crate::own_app`]).
pub fn caller_is_loopback(ext: &axum::http::Extensions, headers: &axum::http::HeaderMap) -> bool {
    !crate::own_app::lacks_proof(ext) && crate::caller_address::is_own_device(headers, ext.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip()))
}

pub async fn require_loopback(req: Request, next: Next) -> Response {
    // `ConnectInfo` is injected by `into_make_service_with_connect_info`. Pull it
    // from extensions so a missing value fails closed rather than 500-ing.
    let is_loopback = caller_is_loopback(req.extensions(), req.headers());

    if is_loopback {
        next.run(req).await
    } else if crate::own_app::lacks_proof(req.extensions()) {
        crate::own_app::refused()
    } else {
        super::refusal::refuse(
            StatusCode::FORBIDDEN,
            "auth.loopback_only",
            "This can only be done on the device itself, not over the network.",
        )
    }
}

/// As [`require_loopback`], and a GET also with the owner's session from
/// another machine: what the owner may read about their own node.
pub async fn require_loopback_or_owner_read(
    axum::extract::State(engine): axum::extract::State<std::sync::Arc<ciris_persist::prelude::Engine>>,
    req: Request,
    next: Next,
) -> Response {
    let owner_reads = req.method() == axum::http::Method::GET
        && !caller_is_loopback(req.extensions(), req.headers())
        && crate::federation_peers::require_owner_session(&engine, req.headers()).await.is_ok();
    if owner_reads {
        return next.run(req).await;
    }
    require_loopback(req, next).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt as _;

    async fn asked(peer: Option<&str>, headers: &[(&str, &str)]) -> StatusCode {
        let app = axum::Router::new()
            .route("/x", axum::routing::get(|| async { "in" }))
            .layer(axum::middleware::from_fn(require_loopback));
        let mut req = axum::http::Request::builder().uri("/x");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut req = req.body(Body::empty()).expect("request");
        if let Some(p) = peer {
            req.extensions_mut().insert(ConnectInfo(p.parse::<SocketAddr>().expect("peer")));
        }
        app.oneshot(req).await.expect("answer").status()
    }

    /// Only a caller on this machine that no other program passed on.
    #[tokio::test]
    async fn a_request_that_was_passed_on_is_not_this_devices_own() {
        let here = Some("127.0.0.1:5000");
        assert_eq!(asked(here, &[]).await, StatusCode::OK);
        assert_eq!(asked(Some("[::1]:5000"), &[]).await, StatusCode::OK);
        for h in ["x-forwarded-for", "x-real-ip", "forwarded", "via"] {
            assert_eq!(asked(here, &[(h, "203.0.113.9")]).await, StatusCode::FORBIDDEN, "{h}");
        }
        assert_eq!(asked(here, &[("x-forwarded-for", "127.0.0.1")]).await, StatusCode::FORBIDDEN, "whatever it claims");
        assert_eq!(asked(Some("203.0.113.9:5000"), &[]).await, StatusCode::FORBIDDEN);
        assert_eq!(asked(None, &[]).await, StatusCode::FORBIDDEN, "no peer known");
    }
}
