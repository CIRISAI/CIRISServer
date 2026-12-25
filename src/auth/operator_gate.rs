//! **What a node's operator reads is the operator's** (steward 2026-11-05).
//!
//! The read API binds the listen address, `0.0.0.0` by default, so a route with no
//! check of its own is open to the network. Logs, metrics, the event streams and
//! the memory graph each say what this node is doing, and a metrics poller can read
//! a shaped node's real activity, which is what shaping hides.
//!
//! These routes answer two callers: someone on the node's own host, and the owner.
//! On a phone only the owner, once there is one: there every other app is on the
//! node's own host as well.
//! The owner's other devices reach them through the mesh relay
//! (`crate::mesh_relay`), which checks the signer against the owner's self-key
//! roster and dispatches here as a local call. So a person sees every node they
//! own from their own client, with no session on the remote node.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use crate::gone::persist::prelude::Engine;

/// The operator by where they ask from (`theirs`: whoever is on this machine
/// runs it, which holds for a computer), or by the owner's session.
async fn operator(
    theirs: bool,
    engine: &Arc<Engine>,
    extensions: &axum::http::Extensions,
    headers: &axum::http::HeaderMap,
) -> Result<(), Response> {
    if super::loopback::caller_is_loopback(extensions, headers)
        && (theirs || matches!(super::bootstrap::is_owned(engine).await, Ok(false)))
    {
        return Ok(());
    }
    crate::federation_peers::require_owner_session(engine, headers).await.map(|_| ())
}

/// Is this caller the node's operator? For a route that stays public and
/// answers the operator more.
pub async fn is_operator(
    engine: &Arc<Engine>,
    extensions: &axum::http::Extensions,
    headers: &axum::http::HeaderMap,
) -> bool {
    operator(!crate::call_routes::PHONE, engine, extensions, headers).await.is_ok()
}

/// Once the node has its owner, their session; before that, whoever sets it up
/// (put inside [`super::loopback::require_loopback`], which says from where). To
/// be on the same device is not enough for what the owner decides: on a phone
/// every other app is.
pub async fn owner_once_there_is_one(State(engine): State<Arc<Engine>>, req: Request, next: Next) -> Response {
    match super::bootstrap::is_owned(&engine).await {
        Ok(false) => next.run(req).await,
        Ok(true) => match crate::federation_peers::require_owner_session(&engine, req.headers()).await {
            Ok(_) => next.run(req).await,
            Err(refused) => refused,
        },
        Err(e) => super::refusal::refuse_detail(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "auth.owner_hint.store_unavailable",
            "This device couldn't read who owns it right now. Try again shortly.",
            e.to_string(),
        ),
    }
}

/// Let the request through for the node's operator.
pub async fn require_operator(State(engine): State<Arc<Engine>>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    match operator(!crate::call_routes::PHONE, &engine, &parts.extensions, &parts.headers).await {
        Ok(()) => next.run(Request::from_parts(parts, body)).await,
        Err(refused) => refused,
    }
}

/// Let the request through from this device itself, a phone too, or for an
/// owner session: what an app does here before anybody has one.
pub async fn require_this_device(State(engine): State<Arc<Engine>>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    match operator(true, &engine, &parts.extensions, &parts.headers).await {
        Ok(()) => next.run(Request::from_parts(parts, body)).await,
        Err(refused) => refused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::ConnectInfo;
    use axum::http::{Extensions, HeaderMap};
    use std::net::SocketAddr;

    /// On a phone every other app asks from the node's own machine.
    #[tokio::test]
    async fn another_app_on_a_phone_is_not_the_operator() {
        let signer = Arc::new(ciris_persist::prelude::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x6A; 32]),
            "operator-gate-test".to_string(),
            None,
            None,
        ));
        let engine = Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"));
        let from = |ip: [u8; 4]| {
            let mut e = Extensions::new();
            e.insert(ConnectInfo(SocketAddr::from((ip, 50_000))));
            e
        };
        let (here, there) = (from([127, 0, 0, 1]), from([192, 168, 1, 9]));
        let none = HeaderMap::new();
        let ok = async |phone: bool, e: &Extensions, h: &HeaderMap| operator(!phone, &engine, e, h).await.is_ok();
        assert!(ok(false, &here, &none).await && ok(true, &here, &none).await, "nobody owns it yet: whoever sets it up");
        assert!(!ok(false, &there, &none).await && !ok(true, &there, &none).await);

        let root = crate::auth::bootstrap::root_cert_from_seed(&serde_json::from_value(serde_json::json!({
            "wa_id": "wa-root-x", "name": "owner", "pubkey": "AAAA",
        })).unwrap()).unwrap();
        crate::auth::store::upsert(&engine, root).await.expect("an owner");
        assert!(ok(false, &here, &none).await, "at a computer, whoever runs it");
        assert!(!ok(true, &here, &none).await, "another app");
        let mut owner = HeaderMap::new();
        let token = crate::auth::session::test_support_issue_session_token("wa-root-x");
        owner.insert("authorization", format!("Bearer {token}").parse().unwrap());
        assert!(ok(true, &here, &owner).await && ok(true, &there, &owner).await, "the owner from anywhere");
    }
}
