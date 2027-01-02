//! Mount-by-proxy router (CIRISServer#80) — fold an out-of-process sibling's HTTP
//! surface onto the node's read-API listener by reverse-proxying a path prefix to
//! an upstream base URL.
//!
//! The motivating case: the CIRISAgent "brain" runs as a sibling service on
//! :8080 (the interim of the agent adoption — see `FSD/CIRISAGENT_ADOPTION.md`),
//! and we want its cognitive endpoints reachable on the node's one read-API
//! (4243) so the client talks to a single port. An [`crate::adapter::Adapter`]
//! (incl. the Python [`crate::py_adapter::PyAdapter`]) returns one of these
//! routers per `{prefix → upstream}` it declares; the composition root merges
//! them onto the read-API router like any other adapter surface.
//!
//! This is a transparent reverse proxy: method, path (verbatim), query, headers
//! (minus `Host`), and body are forwarded to `<upstream><path><?query>`, and the
//! upstream's status/headers/body are returned unchanged.

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
    Router,
};

#[derive(Clone)]
struct ProxyState {
    /// Upstream base URL, no trailing slash (e.g. `http://127.0.0.1:8080`).
    upstream: String,
    client: reqwest::Client,
}

/// Build a [`Router`] that reverse-proxies `prefix` (and everything under it) to
/// `upstream`. Merge the result onto the node's read-API router.
///
/// `prefix` is matched exactly AND as a wildcard subtree: a request to
/// `<prefix>` or `<prefix>/<anything>` is forwarded to `<upstream>` with the
/// original request path preserved verbatim (the upstream sees the same path the
/// client used — no prefix stripping, so the sibling mounts its routes under the
/// same prefix it advertises).
pub fn reverse_proxy_router(prefix: &str, upstream: &str) -> Router {
    let state = ProxyState {
        upstream: upstream.trim_end_matches('/').to_string(),
        client: reqwest::Client::new(),
    };
    let prefix = format!("/{}", prefix.trim_matches('/'));
    Router::new()
        .route(&prefix, any(proxy))
        .route(&format!("{prefix}/{{*rest}}"), any(proxy))
        .with_state(state)
}

/// 0.6 rev 21 (CIRISServer#917): reverse-proxy only the WRITE methods
/// (`POST`, `PUT`, `PATCH`, `DELETE`) of each exact `path` to `upstream`, for a
/// prefix the node splits by method (`/v1/memory`: `GET` is the node's own read,
/// writes are the brain's). Merge beside the node's `GET` routes on the same
/// paths; axum joins the two method sets.
pub fn reverse_proxy_writes(paths: &[&str], upstream: &str) -> Router {
    let state = ProxyState {
        upstream: upstream.trim_end_matches('/').to_string(),
        client: reqwest::Client::new(),
    };
    let mut r = Router::new();
    for p in paths {
        r = r.route(p, axum::routing::post(proxy).put(proxy).patch(proxy).delete(proxy));
    }
    r.with_state(state)
}

/// The header a node puts on every request it forwards to its brain. A
/// request that comes back to the node carrying it was bounced by the brain
/// (an agent that still forwards unknown paths to the node): it is answered
/// 404 here instead of being forwarded again, so the two never loop.
pub const FORWARDED_BY: &str = "x-ciris-forwarded-by";

/// The brain fallback: every request the node does not serve itself (no
/// route, or a route without that method) goes to the brain at `upstream`,
/// streamed both ways, a WebSocket upgrade included ([`BrainProxy`]).
///
/// Until 0.7.4 the node forwarded only the prefixes the brain declared, and a
/// prefix that overlapped a node route was refused at boot so the node's route
/// could not shadow the brain's. So a brain route in a namespace the node also
/// serves (`/v1/setup/llm`, `/v1/system/llm`, users) could never be declared,
/// and the app had to reach the brain on its own port. The node serves its own
/// routes first by construction (axum matches them before the fallback), so a
/// fallback needs no list and has nothing to shadow.
/// The word a node names in `features` of `GET /v1/federation/conformance`
/// while it passes the routes it does not serve to a folded agent: the app
/// sends every route to the node's port when it reads it (CIRISClient#587
/// gates on the word, never on the version).
pub const FEATURE_FORWARDS_AGENT: &str = "node:forwards-agent-routes";

static FORWARDS_AGENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Say whether this serve passes unserved routes to a folded agent (set when
/// the fallback is mounted; a serve without an agent leaves it false).
pub fn set_forwards_agent(on: bool) {
    FORWARDS_AGENT.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this serve passes unserved routes to a folded agent.
#[must_use]
pub fn forwards_agent() -> bool {
    FORWARDS_AGENT.load(std::sync::atomic::Ordering::Relaxed)
}

static BRAIN_IN_PROCESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Say whether this serve's brain runs in this process
/// ([`crate::adapter::LocalBrain`]). Its working directory is then this one's,
/// which is what the data routes ask before they say which places a reset
/// could not check.
pub fn set_brain_in_process(on: bool) {
    BRAIN_IN_PROCESS.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this serve's brain runs in this process.
#[must_use]
pub fn brain_in_process() -> bool {
    BRAIN_IN_PROCESS.load(std::sync::atomic::Ordering::Relaxed)
}

/// **The way to this serve's brain**: the address of a brain that listens for
/// itself, or the router of a brain in this process
/// ([`crate::adapter::LocalBrain::router`]). Everything the node passes to its
/// brain goes through one of these (the fallback, the memory writes, the drawn
/// graph), so a brain in this process is asked what a brain at an address is
/// asked, and refused what it is refused.
#[derive(Clone)]
pub enum BrainDoor {
    /// A brain at an address (the Python agent's own listener).
    Upstream(BrainProxy),
    /// A brain in this process.
    Here(Router),
}

impl BrainDoor {
    /// The door to a brain at `upstream` (e.g. `http://127.0.0.1:8080`).
    #[must_use]
    pub fn upstream(upstream: &str) -> Self {
        Self::Upstream(BrainProxy::new(upstream))
    }

    /// The door to a brain in this process, whose whole surface is `router`.
    #[must_use]
    pub fn here(router: Router) -> Self {
        Self::Here(router)
    }

    /// Pass one request to the brain.
    ///
    /// For a brain in this process the two refusals of [`proxy`] are kept. A
    /// request that carries [`FORWARDED_BY`] reaches no brain: nothing in this
    /// process puts the header on, so it is the caller's own, and
    /// [`UntilOwned`] lets such a request through on the strength of it. A path
    /// that hides a plain character behind a percent sign is answered the same
    /// 404. The headers that name a signed-in person are removed.
    pub async fn forward(self, mut req: Request) -> Response {
        match self {
            Self::Upstream(p) => p.forward(req).await,
            Self::Here(router) => {
                if req.headers().contains_key(FORWARDED_BY) || hides_plain_characters(req.uri().path()) {
                    return (StatusCode::NOT_FOUND, "no such route on this node or its brain").into_response();
                }
                for name in CLAIMED_IDENTITY {
                    req.headers_mut().remove(name);
                }
                use tower::ServiceExt as _;
                match router.oneshot(req).await {
                    Ok(r) => r,
                    Err(e) => match e {},
                }
            }
        }
    }

    /// Pass one request to the brain (the fallback's handler), unless `gate`
    /// refuses it.
    pub async fn forward_once_owned(self, gate: Option<UntilOwned>, req: Request) -> Response {
        if let Some(g) = &gate {
            if let Some(no) = g.refuses(&req).await {
                return no;
            }
        }
        self.forward(req).await
    }
}

#[derive(Clone)]
pub struct BrainProxy(ProxyState);

impl BrainProxy {
    /// The brain at `upstream` (e.g. `http://127.0.0.1:8080`).
    #[must_use]
    pub fn new(upstream: &str) -> Self {
        Self(ProxyState {
            upstream: upstream.trim_end_matches('/').to_string(),
            client: reqwest::Client::builder()
                .redirect(agent_only_redirects(upstream))
                .build()
                .unwrap_or_default(),
        })
    }

    /// Forward one request.
    pub async fn forward(self, req: Request) -> Response {
        proxy(State(self.0), req).await
    }

    /// Forward one request (the fallback's handler), unless `gate` refuses it.
    pub async fn forward_once_owned(self, gate: Option<UntilOwned>, req: Request) -> Response {
        if let Some(g) = &gate {
            if let Some(no) = g.refuses(&req).await {
                return no;
            }
        }
        self.forward(req).await
    }
}

/// **Before anybody owns it, a node that listens on this device only hands its
/// agent nothing but what this device asks itself.** An agent nobody owns yet
/// answers its setup to whoever comes, and the node puts its own `Host` in, so
/// the agent cannot see that a page asked by a name that was turned to
/// 127.0.0.1. The node sees it: [`crate::caller_address::is_own_device`], the
/// rule of its own setup doors.
///
/// Not where the node listens for others too (a server set up from another
/// machine), and not once it is owned: then the owner's session decides.
#[derive(Clone)]
pub struct UntilOwned {
    engine: std::sync::Arc<ciris_persist::prelude::Engine>,
    /// Seen once, true for this run: a reset ends the process.
    owned: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl UntilOwned {
    /// `None` where the node listens for others too.
    #[must_use]
    pub fn new(engine: std::sync::Arc<ciris_persist::prelude::Engine>, listens_on: std::net::SocketAddr) -> Option<Self> {
        listens_on.ip().to_canonical().is_loopback().then(|| Self { engine, owned: std::sync::Arc::default() })
    }

    /// The refusal, when this request must not reach the agent now. The request
    /// is looked at before the store is asked, so the answer borrows nothing of
    /// it (a body is not `Sync`).
    ///
    /// A request this node or its agent passed on before is not this rule's: it
    /// goes to no agent again, [`proxy`] answers that nobody has the page. (The
    /// agent hands what it does not serve back to its node and says for whom, so
    /// this device's own question read as a stranger's.)
    pub fn refuses(&self, req: &Request) -> impl std::future::Future<Output = Option<Response>> + Send + 'static {
        let goes_on = req.headers().contains_key(FORWARDED_BY) || crate::auth::loopback::caller_is_loopback(req.extensions(), req.headers());
        let gate = self.clone();
        async move { gate.refuses_a_caller(goes_on).await }
    }

    async fn refuses_a_caller(&self, goes_on: bool) -> Option<Response> {
        use std::sync::atomic::Ordering::Relaxed;
        if goes_on || self.owned.load(Relaxed) {
            return None;
        }
        if matches!(crate::auth::bootstrap::is_owned(&self.engine).await, Ok(true)) {
            self.owned.store(true, Relaxed);
            return None;
        }
        Some(crate::auth::refusal::refuse(
            StatusCode::FORBIDDEN,
            "auth.loopback_only",
            "This can only be done on the device itself, not over the network.",
        ))
    }

    /// The same before a router that passes declared prefixes to the agent.
    pub async fn layer(State(gate): State<Option<Self>>, req: Request, next: axum::middleware::Next) -> Response {
        if let Some(g) = &gate {
            if let Some(no) = g.refuses(&req).await {
                return no;
            }
        }
        next.run(req).await
    }
}

/// Headers with which a proxy in front of the AGENT says who signed in there
/// (Home Assistant's ingress). Such a proxy talks to the agent's own port and
/// never to this one, so one that comes through here is the caller's own claim.
const CLAIMED_IDENTITY: [&str; 4] = ["x-remote-user-id", "x-remote-user-name", "x-remote-user-display-name", "x-ingress-path"];

/// Whether `path` hides a letter, a digit, `-`, `.` or `_` behind a percent
/// sign. None of them ever needs it (RFC 3986, 2.3), and the agent decodes the
/// path before it looks for its route while this node's routes match it as
/// sent: `/v1/x%2Dy` would pass by the node's own `/v1/x-y` and the check on it.
/// `~` is let through: some libraries do write `%7E`.
fn hides_plain_characters(path: &str) -> bool {
    let b = path.as_bytes();
    b.iter().enumerate().filter(|(_, c)| **c == b'%').any(|(i, _)| {
        let hex = b.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        hex.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
    })
}

/// A redirect of the agent's is followed on the agent alone: to another host it
/// would carry the caller's session along (CIRISServer#1113, 10).
fn agent_only_redirects(upstream: &str) -> reqwest::redirect::Policy {
    let agent = reqwest::Url::parse(upstream).ok().map(|u| u.origin());
    reqwest::redirect::Policy::custom(move |a| {
        if a.previous().len() < 5 && agent.as_ref() == Some(&a.url().origin()) {
            a.follow()
        } else {
            a.stop()
        }
    })
}

async fn proxy(State(st): State<ProxyState>, req: Request) -> Response {
    if req.headers().contains_key(FORWARDED_BY) || hides_plain_characters(req.uri().path()) {
        return (StatusCode::NOT_FOUND, "no such route on this node or its brain").into_response();
    }
    let is_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws {
        return proxy_ws(st, req).await;
    }
    let path = req.uri().path().to_string();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let url = format!("{}{}{}", st.upstream, path, query);
    let method = req.method().clone();

    // Forward all request headers except Host (reqwest sets the upstream Host).
    let mut fwd_headers = req.headers().clone();
    fwd_headers.remove(header::HOST);
    for name in CLAIMED_IDENTITY {
        fwd_headers.remove(name);
    }
    fwd_headers.insert(FORWARDED_BY, header::HeaderValue::from_static("node"));

    // Streamed both ways: a request body is passed on as it arrives, and the
    // response body as the upstream sends it. A server-sent event stream (the
    // brain's reasoning stream) or a long download reaches the client as it
    // happens; buffering held each one until it ended.
    let body = reqwest::Body::wrap_stream(req.into_body().into_data_stream());
    let upstream_resp = st
        .client
        .request(method, &url)
        .headers(fwd_headers)
        .body(body)
        .send()
        .await;

    let resp = match upstream_resp {
        Ok(r) => r,
        Err(e) => return agent_not_answering(not_reached(&st.upstream, &path, e)),
    };

    let status = resp.status();
    let resp_headers: HeaderMap = resp.headers().clone();

    let mut builder = Response::builder().status(status);
    // Headers that describe the UPSTREAM HOP, not the resource, must not be
    // republished as this node's own:
    //  - the RFC 9110 §7.6.1 connection-specific set (Connection + everything
    //    it governs) describes the proxy↔upstream connection, and copying it
    //    onto a re-framed body corrupts framing (the original two-entry list
    //    existed for exactly that);
    //  - `Date` and `Server` are the RESPONDER's stamps. A folded node was
    //    republishing the brain's `date` and `server: uvicorn` as its own —
    //    two `Date`s on one response once the node's stack adds its own header
    //    (the mirror of the agent-side duplicate-Date finding), and a Rust
    //    node introducing itself as a Python server.
    const SKIP: &[header::HeaderName] = &[
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::TE,
        header::TRAILER,
        header::UPGRADE,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::DATE,
        header::SERVER,
    ];
    for (k, v) in resp_headers.iter() {
        // `Keep-Alive` and `Proxy-Connection` are connection-specific too but
        // predate the constants table — matched by name.
        if SKIP.contains(k) || k == "keep-alive" || k == "proxy-connection" {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder
        .body(Body::from_stream(resp.bytes_stream()))
        .unwrap_or_else(|e| agent_answer_not_passed(format!("re-frame upstream response: {e}")))
}

/// A WebSocket upgrade, relayed to the same path on the upstream: each
/// message is passed on as it comes, both ways, until either side closes.
async fn proxy_ws(st: ProxyState, req: Request) -> Response {
    use axum::extract::{ws::WebSocketUpgrade, FromRequestParts};
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message as TMsg};
    let path_q = req.uri().path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".into());
    let ws_url = format!(
        "{}{}",
        st.upstream.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1),
        path_q
    );
    // For a log line: the names of the query, never their values.
    let asked = format!("{}{}", st.upstream, crate::http_log::shown(req.uri()));
    let headers = req.headers().clone();
    let (mut parts, _body) = req.into_parts();
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    let mut up_req = match ws_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => return agent_not_answering(format!("websocket upstream {asked}: {e}")),
    };
    // The caller's credentials and the app's subprotocol go with it; the
    // handshake's own headers are the client library's to write.
    for name in [header::AUTHORIZATION, header::COOKIE, header::SEC_WEBSOCKET_PROTOCOL, header::ORIGIN] {
        if let Some(v) = headers.get(&name) {
            up_req.headers_mut().insert(name, v.clone());
        }
    }
    up_req.headers_mut().insert(FORWARDED_BY, header::HeaderValue::from_static("node"));
    let upstream = match tokio_tungstenite::connect_async(up_req).await {
        Ok((s, _)) => s,
        Err(e) => return agent_not_answering(format!("websocket upstream {asked}: {e}")),
    };
    upgrade.on_upgrade(move |client| async move {
        use axum::extract::ws::Message as AMsg;
        let (mut c_tx, mut c_rx) = client.split();
        let (mut u_tx, mut u_rx) = upstream.split();
        let to_up = async {
            while let Some(Ok(m)) = c_rx.next().await {
                let m = match m {
                    AMsg::Text(t) => TMsg::Text(t.as_str().into()),
                    AMsg::Binary(b) => TMsg::Binary(b),
                    AMsg::Ping(b) => TMsg::Ping(b),
                    AMsg::Pong(b) => TMsg::Pong(b),
                    AMsg::Close(_) => break,
                };
                if u_tx.send(m).await.is_err() {
                    break;
                }
            }
            let _ = u_tx.close().await;
        };
        let to_client = async {
            while let Some(Ok(m)) = u_rx.next().await {
                let m = match m {
                    TMsg::Text(t) => AMsg::Text(t.as_str().into()),
                    TMsg::Binary(b) => AMsg::Binary(b),
                    TMsg::Ping(b) => AMsg::Ping(b),
                    TMsg::Pong(b) => AMsg::Pong(b),
                    TMsg::Close(_) | TMsg::Frame(_) => break,
                };
                if c_tx.send(m).await.is_err() {
                    break;
                }
            }
            let _ = c_tx.close().await;
        };
        tokio::select! { () = to_up => {}, () = to_client => {} }
    })
}

/// The agent could not be reached (CIRISServer#1055). The body is the node's
/// refusal shape with fixed English and a stable id: it carries nothing from
/// the agent's address or the HTTP client's error, because this answer goes
/// to any caller of the read API while the agent is down, and the app needs
/// an id to tell "this device is up, its assistant is not" in the reader's
/// language. The whole cause stays in the node's own log.
fn agent_not_answering(cause: String) -> Response {
    tracing::warn!(error = %cause, "reverse proxy");
    crate::auth::refusal::refuse(
        StatusCode::BAD_GATEWAY,
        "proxy.agent_not_answering",
        "The AI assistant on this device isn't answering right now.",
    )
}

/// The agent answered, but the node could not pass the answer on
/// (CIRISServer#1055): told apart from [`agent_not_answering`] because the
/// agent is up and a retry may succeed. Same shape, same rule on the body.
fn agent_answer_not_passed(cause: String) -> Response {
    tracing::warn!(error = %cause, "reverse proxy");
    crate::auth::refusal::refuse(
        StatusCode::BAD_GATEWAY,
        "proxy.agent_answer_not_passed",
        "The AI assistant answered, but this device couldn't pass the answer on.",
    )
}

/// Why the agent was not reached, for the log: the path that was asked and
/// the cause. A query can carry a sign-in's code or a token, and a client
/// error prints the whole address it asked, so both leave it out.
fn not_reached(upstream: &str, path: &str, e: reqwest::Error) -> String {
    format!("upstream {upstream}{path}: {}", e.without_url())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, routing::post, Json};

    /// The line about an agent that is not reached names the path and no
    /// value of the query.
    #[tokio::test]
    async fn an_agent_not_reached_is_logged_without_the_query() {
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
            format!("http://{}", l.local_addr().expect("its address"))
        };
        let e = reqwest::Client::new()
            .get(format!("{closed}/v1/auth/callback?code=SECRET"))
            .send()
            .await
            .expect_err("nobody listens");
        assert!(e.to_string().contains("SECRET"), "the client's own text no longer names the address: {e}");
        let line = not_reached(&closed, "/v1/auth/callback", e);
        assert!(line.starts_with(&format!("upstream {closed}/v1/auth/callback: ")), "{line}");
        assert!(!line.contains("SECRET"), "{line}");
    }

    // Spin a tiny upstream + the proxy in front of it, then drive a real request
    // through the proxy and assert it reached the upstream with path + body intact.
    #[tokio::test]
    async fn proxies_method_path_and_body_to_upstream() {
        // Upstream: echoes the path on GET, echoes the JSON body on POST.
        let upstream = Router::new()
            .route("/v1/agent/ping", get(|| async { "pong" }))
            .route(
                "/v1/agent/echo",
                post(|Json(v): Json<serde_json::Value>| async move { Json(v) }),
            );
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(up_listener, upstream).await.unwrap() });

        // Proxy: forward /v1/agent/* to the upstream.
        let app = reverse_proxy_router("/v1/agent", &format!("http://{up_addr}"));
        let px_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let px_addr = px_listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(px_listener, app).await.unwrap() });

        let client = reqwest::Client::new();

        // GET through the proxy reaches the upstream path verbatim.
        let r = client
            .get(format!("http://{px_addr}/v1/agent/ping"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "pong");

        // POST body is forwarded and echoed back.
        let r = client
            .post(format!("http://{px_addr}/v1/agent/echo"))
            .json(&serde_json::json!({"k": "v"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({"k": "v"})
        );
    }

    #[test]
    fn a_path_that_hides_plain_characters_is_told() {
        for hidden in ["/v1/system/local%2Dshutdown", "/v1/%6cocal", "/a%2Eb", "/a%5fb", "/a/%30"] {
            assert!(hides_plain_characters(hidden), "{hidden}");
        }
        for plain in ["/v1/system/status", "/v1/chat/urn%3Aietf%3Aparams", "/a%20b", "/a%2Fb", "/a%7Eb", "/a%C3%A4", "/a%", "/a%2", "/a%zz"] {
            assert!(!hides_plain_characters(plain), "{plain}");
        }
    }

    /// What a caller claims about who they are at the agent's own proxy never
    /// goes through, a hidden spelling is no route, and a redirect stays with
    /// the agent.
    #[tokio::test]
    async fn a_strangers_claims_and_spellings_do_not_reach_the_agent() {
        use axum::routing::{get, post};
        let brain = Router::new()
            .route("/v1/who", get(|h: HeaderMap| async move { h.keys().map(|k| k.as_str().to_owned()).collect::<Vec<_>>().join(",") }))
            .route("/v1/stop-it", post(|| async { "stopped" }))
            .route("/v1/away", get(|| async { (StatusCode::TEMPORARY_REDIRECT, [("location", "http://other.invalid/x")]) }));
        let bl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bl.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(bl, brain).await.unwrap() });
        let p = BrainProxy::new(&format!("http://{addr}"));
        let node = Router::new().fallback(move |req: Request| p.clone().forward(req));
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", nl.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(nl, node).await.unwrap() });
        let c = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let seen = c
            .get(format!("{base}/v1/who"))
            .header("X-Remote-User-Id", "u")
            .header("X-Remote-User-Name", "n")
            .header("X-Remote-User-Display-Name", "d")
            .header("X-Ingress-Path", "/i")
            .header("X-Other", "stays")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(seen.contains("x-other") && seen.contains(FORWARDED_BY), "{seen}");
        for claimed in CLAIMED_IDENTITY {
            assert!(!seen.contains(claimed), "{claimed} went through: {seen}");
        }
        assert_eq!(c.post(format!("{base}/v1/stop-it")).send().await.unwrap().status(), 200, "premise: the agent's route");
        assert_eq!(c.post(format!("{base}/v1/stop%2Dit")).send().await.unwrap().status(), 404);
        assert_eq!(c.get(format!("{base}/v1/away")).send().await.unwrap().status(), 307, "handed back, not followed");
    }

    /// CIRISServer#1055: with the agent unreachable, the 502 is JSON in the
    /// refusal shape with a stable id, and the body holds neither the agent's
    /// address nor the path the caller asked for.
    #[tokio::test]
    async fn an_unreachable_agent_answers_a_refusal_without_its_address() {
        // A port nothing listens on: bind, read the address, drop the listener.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let brain = BrainProxy::new(&format!("http://{dead_addr}"));
        let node = Router::new().fallback(move |req: Request| brain.clone().forward(req));
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_addr = nl.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(nl, node).await.unwrap() });

        let r = reqwest::Client::new()
            .get(format!("http://{node_addr}/v1/scheduler/tasks?limit=50"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 502);
        let ct = r.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
        assert!(ct.starts_with("application/json"), "content-type {ct}");
        let text = r.text().await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).expect("the 502 is JSON");
        assert_eq!(v["reason_id"], "proxy.agent_not_answering");
        assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()));
        for leak in [dead_addr.to_string(), "127.0.0.1".to_owned(), "/v1/scheduler".to_owned(), "upstream".to_owned()] {
            assert!(!text.contains(&leak), "the body carries {leak:?}: {text}");
        }
    }

    /// THE BRAIN FALLBACK, end to end over real sockets: a "node" with two
    /// routes of its own, the fallback to a "brain" behind it.
    #[tokio::test]
    async fn the_node_passes_every_route_it_does_not_serve_to_the_brain() {
        use axum::extract::ws::{Message as AMsg, WebSocketUpgrade};
        use futures_util::{SinkExt, StreamExt};
        // The brain: a route in a namespace the node shares, the same path
        // the node serves (it must never answer it), a slow event stream, a
        // WebSocket echo, and a catch-all that bounces unknown paths back to
        // the node the way an agent's node proxy does.
        let node_slot: std::sync::Arc<std::sync::OnceLock<String>> = Default::default();
        let ns = std::sync::Arc::clone(&node_slot);
        let brain = Router::new()
            .route("/v1/setup/llm", axum::routing::put(|body: String| async move { format!("brain llm {body}") }))
            .route("/v1/setup/status", get(|| async { "brain status (must not be reached)" }))
            .route(
                "/v1/system/runtime/reasoning-stream",
                get(|| async {
                    let s = futures_util::stream::unfold(0u8, |n| async move {
                        if n >= 3 {
                            return None;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        Some((Ok::<_, std::convert::Infallible>(format!("data: {n}\n\n")), n + 1))
                    });
                    Response::builder()
                        .header(header::CONTENT_TYPE, "text/event-stream")
                        .body(Body::from_stream(s))
                        .unwrap()
                }),
            )
            .route(
                "/v1/agent/stream",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut s| async move {
                        while let Some(Ok(AMsg::Text(t))) = s.next().await {
                            let _ = s.send(AMsg::Text(format!("echo {t}").into())).await;
                        }
                    })
                }),
            )
            .fallback(move |req: Request| {
                let ns = std::sync::Arc::clone(&ns);
                async move {
                    // Bounce to the node, carrying every header it was given.
                    let url = format!("{}{}", ns.get().unwrap(), req.uri().path());
                    let mut h = req.headers().clone();
                    h.remove(header::HOST);
                    let r = reqwest::Client::new().get(url).headers(h).send().await.unwrap();
                    (StatusCode::from_u16(r.status().as_u16()).unwrap(), r.text().await.unwrap()).into_response()
                }
            });
        let bl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let brain_url = format!("http://{}", bl.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(bl, brain).await.unwrap() });

        // The node: its own GET at a path the brain also has, and its own GET
        // where the brain has a PUT.
        let (fa, fb) = (BrainProxy::new(&brain_url), BrainProxy::new(&brain_url));
        let node = Router::new()
            .route("/v1/setup/status", get(|| async { "node status" }))
            .route("/v1/setup/llm", get(|| async { "node llm read" }))
            .fallback(move |req: Request| fa.clone().forward(req))
            .method_not_allowed_fallback(move |req: Request| fb.clone().forward(req));
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_url = format!("http://{}", nl.local_addr().unwrap());
        node_slot.set(node_url.clone()).unwrap();
        tokio::spawn(async move { axum::serve(nl, node).await.unwrap() });
        let http = reqwest::Client::new();

        // 1. The node's own route answers, never the brain's.
        assert_eq!(http.get(format!("{node_url}/v1/setup/status")).send().await.unwrap().text().await.unwrap(), "node status");
        // 2. A brain route under a path the node serves with another method.
        let r = http.put(format!("{node_url}/v1/setup/llm")).body("key").send().await.unwrap();
        assert_eq!(r.text().await.unwrap(), "brain llm key");
        assert_eq!(http.get(format!("{node_url}/v1/setup/llm")).send().await.unwrap().text().await.unwrap(), "node llm read");
        // 3. A stream reaches the client as it is sent, not when it ends.
        let t0 = std::time::Instant::now();
        let mut s = http.get(format!("{node_url}/v1/system/runtime/reasoning-stream")).send().await.unwrap().bytes_stream();
        let first = s.next().await.unwrap().unwrap();
        let first_at = t0.elapsed();
        assert!(String::from_utf8_lossy(&first).contains("data: 0"), "{first:?}");
        assert!(first_at < std::time::Duration::from_millis(800), "the first event waited for the end: {first_at:?}");
        let mut rest = Vec::new();
        while let Some(c) = s.next().await {
            rest.extend_from_slice(&c.unwrap());
        }
        assert!(String::from_utf8_lossy(&rest).contains("data: 2"));
        // 4. A WebSocket on the brain, through the node, both ways.
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("{}/v1/agent/stream", node_url.replacen("http", "ws", 1)))
            .await
            .expect("the upgrade passes through the node");
        ws.send(tokio_tungstenite::tungstenite::Message::Text("hi".into())).await.unwrap();
        let back = ws.next().await.unwrap().unwrap();
        assert_eq!(back.to_text().unwrap(), "echo hi");
        // 5. A path neither serves: the brain bounces it to the node, which
        //    answers 404 instead of forwarding it again.
        let r = http.get(format!("{node_url}/v1/nowhere")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 404);
    }

    /// A page whose name was turned to 127.0.0.1 asks an agent nobody owns yet:
    /// it is told no, whatever it writes into its headers. The device itself is
    /// let through, and so is everybody once the node has an owner, for then the
    /// session decides. A node that listens for others too is not touched.
    #[tokio::test]
    async fn before_anybody_owns_it_only_this_device_reaches_the_agent() {
        use axum::extract::ConnectInfo;
        use std::sync::Arc;
        use tower::ServiceExt as _;
        let brain = Router::new().route("/v1/setup/llm", get(|| async { "the agent's setup" }).post(|| async { "set" }));
        let bl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = format!("http://{}", bl.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(bl, brain).await.unwrap() });
        let signer = Arc::new(ciris_persist::prelude::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x5D; 32]),
            "until-owned-test".to_string(),
            None,
            None,
        ));
        let engine = Arc::new(ciris_persist::prelude::Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"));
        assert!(UntilOwned::new(Arc::clone(&engine), "0.0.0.0:4243".parse().unwrap()).is_none(), "listens for others too");
        let gate = UntilOwned::new(Arc::clone(&engine), "127.0.0.1:4243".parse().unwrap());
        assert!(gate.is_some());
        let p = BrainProxy::new(&up);
        let g = gate.clone();
        let node = Router::new()
            .fallback(move |req: Request| p.clone().forward_once_owned(g.clone(), req))
            .merge(reverse_proxy_router("/v1/setup", &up).layer(axum::middleware::from_fn_with_state(gate, UntilOwned::layer)));
        let ask = |method: &'static str, headers: &'static [(&'static str, &'static str)]| {
            let node = node.clone();
            async move {
                let mut b = axum::http::Request::builder().method(method).uri("/v1/setup/llm");
                for (k, v) in headers {
                    b = b.header(*k, *v);
                }
                let mut req = b.body(Body::empty()).unwrap();
                req.extensions_mut().insert(ConnectInfo("127.0.0.1:5000".parse::<std::net::SocketAddr>().unwrap()));
                node.oneshot(req).await.unwrap().status().as_u16()
            }
        };
        let page: &[(&str, &str)] = &[("host", "page.example:4243")];
        let page_in_disguise: &[(&str, &str)] = &[("host", "page.example:4243"), ("x-forwarded-for", "127.0.0.1")];
        let other_page: &[(&str, &str)] = &[("host", "127.0.0.1:4243"), ("origin", "https://page.example")];
        let own: &[(&str, &str)] = &[("host", "127.0.0.1:4243")];
        let back_from_the_agent: &[(&str, &str)] = &[("host", "127.0.0.1:4243"), ("x-forwarded-for", "127.0.0.1"), (FORWARDED_BY, "node")];
        let page_that_says_so: &[(&str, &str)] = &[("host", "page.example:4243"), (FORWARDED_BY, "node")];
        for m in ["GET", "POST"] {
            for (who, h) in [("a page", page), ("the same in disguise", page_in_disguise), ("another page", other_page)] {
                assert_eq!(ask(m, h).await, 403, "{m} by {who}");
            }
            assert_eq!(ask(m, own).await, 200, "{m} by the device itself");
            // What the agent does not serve comes back from it, with the word that
            // it was passed on: nobody has it. A page that writes the word itself
            // reaches nothing by it.
            for h in [back_from_the_agent, page_that_says_so] {
                assert_eq!(ask(m, h).await, 404, "{m}, passed on before");
            }
        }

        let root = crate::auth::bootstrap::root_cert_from_seed(&serde_json::from_value(serde_json::json!({
            "wa_id": "wa-until-owned", "name": "owner", "pubkey": "AAAA",
        })).unwrap()).unwrap();
        crate::auth::store::upsert(&engine, root).await.expect("an owner");
        assert_eq!(ask("GET", page).await, 200, "owned: the session decides, not the name");
    }
}
