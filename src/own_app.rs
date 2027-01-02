//! **A proof between CIRIS's own app and its node on a phone** (CIRISServer#1185,
//! CIRISAgent#1545).
//!
//! On a phone every installed app reaches `127.0.0.1`, so "from this device" doesn't say
//! "from CIRIS". What another app can't do is read this app's own folder. So at each
//! start, before the port opens, the node writes 32 random bytes as hex into
//! `<home>/own_app.token` ([`TOKEN_FILE`]). The word itself never goes over the port.
//!
//! 1. The app checks the node: `POST /v1/own-app/hello {"app": <64 hex>}` answers
//!    `{"node": <64 hex>, "proof": <64 hex>}`. Something else on the port can't.
//! 2. The app proves itself on a call that has no session: header [`HEADER`] =
//!    `<node>.<proof>`. A `node` number is good once, for [`GOOD_FOR`].
//!
//! Both are HMAC-SHA256 under the 32 bytes, over fields that each have their length in
//! front ([`mac`]). The first field is another one for each direction, so an answer of
//! the node is no proof of the app. The port is in both: something that passes calls on
//! from another port fails.
//!
//! **When it is asked for:** from the first good proof on, for as long as the node runs.
//! So an app that knows the proof closes the door behind it, and one that doesn't isn't
//! locked out. `CIRIS_OWN_APP_PROOF=required` asks for it from the start. Then a caller
//! without one isn't on this device for any gate that asks
//! ([`crate::auth::loopback::caller_is_loopback`]), but for [`OPEN`].
//!
//! On a computer there is none: the person's other programs can read the file there.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// The file in the node's home that holds the word.
pub const TOKEN_FILE: &str = "own_app.token";
/// The header of the app's proof.
pub const HEADER: &str = "x-ciris-own-app";
/// Where the app asks the node for its proof and for a number.
pub const HELLO: &str = "/v1/own-app/hello";
/// The conformance feature word: this node has the proof.
pub const FEATURE: &str = "own-app:proof";

/// The first field of the node's proof.
const OF_NODE: &str = "ciris-own-app/1 node";
/// The first field of the app's proof.
const OF_APP: &str = "ciris-own-app/1 app";
/// How long a number is good.
const GOOD_FOR: Duration = Duration::from_secs(30);
/// The most numbers that are good at a time: another app that asks for many pushes out
/// the oldest, and ours asks again.
const MOST_NUMBERS: usize = 1024;
/// The largest body a proof covers.
const BODY_MAX: usize = 2 << 20;
/// How often it is looked whether the file is still there.
const LOOK: Duration = Duration::from_secs(5);

/// What stays open to every caller on the device, each with its reason.
const OPEN: &[(&str, &str)] = &[
    ("/v1/setup/status", "says whether the node has an owner, which everybody may ask"),
    (HELLO, "is where the proof begins"),
];

/// The proof of one run of the node.
pub struct OwnApp {
    word: [u8; 32],
    /// The port the app asks on, as decimal text.
    port: String,
    file: PathBuf,
    /// The numbers given out and not used yet.
    numbers: Mutex<HashMap<String, Instant>>,
    /// A proof is asked for.
    asked: AtomicBool,
}

static HERE: RwLock<Option<Arc<OwnApp>>> = RwLock::new(None);

/// The proof of the node that runs in this process, where there is one.
#[must_use]
pub fn here() -> Option<Arc<OwnApp>> {
    HERE.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// HMAC-SHA256 over `fields`, each with its length in front (4 bytes, big endian).
fn mac(word: &[u8; 32], fields: &[&str]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(word).expect("a key of any length");
    for f in fields {
        m.update(&u32::try_from(f.len()).unwrap_or(u32::MAX).to_be_bytes());
        m.update(f.as_bytes());
    }
    m
}

/// 64 lower-case hex digits.
fn is_number(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random() -> [u8; 32] {
    use ring::rand::SecureRandom as _;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut b).expect("the system's random numbers");
    b
}

impl OwnApp {
    fn new(word: [u8; 32], port: u16, file: PathBuf) -> Self {
        Self { word, port: port.to_string(), file, numbers: Mutex::default(), asked: AtomicBool::new(false) }
    }

    /// A number for the app, and the node's proof over both.
    fn hello(&self, app: &str) -> (String, String) {
        let node = hex::encode(random());
        let mut numbers = self.numbers.lock().unwrap_or_else(PoisonError::into_inner);
        numbers.retain(|_, at| at.elapsed() < GOOD_FOR);
        if numbers.len() >= MOST_NUMBERS {
            if let Some(oldest) = numbers.iter().min_by_key(|(_, at)| **at).map(|(n, _)| n.clone()) {
                numbers.remove(&oldest);
            }
        }
        numbers.insert(node.clone(), Instant::now());
        let proof = mac(&self.word, &[OF_NODE, &self.port, app, &node]).finalize().into_bytes();
        (node, hex::encode(proof))
    }

    /// Whether `header` is the app's proof for this call. Its number is used up either way.
    fn holds(&self, header: &str, method: &str, path: &str, body: &[u8]) -> bool {
        let Some((node, proof)) = header.split_once('.') else { return false };
        let (true, Ok(proof)) = (is_number(node), hex::decode(proof)) else { return false };
        let given = self.numbers.lock().unwrap_or_else(PoisonError::into_inner).remove(node);
        if given.is_none_or(|at| at.elapsed() >= GOOD_FOR) {
            return false;
        }
        let body = hex::encode(Sha256::digest(body));
        mac(&self.word, &[OF_APP, &self.port, node, method, path, &body]).verify_slice(&proof).is_ok()
    }

    fn written(&self) -> bool {
        std::fs::read(&self.file).is_ok_and(|b| b == hex::encode(self.word).as_bytes())
    }
}

/// **Write the word and ask for it from now on**, on a phone. Called before the port
/// opens. Where the file can't be written there is no proof, and the log says so.
pub fn install(home: &Path, port: u16) {
    let setting = std::env::var("CIRIS_OWN_APP_PROOF").unwrap_or_default();
    *HERE.write().unwrap_or_else(PoisonError::into_inner) = None;
    if !crate::call_routes::PHONE && setting.is_empty() {
        return;
    }
    let one = Arc::new(OwnApp::new(random(), port, home.join(TOKEN_FILE)));
    if let Err(e) = crate::wake::write_private(&one.file, hex::encode(one.word).as_bytes()) {
        tracing::error!(error = %e, "own app: the word can't be written, so other apps on this device are not told apart from CIRIS");
        return;
    }
    one.asked.store(setting == "required", Relaxed);
    *HERE.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&one));
    tokio::spawn(watch(one));
}

/// The app's data was cleared while the node runs: nothing it holds is anybody's any
/// more, and the app can't check it. It stops.
async fn watch(one: Arc<OwnApp>) {
    loop {
        tokio::time::sleep(LOOK).await;
        if here().is_none_or(|now| !Arc::ptr_eq(&now, &one)) {
            return;
        }
        if !one.written() {
            crate::node_control::request_shutdown_from("own_app.token is gone: the app's data was cleared");
            return;
        }
    }
}

/// On a request that came without the proof while one is asked for.
#[derive(Clone, Copy)]
struct Unproved;

/// Whether a request lacks the proof that is asked for.
#[must_use]
pub fn lacks_proof(ext: &axum::http::Extensions) -> bool {
    ext.get::<Unproved>().is_some()
}

/// The answer to a caller who is on the device and isn't CIRIS's own app.
pub fn refused() -> Response {
    crate::auth::refusal::refuse(
        StatusCode::FORBIDDEN,
        "own_app.proof_missing",
        "Only the CIRIS app on this device can do this.",
    )
}

/// The layer over every route.
pub async fn layer(req: Request, next: Next) -> Response {
    match here() {
        Some(one) => judge(&one, req, next).await,
        None => next.run(req).await,
    }
}

async fn judge(one: &OwnApp, mut req: Request, next: Next) -> Response {
    let Some(header) = req.headers().get(HEADER).cloned() else {
        if one.asked.load(Relaxed) && !OPEN.iter().any(|(p, _)| *p == req.uri().path()) {
            req.extensions_mut().insert(Unproved);
        }
        return next.run(req).await;
    };
    let (parts, body) = req.into_parts();
    let Ok(body) = to_bytes(body, BODY_MAX).await else {
        return crate::auth::refusal::refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "own_app.too_large",
            "This is too large to be sent this way.",
        );
    };
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    if !header.to_str().is_ok_and(|h| one.holds(h, parts.method.as_str(), path, &body)) {
        return refused();
    }
    if !one.asked.swap(true, Relaxed) {
        tracing::info!("own app: CIRIS's app proved itself; from now on other apps on this device are told apart");
    }
    next.run(Request::from_parts(parts, Body::from(body))).await
}

#[derive(serde::Deserialize)]
struct Hello {
    app: String,
}

async fn hello(Json(h): Json<Hello>) -> Response {
    let Some(one) = here() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_number(&h.app) {
        return crate::auth::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "own_app.bad_number",
            "`app` is 32 random bytes as 64 lower-case hex digits.",
        );
    }
    let (node, proof) = one.hello(&h.app);
    Json(serde_json::json!({ "node": node, "proof": proof })).into_response()
}

/// `POST /v1/own-app/hello`, for a caller on this device.
pub fn router() -> Router {
    Router::new()
        .route(HELLO, post(hello))
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "/v1/system/local-shutdown";

    fn one() -> OwnApp {
        OwnApp::new([7; 32], 4243, PathBuf::from("/nonexistent/own_app.token"))
    }

    fn proof(o: &OwnApp, fields: &[&str]) -> String {
        hex::encode(mac(&o.word, fields).finalize().into_bytes())
    }

    fn of_app(o: &OwnApp, port: &str, node: &str, method: &str, path: &str, body: &[u8]) -> String {
        let body = hex::encode(Sha256::digest(body));
        format!("{node}.{}", proof(o, &[OF_APP, port, node, method, path, &body]))
    }

    /// The example the app and the agent build against (CIRISServer#1185). If this
    /// changes, every app has to change with it.
    #[test]
    fn the_published_example() {
        let o = one();
        let (app, node) = ("ab".repeat(32), "cd".repeat(32));
        assert_eq!(proof(&o, &[OF_NODE, "4243", &app, &node]), EXAMPLE_NODE);
        assert_eq!(of_app(&o, "4243", &node, "POST", PATH, b"{}"), format!("{node}.{EXAMPLE_APP}"));
    }
    const EXAMPLE_NODE: &str = "c578e7eabe80a37613db805f6cbd09150600b68d02c39eb5c13f3ed4cd57749c";
    const EXAMPLE_APP: &str = "b63d24b4e36aa94433444f76c3e4b2b71ecbcf5a635b30db74f406a4c35ca14b";

    #[test]
    fn a_proof_is_good_once_for_one_call_on_one_port() {
        let o = one();
        let app = "ab".repeat(32);
        let new = || o.hello(&app).0;
        let n = new();
        let good = of_app(&o, "4243", &n, "POST", PATH, b"{}");
        assert!(o.holds(&good, "POST", PATH, b"{}"));
        assert!(!o.holds(&good, "POST", PATH, b"{}"), "a second time");
        for (what, port, method, path, body) in [
            ("another port", "4244", "POST", PATH, &b"{}"[..]),
            ("another method", "4243", "GET", PATH, b"{}"),
            ("another path", "4243", "POST", "/v1/setup/reset-device-auth", b"{}"),
            ("a query", "4243", "POST", "/v1/system/local-shutdown?x=1", b"{}"),
            ("another body", "4243", "POST", PATH, b"{ }"),
        ] {
            let n = new();
            assert!(!o.holds(&of_app(&o, port, &n, method, path, body), "POST", PATH, b"{}"), "{what}");
        }
        // The node's own answer sent back, a number nobody gave out, and no proof at all.
        let (n, from_node) = o.hello(&app);
        assert!(!o.holds(&format!("{n}.{from_node}"), "POST", PATH, b"{}"));
        let strange = "ef".repeat(32);
        assert!(!o.holds(&of_app(&o, "4243", &strange, "POST", PATH, b"{}"), "POST", PATH, b"{}"));
        for bad in ["", ".", "x.y", &new(), &format!("{}.", new())] {
            assert!(!o.holds(bad, "POST", PATH, b"{}"), "{bad:?}");
        }
    }

    #[test]
    fn many_numbers_push_out_the_oldest_only() {
        let o = one();
        let app = "ab".repeat(32);
        for _ in 0..MOST_NUMBERS + 50 {
            o.hello(&app);
        }
        let n = o.hello(&app).0;
        assert_eq!(o.numbers.lock().unwrap().len(), MOST_NUMBERS);
        assert!(o.holds(&of_app(&o, "4243", &n, "POST", PATH, b""), "POST", PATH, b""));
    }

    /// An app that doesn't know the proof goes on as before; once ours has shown one,
    /// nobody else on the device is let in, but for what is open to all.
    #[tokio::test]
    async fn the_first_proof_closes_the_door_behind_it() {
        use tower::ServiceExt as _;
        let o = Arc::new(one());
        let gated = |p: &str| {
            let of = Arc::clone(&o);
            Router::new()
                .route(p, post(|| async { "in" }))
                .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
                .layer(axum::middleware::from_fn(move |r: Request, n: Next| {
                    let of = Arc::clone(&of);
                    async move { judge(&of, r, n).await }
                }))
        };
        let ask = |path: &'static str, header: Option<String>| {
            let app = gated(path);
            async move {
                let mut r = axum::http::Request::post(path);
                if let Some(h) = header {
                    r = r.header(HEADER, h);
                }
                let mut r = r.body(Body::from("{}")).unwrap();
                r.extensions_mut().insert(axum::extract::ConnectInfo("127.0.0.1:5000".parse::<std::net::SocketAddr>().unwrap()));
                app.oneshot(r).await.unwrap().status()
            }
        };
        assert_eq!(ask(PATH, None).await, StatusCode::OK, "nobody has shown a proof");
        assert_eq!(ask(PATH, Some("wrong".into())).await, StatusCode::FORBIDDEN);
        assert_eq!(ask(PATH, None).await, StatusCode::OK, "a wrong one closes nothing");
        let n = o.hello(&"ab".repeat(32)).0;
        assert_eq!(ask(PATH, Some(of_app(&o, "4243", &n, "POST", PATH, b"{}"))).await, StatusCode::OK);
        assert_eq!(ask(PATH, None).await, StatusCode::FORBIDDEN);
        assert_eq!(ask("/v1/setup/status", None).await, StatusCode::OK);
    }
}
