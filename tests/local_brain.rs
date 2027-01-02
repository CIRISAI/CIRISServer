//! A brain in the node's process ([`ciris_server::LocalBrain`]).
//!
//! | test | what it proves |
//! |---|---|
//! | `a_brain_in_this_process_is_served_as_a_brain_at_an_address_is` | the real `serve_with_adapter` on a fresh home, the adapter naming a brain in this process. The home's key is registered as an agent's and the node takes a key of its own. `GET /v1/system/health` carries the brain's half. A request the node does not serve, a method the node does not serve on one of its own paths, the `/v1/memory` writes and the drawn graph all reach the brain's router with method, path, query, headers and body; the node's own routes still answer from the node. The conformance word says the agent's routes are on this port. On a stop the brain is told first, while the read API still answers; `stop()` runs after. Then the node starts again in the same process on the same home, as an agent's restart does, with a brain that never returns from `before_stop`: the stop goes on when the brain's time is over. |
//! | `a_brain_here_and_a_brain_at_an_address_together_are_a_named_boot_error` | both named: refused before anything is opened. |
//! | `the_door_keeps_what_the_proxy_refuses` | a request that carries the forwarded-by header, or hides a plain character in its path, reaches no brain; the headers that name a signed-in person are removed. |
//! | `health_folds_the_brain_in_this_process_as_it_folds_an_upstream` | the router alone: the brain's cognitive fields and its degradation are folded in, `node` stays the node's, a brain that says nothing or takes longer than three seconds is reported attached and not reachable. |
//! | `memory_writes_and_the_drawn_graph_go_to_the_brain_here` | the memory router on a real Engine: the four write methods on the memory paths and `GET /v1/memory/visualize/graph` reach the brain's router; the reads stay the node's. |
//!
//! `timeout 900 cargo test --test local_brain`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

/// The listen address, the bootstrap and `CIRIS_HOME` are the process's: two
/// nodes that start side by side take each other's.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn free_port() -> u16 {
    // The mesh takes the port, the read API the next one: both must be free.
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        if p < 65000 && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return p;
        }
    }
    panic!("no free port pair");
}

/// What the stub brain saw and was asked.
#[derive(Default)]
struct Seen {
    hits: AtomicUsize,
    started: AtomicUsize,
    stopped: AtomicUsize,
    /// `before_stop` calls, each with the origin it was given.
    asked_before_stop: Mutex<Vec<ciris_server::StopOrigin>>,
    /// Whether the node's read API answered from inside `before_stop`.
    api_answered_during_the_wait: AtomicBool,
    /// Whether `stop()` had already run when `before_stop` was entered.
    stop_ran_before_the_brain_was_asked: AtomicBool,
    engine: Mutex<Option<Arc<ciris_server::Engine>>>,
    key_id: Mutex<Option<String>>,
    /// The `authorization` header of the last health question.
    health_asked_with: Mutex<Option<String>>,
}

/// The brain's whole surface: every request echoed back as JSON (method, path,
/// query, `x-test`, whether a bearer came, the claimed-identity header, body),
/// with a header of its own on the answer.
fn echo_router(seen: Arc<Seen>) -> axum::Router {
    axum::Router::new().fallback(move |req: axum::extract::Request| {
        let seen = Arc::clone(&seen);
        async move {
            seen.hits.fetch_add(1, Ordering::SeqCst);
            // Everything read from the head before the body is awaited: a
            // borrow of the request across the await would make this future
            // one that cannot move between threads.
            let (method, path, query) =
                (req.method().to_string(), req.uri().path().to_owned(), req.uri().query().unwrap_or("").to_owned());
            let (xt, claimed) = {
                let header = |name: &str| {
                    req.headers().get(name).map(|v| v.to_str().unwrap_or("").to_owned()).unwrap_or_default()
                };
                (header("x-test"), header("x-remote-user-id"))
            };
            let auth = req.headers().get("authorization").is_some();
            let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string());
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8_lossy(&body).into_owned();
            (
                StatusCode::CREATED,
                [("x-brain", "here")],
                axum::Json(json!({"brain": true, "method": method, "path": path, "query": query,
                                  "x_test": xt, "auth": auth, "claimed": claimed, "peer": peer, "body": body})),
            )
        }
    })
}

/// How the stub answers `before_stop`.
#[derive(Clone, Copy)]
enum Closing {
    /// Ask the node's own health, then return.
    AsksTheNodeAndReturns,
    /// Never return.
    NeverReturns,
}

struct Brain {
    seen: Arc<Seen>,
    /// The read API's base, for the question from inside `before_stop`.
    api: String,
    grace: Duration,
    closing: Closing,
    /// What the brain says for its half of health; `None` = says nothing.
    health: Option<Value>,
}

#[async_trait::async_trait]
impl ciris_server::LocalBrain for Brain {
    fn router(&self, ctx: &ciris_server::AdapterContext) -> axum::Router {
        assert!(!ctx.key_id.is_empty(), "the router is built once the Engine and its key exist");
        echo_router(Arc::clone(&self.seen))
    }
    async fn health(&self, authorization: Option<&HeaderValue>) -> Option<Value> {
        *self.seen.health_asked_with.lock().unwrap() = authorization.map(|v| v.to_str().unwrap_or("").to_owned());
        self.health.clone()
    }
    fn stop_grace(&self, _origin: ciris_server::StopOrigin) -> Duration {
        self.grace
    }
    async fn before_stop(&self, origin: ciris_server::StopOrigin) {
        self.seen.asked_before_stop.lock().unwrap().push(origin);
        if self.seen.stopped.load(Ordering::SeqCst) > 0 {
            self.seen.stop_ran_before_the_brain_was_asked.store(true, Ordering::SeqCst);
        }
        match self.closing {
            Closing::AsksTheNodeAndReturns => {
                let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
                if let Ok(r) = http.get(format!("{}/v1/health", self.api)).send().await {
                    self.seen.api_answered_during_the_wait.store(r.status().is_success(), Ordering::SeqCst);
                }
            }
            Closing::NeverReturns => std::future::pending::<()>().await,
        }
    }
}

struct WithBrain {
    brain: Arc<Brain>,
    /// Also name an upstream (the refused combination).
    upstream: Option<String>,
}

#[async_trait::async_trait]
impl ciris_server::Adapter for WithBrain {
    fn adapter_config(&self) -> ciris_server::AdapterConfig {
        ciris_server::AdapterConfig { adapter_type: "brain".into(), enabled: true }
    }
    fn status(&self) -> ciris_server::AdapterStatus {
        ciris_server::AdapterStatus { adapter_id: "brain".into(), running: true }
    }
    fn local_brain(&self) -> Option<Arc<dyn ciris_server::LocalBrain>> {
        Some(Arc::clone(&self.brain) as Arc<dyn ciris_server::LocalBrain>)
    }
    fn brain_upstream(&self) -> Option<String> {
        self.upstream.clone()
    }
    async fn start(&self, ctx: &ciris_server::AdapterContext) -> anyhow::Result<()> {
        let seen = &self.brain.seen;
        *seen.engine.lock().unwrap() = Some(Arc::clone(&ctx.engine));
        *seen.key_id.lock().unwrap() = Some(ctx.key_id.clone());
        seen.started.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn stop(&self) -> anyhow::Result<()> {
        self.brain.seen.stopped.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn brain_health() -> Value {
    json!({"data": {
        "cognitive_state": "work",
        "services": {"llm": {"healthy": true}, "memory": {"healthy": true}},
        "cognitive": {"queue": 0},
        "agent_id": "datum",
        // Not the brain's to say: the allow-list leaves these out.
        "node": {"key_id": "a-brain-cannot-rename-the-node"},
        "version": "brain-version",
    }})
}

async fn wait_for_health(http: &reqwest::Client, api: &str, serve: &mut tokio::task::JoinHandle<anyhow::Result<()>>) -> Value {
    let t0 = std::time::Instant::now();
    loop {
        if let Ok(r) = http.get(format!("{api}/v1/health")).send().await {
            if r.status().is_success() {
                return r.json().await.unwrap();
            }
        }
        if serve.is_finished() {
            panic!("the serve ended before it answered: {:?}", serve.await);
        }
        assert!(t0.elapsed() < Duration::from_secs(240), "the node never answered /v1/health");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brain_in_this_process_is_served_as_a_brain_at_an_address_is() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = rooms_support::temp_home("local-brain");
    let port = free_port();
    ciris_server::set_listen_override(SocketAddr::from(([127, 0, 0, 1], port)));
    ciris_server::set_bootstrap_override(Vec::new());
    let api = format!("http://127.0.0.1:{}", port + 1);
    let seen = Arc::new(Seen::default());
    let brain = Arc::new(Brain {
        seen: Arc::clone(&seen),
        api: api.clone(),
        grace: Duration::from_secs(20),
        closing: Closing::AsksTheNodeAndReturns,
        health: Some(brain_health()),
    });
    let key_id = ciris_server::home_key_id(&home);
    let cfg = ciris_server::ServerConfig::from_home(home.clone(), key_id).unwrap();
    let mut serve = tokio::spawn(ciris_server::serve_with_adapter(cfg, Arc::new(WithBrain { brain, upstream: None })));

    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    let health = wait_for_health(&http, &api, &mut serve).await;
    // `start()` runs after the listener answers: wait for it.
    let t0 = std::time::Instant::now();
    while seen.started.load(Ordering::SeqCst) == 0 {
        assert!(!serve.is_finished(), "the serve ended before start()");
        assert!(t0.elapsed() < Duration::from_secs(120), "start() never ran");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen.started.load(Ordering::SeqCst), 1, "start() ran once");

    // ── The home runs an agent: its key is the agent's, the node has its own.
    let engine = seen.engine.lock().unwrap().clone().expect("start() was given the Engine");
    let agent_key = seen.key_id.lock().unwrap().clone().expect("start() was given the key id");
    let held = ciris_server::node_key::identity_type_of(&engine, &agent_key).await;
    println!("the configured key {agent_key} holds a key:record of type {held:?}");
    assert_eq!(held.as_deref(), Some("agent"), "a new home with a brain in its process is born an agent's");
    let node_key = health["data"]["node"]["key_id"].as_str().expect("health names the node").to_owned();
    println!("the node's own key is {node_key}");
    assert_ne!(node_key, agent_key, "the node took a key of its own");
    assert_eq!(
        ciris_server::node_key::identity_type_of(&engine, &node_key).await.as_deref(),
        Some("node"),
        "the node's key is a node's"
    );
    assert_eq!(ciris_server::node_key::actor_identity(), Some(agent_key.as_str()), "the node knows its actor");

    // ── Health is the union: the node's own, with the brain's half on top.
    let r = http.get(format!("{api}/v1/system/health")).header("authorization", "Bearer who-asks").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    println!("GET /v1/system/health → {}", v["data"]);
    assert_eq!(v["data"]["cognitive_state"], "work");
    assert_eq!(v["data"]["services"]["llm"]["healthy"], true);
    assert_eq!(v["data"]["cognitive"]["queue"], 0);
    assert_eq!(v["data"]["agent_id"], "datum");
    assert_eq!(v["data"]["agent"], json!({"folded": true, "reachable": true}));
    assert_eq!(v["data"]["node"]["key_id"], node_key.as_str(), "a brain cannot rename the node");
    assert_ne!(v["data"]["version"], "brain-version", "only the brain's cognitive fields are taken");
    assert_eq!(seen.health_asked_with.lock().unwrap().as_deref(), Some("Bearer who-asks"), "the caller's header reaches the brain");
    // `/v1/health` stays the node's alone.
    let v: Value = http.get(format!("{api}/v1/health")).send().await.unwrap().json().await.unwrap();
    assert!(v["data"].get("cognitive_state").is_none(), "/v1/health is the node's own answer");

    // ── A request the node does not serve reaches the brain's router whole.
    let r = http
        .get(format!("{api}/v1/agent/status/deep?x=1&y=two"))
        .header("x-test", "get-through")
        .header("authorization", "Bearer brain-token")
        .header("x-remote-user-id", "someone-else")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(r.headers().get("x-brain").unwrap(), "here");
    let v: Value = r.json().await.unwrap();
    println!("GET /v1/agent/status/deep → {v}");
    assert_eq!(v["method"], "GET");
    assert_eq!(v["path"], "/v1/agent/status/deep");
    assert_eq!(v["query"], "x=1&y=two");
    assert_eq!(v["x_test"], "get-through");
    assert_eq!(v["auth"], true, "the bearer reaches the brain");
    assert_eq!(v["claimed"], "", "a header that names a signed-in person does not reach the brain");
    assert_eq!(v["peer"], "127.0.0.1", "the caller's address reaches the brain");
    let r = http.post(format!("{api}/v1/agent/interact")).header("x-test", "post-through").json(&json!({"message": "hello brain"})).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["method"], "POST");
    assert_eq!(v["path"], "/v1/agent/interact");
    assert_eq!(serde_json::from_str::<Value>(v["body"].as_str().unwrap()).unwrap()["message"], "hello brain");
    for p in ciris_server::brain_fold::BRAIN_PREFIXES {
        let r = http.delete(format!("{api}{p}/x")).send().await.unwrap();
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["path"], format!("{p}/x"), "{p}");
        assert_eq!(v["method"], "DELETE");
    }
    // A request that says the node passed it on before reaches no brain.
    let before = seen.hits.load(Ordering::SeqCst);
    let r = http.get(format!("{api}/v1/agent/status")).header("x-ciris-forwarded-by", "node").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(seen.hits.load(Ordering::SeqCst), before, "a forwarded-by request reached the brain");

    // ── The node's own routes still answer from the node.
    let r = http.get(format!("{api}/v1/self/identity")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["key_id"], node_key.as_str(), "GET /v1/self/identity names the node");
    let r = http.get(format!("{api}/v1/memory/stats")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "memory GET is the node's");
    let v: Value = r.json().await.unwrap();
    assert!(v["data"]["total_nodes"].is_u64(), "{v}");
    assert_eq!(seen.hits.load(Ordering::SeqCst), before, "no node read reached the brain");

    // ── A method the node does not serve on one of its own paths is the brain's.
    let r = http.delete(format!("{api}/v1/self/identity")).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    println!("DELETE /v1/self/identity → {v}");
    assert_eq!((v["brain"].clone(), v["method"].clone(), v["path"].clone()), (json!(true), json!("DELETE"), json!("/v1/self/identity")));

    // ── Memory writes and the drawn graph go to the brain.
    let r = http.post(format!("{api}/v1/memory/store")).json(&json!({"node": {"id": "m1"}})).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!((v["brain"].clone(), v["method"].clone(), v["path"].clone()), (json!(true), json!("POST"), json!("/v1/memory/store")));
    let r = http.delete(format!("{api}/v1/memory/m1")).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!((v["method"].clone(), v["path"].clone()), (json!("DELETE"), json!("/v1/memory/m1")));
    let r = http.get(format!("{api}/v1/memory/visualize/graph?layout=force")).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!((v["brain"].clone(), v["path"].clone(), v["query"].clone()), (json!(true), json!("/v1/memory/visualize/graph"), json!("layout=force")));

    // ── The node says the agent's routes are on this port, and does not
    //    serve the lens identifier the brain serves.
    let v: Value = http.get(format!("{api}/v1/federation/conformance")).send().await.unwrap().json().await.unwrap();
    let text = v.to_string();
    assert!(text.contains(ciris_server::proxy::FEATURE_FORWARDS_AGENT), "conformance names {}: {text}", ciris_server::proxy::FEATURE_FORWARDS_AGENT);
    let r = http.get(format!("{api}/v1/my-data/lens-identifier")).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["brain"], true, "with a brain attached its own lens identifier answers");

    // ── A stop: the brain is told first, while the read API still answers.
    assert!(seen.asked_before_stop.lock().unwrap().is_empty());
    ciris_server::node_control::request_shutdown_from("the local_brain test");
    let out = tokio::time::timeout(Duration::from_secs(90), serve).await.expect("the serve ended").unwrap();
    assert!(out.is_ok(), "the serve ended cleanly: {out:?}");
    let asked = seen.asked_before_stop.lock().unwrap().clone();
    println!("before_stop was asked with {asked:?}");
    assert_eq!(asked, vec![ciris_server::StopOrigin::Requested("the local_brain test")], "asked once, and told who asked");
    assert!(seen.api_answered_during_the_wait.load(Ordering::SeqCst), "the read API answered from inside before_stop");
    assert!(!seen.stop_ran_before_the_brain_was_asked.load(Ordering::SeqCst), "stop() runs after the brain was asked");
    assert_eq!(seen.stopped.load(Ordering::SeqCst), 1, "stop() ran once");
    assert!(TcpListener::bind(("127.0.0.1", port + 1)).is_ok(), "the read-API port is bindable");

    the_wait_for_the_brain_ends_at_the_time_it_named(home, api).await;
}

/// The same process, a second serve: a restart, so it has the first one's home
/// and address. (A process keeps the node key it took, and refuses another
/// home; of `set_listen_override` the first call wins.)
async fn the_wait_for_the_brain_ends_at_the_time_it_named(home: std::path::PathBuf, api: String) {
    let seen = Arc::new(Seen::default());
    let brain = Arc::new(Brain {
        seen: Arc::clone(&seen),
        api: api.clone(),
        grace: Duration::from_millis(1500),
        closing: Closing::NeverReturns,
        health: None,
    });
    let key_id = ciris_server::home_key_id(&home);
    let cfg = ciris_server::ServerConfig::from_home(home.clone(), key_id).unwrap();
    let mut serve = tokio::spawn(ciris_server::serve_with_adapter(cfg, Arc::new(WithBrain { brain, upstream: None })));
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    wait_for_health(&http, &api, &mut serve).await;
    let t0 = std::time::Instant::now();
    while seen.started.load(Ordering::SeqCst) == 0 {
        assert!(!serve.is_finished(), "the serve ended before start()");
        assert!(t0.elapsed() < Duration::from_secs(120), "start() never ran");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // A brain that says nothing for its health is attached and not reachable.
    let v: Value = http.get(format!("{api}/v1/system/health")).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["data"]["agent"], json!({"folded": true, "reachable": false}));
    assert!(v["data"].get("cognitive_state").is_none());

    let asked_at = std::time::Instant::now();
    ciris_server::node_control::request_shutdown_from("the bound test");
    let out = tokio::time::timeout(Duration::from_secs(90), serve).await.expect("the serve ended though the brain never returned").unwrap();
    let took = asked_at.elapsed();
    println!("the stop took {took:?} with a brain that never returns and 1.5 s of time");
    assert!(out.is_ok(), "the serve ended cleanly: {out:?}");
    assert_eq!(seen.asked_before_stop.lock().unwrap().len(), 1, "the brain was asked");
    assert!(took >= Duration::from_millis(1500), "the node waited the brain's time: {took:?}");
    assert_eq!(seen.stopped.load(Ordering::SeqCst), 1, "stop() ran after the wait");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_brain_here_and_a_brain_at_an_address_together_are_a_named_boot_error() {
    let _one = ONE_AT_A_TIME.lock().await;
    let home = rooms_support::temp_home("local-brain-both");
    let seen = Arc::new(Seen::default());
    let brain = Arc::new(Brain {
        seen: Arc::clone(&seen),
        api: String::new(),
        grace: Duration::ZERO,
        closing: Closing::AsksTheNodeAndReturns,
        health: None,
    });
    let key_id = ciris_server::home_key_id(&home);
    let cfg = ciris_server::ServerConfig::from_home(home.clone(), key_id).unwrap();
    let both = WithBrain { brain, upstream: Some("http://127.0.0.1:9".into()) };
    let e = tokio::time::timeout(Duration::from_secs(10), ciris_server::serve_with_adapter(cfg, Arc::new(both)))
        .await
        .expect("refused at once")
        .expect_err("two brains do not boot");
    let e = format!("{e:#}");
    println!("{e}");
    assert!(e.contains("brain fold refused"), "{e}");
    assert!(e.contains("a brain in this process and a brain at an address"), "{e}");
    assert_eq!(seen.started.load(Ordering::SeqCst), 0);
    assert!(!home.join("data").exists() || std::fs::read_dir(home.join("data")).unwrap().next().is_none(), "nothing was opened");
}

async fn send(router: &axum::Router, method: &str, path: &str, headers: &[(&str, &str)], body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(path).header("content-type", "application/json");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut r = b.body(Body::from(body.map(|v| v.to_string()).unwrap_or_default())).unwrap();
    r.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = router.clone().oneshot(r).await.expect("route");
    let st = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_door_keeps_what_the_proxy_refuses() {
    let seen = Arc::new(Seen::default());
    let door = ciris_server::proxy::BrainDoor::here(echo_router(Arc::clone(&seen)));
    let through = {
        let door = door.clone();
        axum::Router::new().fallback(move |req: axum::extract::Request| door.clone().forward(req))
    };

    let (st, v) = send(&through, "GET", "/v1/agent/status", &[], None).await;
    assert_eq!((st, v["brain"].clone()), (StatusCode::CREATED, json!(true)));
    assert_eq!(seen.hits.load(Ordering::SeqCst), 1);

    // Forwarded-by: the gate before the brain lets such a request through, so
    // the door must not.
    let (st, _) = send(&through, "GET", "/v1/agent/status", &[("x-ciris-forwarded-by", "node")], None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // A plain character hidden behind a percent sign.
    for hidden in ["/v1/agent%2Dstatus", "/v1/%61gent/status", "/v1/agent/st%2Eatus"] {
        let (st, _) = send(&through, "GET", hidden, &[], None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{hidden}");
    }
    assert_eq!(seen.hits.load(Ordering::SeqCst), 1, "none of the refused requests reached the brain");
    // What really needs a percent sign goes through.
    let (st, v) = send(&through, "GET", "/v1/agent/a%20b", &[], None).await;
    assert_eq!((st, v["path"].clone()), (StatusCode::CREATED, json!("/v1/agent/a%20b")));

    // The headers with which a proxy names a signed-in person are removed.
    let claimed = [
        ("x-remote-user-id", "u1"),
        ("x-remote-user-name", "n"),
        ("x-remote-user-display-name", "d"),
        ("x-ingress-path", "/p"),
        ("x-test", "kept"),
    ];
    let (st, v) = send(&through, "POST", "/v1/agent/interact", &claimed, Some(json!({"m": 1}))).await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(v["claimed"], "", "x-remote-user-id was removed");
    assert_eq!(v["x_test"], "kept", "other headers are kept");
}

/// A brain for the health router alone.
struct HealthOnly {
    says: Option<Value>,
    after: Duration,
}

#[async_trait::async_trait]
impl ciris_server::LocalBrain for HealthOnly {
    fn router(&self, _ctx: &ciris_server::AdapterContext) -> axum::Router {
        axum::Router::new()
    }
    async fn health(&self, _authorization: Option<&HeaderValue>) -> Option<Value> {
        tokio::time::sleep(self.after).await;
        self.says.clone()
    }
}

async fn system_health(says: Option<Value>, after: Duration) -> Value {
    let router = ciris_server::health::router_with_local_brain(Arc::new(HealthOnly { says, after }));
    let (st, v) = send(&router, "GET", "/v1/system/health", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    v
}

#[tokio::test]
async fn health_folds_the_brain_in_this_process_as_it_folds_an_upstream() {
    // The cognitive fields, and nothing else of the brain's.
    let v = system_health(Some(brain_health()), Duration::ZERO).await;
    assert_eq!(v["data"]["cognitive_state"], "work");
    assert_eq!(v["data"]["agent_id"], "datum");
    assert_eq!(v["data"]["agent"], json!({"folded": true, "reachable": true}));
    assert_ne!(v["data"]["node"]["key_id"], "a-brain-cannot-rename-the-node");
    assert_ne!(v["data"]["version"], "brain-version");

    // A bare object (no `data` envelope) contributes what it has.
    let v = system_health(Some(json!({"cognitive_state": "wakeup"})), Duration::ZERO).await;
    assert_eq!(v["data"]["cognitive_state"], "wakeup");

    // A degraded brain degrades the pair, and its warnings are named as the agent's.
    let degraded = json!({"data": {
        "cognitive_state": "work",
        "degraded_mode": true,
        "status": "degraded",
        "warnings": [{"code": "llm.no_provider", "message": "No language model answers."}],
    }});
    let v = system_health(Some(degraded), Duration::ZERO).await;
    println!("a degraded brain → {}", v["data"]);
    assert_eq!(v["data"]["degraded_mode"], true, "the pair is degraded when the brain is");
    assert!(v["data"].to_string().contains("agent.llm.no_provider"), "{}", v["data"]);

    // Says nothing: attached, not reachable, and no cognitive state.
    let v = system_health(None, Duration::ZERO).await;
    assert_eq!(v["data"]["agent"], json!({"folded": true, "reachable": false}));
    assert!(v["data"].get("cognitive_state").is_none());

    // Slower than the three seconds: the node's own answer is not held.
    let asked = std::time::Instant::now();
    let v = system_health(Some(brain_health()), Duration::from_secs(60)).await;
    let waited = asked.elapsed();
    println!("a brain that takes a minute → answered after {waited:?}");
    assert_eq!(v["data"]["agent"], json!({"folded": true, "reachable": false}));
    assert!(waited < Duration::from_secs(10), "the answer waited {waited:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_writes_and_the_drawn_graph_go_to_the_brain_here() {
    let _one = ONE_AT_A_TIME.lock().await;
    let n = rooms_support::node("local-brain-mem", 0x32, None).await;
    let seen = Arc::new(Seen::default());
    let door = ciris_server::proxy::BrainDoor::here(echo_router(Arc::clone(&seen)));
    let r = ciris_server::memory_api::router_with_brain_here(Arc::clone(&n.engine), door);

    for (method, path) in [
        ("POST", "/v1/memory/store"),
        ("POST", "/v1/memory/query"),
        ("PUT", "/v1/memory/m1"),
        ("PATCH", "/v1/memory/m1"),
        ("DELETE", "/v1/memory/m1"),
        ("DELETE", "/v1/memory/m1/edges"),
        ("POST", "/v1/memory/stats"),
        ("POST", "/v1/memory/timeline"),
    ] {
        let (st, v) = send(&r, method, path, &[], Some(json!({"k": "v"}))).await;
        assert_eq!(st, StatusCode::CREATED, "{method} {path}");
        assert_eq!((v["brain"].clone(), v["method"].clone(), v["path"].clone()), (json!(true), json!(method), json!(path)), "{method} {path}");
        assert_eq!(serde_json::from_str::<Value>(v["body"].as_str().unwrap()).unwrap()["k"], "v", "{method} {path}: the body arrives");
    }
    let before = seen.hits.load(Ordering::SeqCst);
    // The drawn graph is the brain's.
    let (st, v) = send(&r, "GET", "/v1/memory/visualize/graph?layout=force", &[], None).await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!((v["path"].clone(), v["query"].clone()), (json!("/v1/memory/visualize/graph"), json!("layout=force")));
    assert_eq!(seen.hits.load(Ordering::SeqCst), before + 1);
    // The reads stay the node's (loopback: the operator gate lets this device in).
    let (st, v) = send(&r, "GET", "/v1/memory/stats", &[], None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["data"]["total_nodes"].is_u64(), "{v}");
    assert!(v.get("brain").is_none());
    assert_eq!(seen.hits.load(Ordering::SeqCst), before + 1, "a memory read reached the brain");
}
