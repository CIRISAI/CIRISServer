//! ONE AGENT IN TWO PLACES of its owner's, on two real nodes (CIRISAgent#840).
//!
//! A is Ada's node and runs an agent. B is a device she adds later, with an
//! agent of its own. Each home has the three things a real one has: the node on
//! the mesh, the agent's engine on the same store, and the loop that keeps the
//! two agents' graphs (`agent_state`). Nothing here writes a row by hand: the
//! person adds the device through the routes a client calls, names the agent
//! through `POST /v1/self/agents/{agent}/places`, and the brains write their
//! graph through persist's doors.
//!
//! One process has one wire identity and one current mesh, and here two nodes
//! share it. So the node's routes run on the node's engine and the agent's
//! routes on the agent's, and after a route has written, the test wakes the
//! mesh of the node it ran on, as the process would.
//!
//! `timeout 900 cargo test --features test-anchor --test agent_places_v62 -- --nocapture --test-threads=1`

mod managed_home;
mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use ciris_persist::graph::sqlite::SqliteGraphBackend;
use ciris_persist::graph::types::{GraphNode, GraphScope};
use ciris_persist::graph::GraphService as _;
use ciris_persist::prelude::Engine;
use ciris_server::agent_decisions::{Who, COMPLETED};
use ciris_server::agent_deferral as deferral;
use ciris_server::agent_places::{self as places, Owed};
use ciris_server::agent_state::AgentState;
use ciris_server::amendment_profile::amendment_profile;
use ciris_server::auth::ownership;
use ciris_server::owner_binding_ends::{self as ends, AgentEnds};
use ciris_server::room_mail::PenSource;
use serde_json::{json, Value};
use tokio::sync::watch;

use rooms_support::{call, until, Node};

fn free_port() -> u16 {
    loop {
        let p = TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).expect("bind").port();
        if (20000..60000).contains(&p) {
            return p;
        }
    }
}

/// A home as an install with an agent has it, with its agent's loop running.
struct Home {
    node: Node,
    /// The engine that signs as the agent.
    brain: Arc<Engine>,
    key: String,
    state: Arc<AgentState>,
    /// The routes on the agent's engine.
    routes: axum::Router,
    stop: watch::Sender<bool>,
    running: tokio::task::JoinHandle<()>,
}

impl Home {
    async fn up(node: Node) -> Self {
        let brain = node.agent.clone().expect("a home with an agent");
        let key = brain.local_derived_key_id().await.expect("the agent's key");
        let seeds = node.home.join("user_seeds");
        let state = Arc::new(AgentState::new(Arc::clone(&brain), node.node_key.clone(), node.mesh.clone()));
        let (stop, stopped) = watch::channel(false);
        let pens = PenSource::OwnedNode { node_key: node.node_key.clone(), seed_dir: seeds.clone() };
        let running = Arc::clone(&state).spawn(pens, node.rooms.clone(), stopped);
        let routes = ciris_server::contacts_chat::router(
            Arc::clone(&brain),
            Arc::new(ciris_server::gone::edge::identity::LocalSigner),
            seeds,
            node.rooms.clone(),
        );
        Self { node, brain, key, state, routes, stop, running }
    }

    async fn ask(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let out = call(&self.routes, method, path, Some(&self.node.token), body).await;
        self.node.mesh.as_ref().expect("a mesh").store_changed().await;
        out
    }

    async fn read(&self, id: &str) -> Option<GraphNode> {
        let store = self.brain.sqlite_backend().expect("a sqlite home").conn_handle();
        SqliteGraphBackend::new(store).get_node(id, GraphScope::Local).await.expect("the graph is read")
    }

    async fn says(&self, id: &str) -> Option<Value> {
        self.read(id).await.map(|n| n.attributes)
    }

    /// The brain writes a node: it reads it, changes it, and puts it with the
    /// version it read.
    async fn keep(&self, id: &str, attributes: Value) {
        let now = chrono::Utc::now();
        let was = self.read(id).await;
        let node = GraphNode {
            node_id: id.to_owned(),
            scope: GraphScope::Local,
            node_type: "concept".into(),
            attributes,
            version: 1,
            updated_by: "brain".into(),
            updated_at: now,
            created_at: was.as_ref().map_or(now, |n| n.created_at),
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        };
        let put = self.brain.agent_graph_put_node(node, was.map_or(0, |n| n.version)).await.expect("the node is put");
        assert!(put.recorded, "{}: {id} is a record of the agent's: {put:?}", self.node.name);
    }

    /// The brain puts a node it has once more, as it is: what it does with all
    /// of them when it hears that its agent is another one.
    async fn puts_again(&self, id: &str) {
        let node = self.read(id).await.expect("the node is there");
        let version = node.version;
        let put = self.brain.agent_graph_put_node(node, version).await.expect("the node is put");
        assert!(put.recorded, "{}: {id} is a record of the agent's: {put:?}", self.node.name);
    }

    /// The person makes this home's agent a place of `agent`. Asked again while
    /// the home has yet to hear all of that agent.
    async fn joins(&self, agent: &str) -> Value {
        let path = format!("/v1/self/agents/{agent}/places");
        until(90, || async {
            let (st, j) = self.ask("POST", &path, None).await;
            if st == StatusCode::CONFLICT && j["reason_id"] == "agent_places.waiting" || st == StatusCode::FORBIDDEN {
                return None;
            }
            assert_eq!(st, 200, "{j}");
            Some(j)
        })
        .await
        .expect("the home joins")
    }

    /// Wait until `read` says so, for a minute and a half.
    async fn waits_for<T, F, R>(&self, what: &str, read: F) -> T
    where
        F: Fn() -> R,
        R: std::future::Future<Output = Option<T>>,
    {
        let Some(said) = until(90, read).await else { panic!("{}: {what} never came", self.node.name) };
        said
    }

    /// The agent and how many places it runs in, as the brain is told.
    fn about(&self) -> (Option<String>, u64, u64) {
        let about = self.state.changes(0).about;
        (about.agent, about.places, about.keyless)
    }

    async fn owes(&self) -> Vec<Owed> {
        let here = places::here(&self.brain).await.expect("read").expect("an agent runs here");
        places::owed(&self.brain, &self.node.node_key, &here).await.expect("read")
    }

    /// Ask who decides until it is not another place that is deciding.
    async fn hears_who_decided(&self, what: &str, asked_ms: i64) -> Who {
        self.waits_for("what another place decides", || async {
            let who = self.state.who_decides(what, asked_ms).await;
            (!matches!(who, Who::Elsewhere { .. })).then_some(who)
        })
        .await
    }

    /// The home's process ends. What is left is what the next one starts with.
    async fn ends(self) -> Node {
        let _ = self.stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(30), self.running).await;
        self.node.mesh.as_ref().expect("a mesh").shutdown(Duration::from_secs(5)).await;
        self.node
    }

    async fn down(self) {
        let node = self.ends().await;
        let _ = std::fs::remove_dir_all(&node.home);
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn decided_by(place: &Home, who: &Who, what: &str) -> bool {
    matches!(who, Who::Decided { place: p, outcome, .. } if *p == place.key && outcome == what)
}

/// Both are asked the same at once: the one that decides, and the one that
/// waits for it.
async fn one_decides<'h>(a: &'h Home, b: &'h Home, what: &str, asked_ms: i64) -> (&'h Home, &'h Home) {
    let (first, second, there) = match tokio::join!(a.state.who_decides(what, asked_ms), b.state.who_decides(what, asked_ms)) {
        (Who::Here, Who::Elsewhere { place, .. }) => (a, b, place),
        (Who::Elsewhere { place, .. }, Who::Here) => (b, a, place),
        both => panic!("exactly one of them decides: {both:?}"),
    };
    assert_eq!(there, first.key);
    (first, second)
}

/// Ada's person adds B's node as a device of theirs, through the routes.
async fn add_device(a: &Node, b: &Node) {
    let host = |n: &Node| {
        let (rooms, mesh) = (n.rooms.clone(), n.mesh.clone().expect("mesh"));
        async move { ciris_server::add_device::AddDevice::install(rooms, mesh).await.expect("install") }
    };
    let router = |n: &Node, h| {
        ciris_server::add_device::router(Arc::clone(&n.engine), n.home.join("user_seeds"), n.rooms.clone(), Some(h))
    };
    let (ra, rb) = (router(a, host(a).await), router(b, host(b).await));
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = until(90, || async { (ma.knows_peer(&b.node_key) && mb.knows_peer(&a.node_key)).then_some(()) }).await;
    assert!(linked.is_some(), "the two nodes never linked");
    // A duplicate link is closed early on, and a join sent on it is lost.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (st, opened) = call(&ra, "POST", "/v1/self/add-device", Some(&a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "open: {opened}");
    let join = json!({ "code": opened["code"], "device_class": "laptop" });
    let (st, started) = call(&rb, "POST", "/v1/setup/add-device", None, Some(join)).await;
    assert_eq!(st, 202, "join: {started}");
    let link = until(90, || async {
        let (_, l) = call(&ra, "GET", "/v1/self/add-device", Some(&a.token), None).await;
        l["requests"].as_array()?.iter().find(|r| r["state"] == "held")?["link"].as_u64()
    })
    .await
    .expect("the join is held on A");
    let (st, c) = call(&ra, "POST", &format!("/v1/self/add-device/{link}/confirm"), Some(&a.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = until(150, || async {
        let s = call(&rb, "GET", "/v1/setup/add-device", None, None).await.1;
        (!matches!(s["state"].as_str(), Some("dialling" | "waiting_for_owner" | "seating"))).then_some(s)
    })
    .await
    .expect("B's join ends");
    assert_eq!((end["state"].as_str(), end["node_owner"].as_str()), (Some("seated"), Some("bound")), "{end}");
}

/// One at a time, as in `chat_pair_two_node_v62`: a node keeps process-wide state
/// (the mesh that runs, `mesh_runtime::current`), and a real process is one node.
/// Side by side, the second of these failed about once in six runs, on 0.7.11 as
/// well ("the one agent never came"), and never in ten runs by itself.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_is_one_on_every_device_its_owner_adds_it_to() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,ciris_server::agent_state=info,ciris_server::agent_decisions=info,ciris_server::agent_places=info,ciris_server::auth::ownership=info")
        .with_ansi(false)
        .try_init();
    let al: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let bl: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let a = Home::up(rooms_support::node_with_agent("aga", 0x31, 0x32, Some((al, Vec::new())), true).await).await;
    a.node.claimed.as_ref().expect("A is claimed");
    let ada = a.node.person.clone();

    // 1. The person owns the node, so they own the agent that runs on it, and
    // its content keys are stated: the loop does it with their key.
    let ready = until(60, || async { (a.about() == (Some(a.key.clone()), 1, 0)).then_some(()) }).await;
    assert!(ready.is_some(), "A's agent never got ready: {:?}", a.state.changes(0));
    let dir = a.brain.federation_directory();
    assert_eq!(ownership::owner_of(dir.as_ref(), &a.key).await.expect("read"), Some(ada.clone()));
    assert_eq!(ownership::nodes_owned_by(dir.as_ref(), &ada).await.expect("read"), [a.node.node_key.clone()]);
    assert_eq!(ownership::agents_owned_by(dir.as_ref(), &ada).await.expect("read"), [a.key.clone()]);
    assert_eq!(a.owes().await, []);
    a.keep("notes/harbour", json!({"said": "meet at the old harbour"})).await;
    a.keep("notes/ferry", json!({"said": "it leaves at nine"})).await;
    let begun = std::time::Instant::now();
    assert_eq!(a.state.who_decides("wakeup", now_ms()).await, Who::Here);
    assert!(begun.elapsed() < Duration::from_secs(2), "there is nobody to wait for");

    // 2. A device added later, where a second agent runs. The person's key is
    // not there: the device's own key states what they say of its agent.
    let b = Home::up(rooms_support::node_with_agent("agb", 0x33, 0x34, Some((bl, vec![al])), false).await).await;
    add_device(&a.node, &b.node).await;
    let ready = until(60, || async { (b.about() == (Some(b.key.clone()), 1, 0)).then_some(()) }).await;
    assert!(ready.is_some(), "B's agent never got ready: {:?}", b.state.changes(0));
    b.keep("notes/harbour", json!({"said": "nothing yet", "seen": "B"})).await;

    // 3. Two agents of one person's. Each is told apart on the other device.
    let two = until(90, || async {
        let (st, l) = a.ask("GET", "/v1/self/agents", None).await;
        assert_eq!(st, 200, "{l}");
        (l["agents"].as_array()?.len() == 2).then_some(l)
    })
    .await
    .expect("A hears of the agent on B");
    let of = |l: &Value, key: &str| l["agents"].as_array().unwrap().iter().find(|x| x["agent"] == key).cloned();
    assert_eq!(of(&two, &a.key).expect("A's")["here"], true, "{two}");
    assert_eq!(of(&two, &b.key).expect("B's")["here"], false, "{two}");
    assert_eq!(a.says("notes/harbour").await, Some(json!({"said": "meet at the old harbour"})), "two agents: nothing crosses");

    // 4. The person makes the agent on B a place of A's.
    let seen = b.state.changes(0).next;
    let joined = b.joins(&a.key).await;
    assert_eq!(joined["rows"].as_array().map(Vec::len), Some(1), "stated once, at `self`: {joined}");
    let one = (Some(a.key.clone()), 2, 0);
    let ready = until(90, || async { (a.about() == one && b.about() == one).then_some(()) }).await;
    assert!(ready.is_some(), "A says {:?}, B says {:?}", a.state.changes(0), b.state.changes(0));
    let (_, l) = b.ask("GET", "/v1/self/agents", None).await;
    let agents = l["agents"].as_array().expect("agents");
    assert_eq!(agents.len(), 1, "one agent: {l}");
    let keys: Vec<_> = agents[0]["places"].as_array().unwrap().iter().map(|p| (p["key"].clone(), p["first"].clone(), p["here"].clone(), p["reads"].clone())).collect();
    assert_eq!(keys, [(json!(a.key), json!(true), json!(false), json!(true)), (json!(b.key), json!(false), json!(true), json!(true))], "{l}");

    // 5. What A knew is known on B, and the brain there is told of it. What B
    // had noted under the same name as an agent of its own is left alone until
    // its brain, told that the agent is another, puts it again: what the agent
    // says stands, and what only B had noted is added to it, on A as well.
    let ferry = json!({"said": "it leaves at nine"});
    let read = until(60, || async { (b.says("notes/ferry").await? == ferry).then_some(()) }).await;
    assert!(read.is_some(), "B reads {:?}", b.says("notes/ferry").await);
    let told = b
        .waits_for("the change its brain is told of", || async {
            let told = b.state.changes(seen);
            told.nodes.iter().any(|n| n.node_id == "notes/ferry").then_some(told)
        })
        .await;
    assert_eq!(told.about.agent, Some(a.key.clone()));
    assert_eq!(b.says("notes/harbour").await, Some(json!({"said": "nothing yet", "seen": "B"})));
    b.puts_again("notes/harbour").await;
    let both = json!({"said": "meet at the old harbour", "seen": "B"});
    for home in [&b, &a] {
        home.waits_for("the note of both", || async { (home.says("notes/harbour").await? == both).then_some(()) }).await;
    }

    // 6. Either writes and the other reads it: soon, for the mesh is told.
    for (from, to, said) in [(&b, &a, "the harbour is closed"), (&a, &b, "then at the mill")] {
        let begun = std::time::Instant::now();
        from.keep("notes/harbour", json!({ "said": said })).await;
        let read = until(60, || async { (to.says("notes/harbour").await? == json!({ "said": said })).then_some(()) }).await;
        assert!(read.is_some(), "{} never read what {} wrote", to.node.name, from.node.name);
        println!("{} read what {} wrote after {:?}", to.node.name, from.node.name, begun.elapsed());
        assert!(begun.elapsed() < Duration::from_secs(20), "the mesh was not told");
    }
    assert!(b.brain.agent_graph_forget_node("notes/harbour", GraphScope::Local).await.expect("forgotten"));
    let gone = until(60, || async { a.read("notes/harbour").await.is_none().then_some(()) }).await;
    assert!(gone.is_some(), "A still has what the agent forgot on B");

    // 7. It wakes up once. Both places are started in the same moment: one of
    // them does it for both, and the other hears of it. A place that is started
    // again after that wakes up again. A refusal to stop answers the place that
    // was waiting for the answer, and not one that is asked after it.
    let asked = now_ms();
    let (first, second) = one_decides(&a, &b, "wakeup", asked).await;
    first.state.has_decided("wakeup", asked, Some(COMPLETED), None).await;
    let heard = second.hears_who_decided("wakeup", asked).await;
    assert!(decided_by(first, &heard, COMPLETED), "{heard:?}");
    let later = second.state.who_decides("wakeup", now_ms()).await;
    assert!(decided_by(first, &later, COMPLETED), "it holds for a while: {later:?}");
    assert_eq!(first.state.who_decides("wakeup", now_ms()).await, Who::Here, "started again");

    let asked = now_ms();
    assert_eq!(second.state.who_decides("shutdown", asked).await, Who::Here);
    let waits = first.state.who_decides("shutdown", asked).await;
    assert!(matches!(&waits, Who::Elsewhere { place, .. } if *place == second.key), "{waits:?}");
    let why = "somebody is in the middle of a sentence";
    second.state.has_decided("shutdown", asked, Some("rejected"), Some(why)).await;
    let heard = first.hears_who_decided("shutdown", asked).await;
    assert!(decided_by(second, &heard, "rejected"), "{heard:?}");
    assert!(matches!(&heard, Who::Decided { why: Some(w), .. } if w == why), "{heard:?}");

    // Asked anew, A cannot decide: B, which was waiting for it, does.
    let asked = now_ms();
    assert_eq!(first.state.who_decides("shutdown", asked).await, Who::Here);
    let waits = second.state.who_decides("shutdown", asked).await;
    assert!(matches!(&waits, Who::Elsewhere { place, .. } if *place == first.key), "{waits:?}");
    first.state.has_decided("shutdown", asked, None, None).await;
    assert_eq!(second.hears_who_decided("shutdown", asked).await, Who::Here);

    // 8. A place says it to the other as well as writing it. Nobody tells the
    // mesh of the rows any more, so none crosses, and still one of them decides
    // and the other hears at once what it came to. Asked anew, neither waits for
    // what was said the time before.
    for home in [&a, &b] {
        let _ = home.stop.send(true);
        home.waits_for("the end of its loop", || async { home.running.is_finished().then_some(()) }).await;
    }
    let mut rows_came = true;
    for n in 0..5 {
        let (what, asked, begun) = (format!("a rest, {n}"), now_ms(), std::time::Instant::now());
        let (first, second) = one_decides(&a, &b, &what, asked).await;
        println!("told directly, both knew who decides after {:?}", begun.elapsed());
        first.state.has_decided(&what, asked, Some("rejected"), None).await;
        let heard = second.state.who_decides(&what, asked).await;
        assert!(decided_by(first, &heard, "rejected"), "{heard:?}");
        let held = second.brain.agent_record_read(&format!("decides/{what}")).await.expect("the record is read");
        for home in [second, first] {
            let asked = now_ms();
            assert_eq!(home.state.who_decides(&what, asked).await, Who::Here);
            home.state.has_decided(&what, asked, Some("rejected"), None).await;
        }
        // The mesh looks at the store by itself every so often.
        rows_came = held.heads.iter().any(|v| v.signer == first.key);
        if !rows_came {
            break;
        }
    }
    assert!(!rows_came, "the rows crossed every time, so this shows nothing");

    // 9. B is switched off while it is deciding. A, which is started again too,
    // waits to be linked and then decides alone. B comes on later, is asked at
    // once, and hears what A decided: it does not go on with what it had begun.
    // Where both are started together there is still one that decides.
    assert_eq!(b.state.who_decides("a stop", now_ms()).await, Who::Here);
    b.node.mesh.as_ref().unwrap().store_changed().await;
    a.waits_for("what B is about to do, as a row", || async {
        assert!(matches!(a.state.who_decides("a stop", now_ms()).await, Who::Elsewhere { .. }));
        let held = a.brain.agent_record_read("decides/a stop").await.ok()?;
        held.heads.iter().any(|v| v.signer == b.key).then_some(())
    })
    .await;
    let off = b.ends().await;
    let a = Home::up(a.ends().await.started_again(al, Vec::new()).await).await;
    let (begun, asked) = (std::time::Instant::now(), now_ms());
    assert_eq!(a.state.who_decides("a stop", asked).await, Who::Here);
    assert!(begun.elapsed() > Duration::from_secs(10), "it waits to be linked");
    a.state.has_decided("a stop", asked, Some(COMPLETED), None).await;
    let b = Home::up(off.started_again(bl, vec![al]).await).await;
    let begun = std::time::Instant::now();
    let heard = b.state.who_decides("a stop", now_ms()).await;
    println!("B, started after A had decided, heard of it after {:?}", begun.elapsed());
    assert!(decided_by(&a, &heard, COMPLETED), "{heard:?}");
    let (off_a, off_b) = tokio::join!(a.ends(), b.ends());
    let (a, b) = tokio::join!(off_a.started_again(al, Vec::new()), off_b.started_again(bl, vec![al]));
    let (a, b) = (Home::up(a).await, Home::up(b).await);
    let begun = std::time::Instant::now();
    one_decides(&a, &b, "a start", now_ms()).await;
    println!("both, started together, knew who decides after {:?}", begun.elapsed());

    // 10. The agent asks its owner from B, as the one agent it is. They answer
    // on A with their own key, and what follows on B is the agent's as well.
    let (reason, text) = ("11".repeat(32), "ab".repeat(32));
    let asked = deferral::emit_deferral_request(&b.brain, "deferral-b", &reason).await.expect("B asks");
    b.node.mesh.as_ref().unwrap().store_changed().await;
    a.waits_for("what the agent asks on B", || async {
        let of = deferral::deferrals_of(&a.brain, None).await.ok()?;
        assert_eq!(of["agent"], json!(a.key), "{of}");
        (of["requests"] == json!([asked])).then_some(())
    })
    .await;
    let answered = a
        .waits_for("the request the owner answers", || async {
            deferral::sign_deferral_response(&a.brain, &a.node.pen, &asked, true, Some(&text)).await.ok()
        })
        .await;
    a.node.mesh.as_ref().unwrap().store_changed().await;
    let amended = b
        .waits_for("the owner's answer", || async {
            deferral::emit_identity_amendment(&b.brain, &text, &answered, None).await.ok()
        })
        .await;
    b.node.mesh.as_ref().unwrap().store_changed().await;
    for home in [&a, &b] {
        let profile = home
            .waits_for("the amendment as the agent's own", || async {
                let p = amendment_profile(&home.brain, &a.key).await.ok()?;
                (p["state"] == "anchored").then_some(p)
            })
            .await;
        assert_eq!(profile["chain"], json!([amended]), "{}: {profile}", home.node.name);
    }

    // 11. The person takes B's device out again, on A. B's agent is its own
    // again, theirs, and what it writes as itself no longer reaches A's.
    let path = format!("/v1/self/agents/{}/places/{}/end", a.key, b.key);
    let (st, no) = a.ask("POST", &path, Some(json!({}))).await;
    assert_eq!((st, &no["reason_id"]), (StatusCode::BAD_REQUEST, &json!("agent_places.keep_required")), "{no}");
    a.keep("notes/mill", json!({"said": "bring the lamp"})).await;
    let (st, ended) = a.ask("POST", &path, Some(json!({ "keep": true }))).await;
    assert_eq!(st, 200, "{ended}");
    let alone = until(90, || async {
        (a.about() == (Some(a.key.clone()), 1, 0) && b.about() == (Some(b.key.clone()), 1, 0)).then_some(())
    })
    .await;
    assert!(alone.is_some(), "A says {:?}, B says {:?}", a.state.changes(0), b.state.changes(0));
    b.keep("notes/mill", json!({"said": "I am my own"})).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(a.says("notes/mill").await, Some(json!({"said": "bring the lamp"})));

    // 12. Added once more, and then B is started over: its agent goes out of A's
    // and is nobody's, by one signed act of the owner's that both devices keep.
    b.joins(&a.key).await;
    let ready = until(90, || async { (a.about() == one && b.about() == one).then_some(()) }).await;
    assert!(ready.is_some(), "A says {:?}, B says {:?}", a.state.changes(0), b.state.changes(0));
    b.puts_again("notes/mill").await;
    b.waits_for("the note A has", || async { (b.says("notes/mill").await? == json!({"said": "bring the lamp"})).then_some(()) }).await;
    b.keep("notes/lamp", json!({"said": "it is in the shed"})).await;
    a.waits_for("the last note from B", || async { a.says("notes/lamp").await }).await;
    let pen = b.node.rooms.seated_device_pen(&ada).await.expect("read").expect("B's device is the person's");
    let AgentEnds::Ended(ends) = ends::sign_agent_ends(&b.brain, pen.signer(), &b.node.node_key).await else {
        panic!("B's agent is not ended");
    };
    assert_eq!((ends.node.as_str(), ends.bindings.len(), ends.statements.len()), (b.key.as_str(), 1, 2), "{ends:?}");
    ends::save(&b.node.home, &ends).expect("the ends are kept");
    ends::note_ended(&ends);
    assert_eq!(ends::put_all(&b.brain, &ends).await, 2);
    b.node.mesh.as_ref().unwrap().store_changed().await;
    a.waits_for("the end of B's place", || async { (a.about() == (Some(a.key.clone()), 1, 0)).then_some(()) }).await;
    let (_, l) = a.ask("GET", "/v1/self/agents", None).await;
    assert_eq!(l["agents"].as_array().map(Vec::len), Some(1), "B's key is no agent of Ada's: {l}");
    assert_eq!(l["agents"][0]["places"][1]["live"], json!(false), "{l}");
    assert_eq!(a.says("notes/lamp").await, Some(json!({"said": "it is in the shed"})), "what B wrote as the agent stands");

    // The store B opens after that is empty but for what the home kept.
    let fresh = rooms_support::agent_engine("agb", 0x34, "sqlite::memory:").await;
    ends::settle_once(&fresh, &b.node.home).await;
    let here = places::here(&fresh).await.expect("read").expect("an agent runs here");
    assert_eq!((here.agent.as_str(), here.owner.as_deref()), (b.key.as_str(), None), "nobody's, and nobody else's place");
    assert!(ends::load(&b.node.home).expect("read").is_empty(), "the ends have concluded there");

    a.down().await;
    b.down().await;
}

/// The home an agent BEGAN on is started over while the agent runs on another
/// device of its owner's too. Its store is gone, the keys of the home are kept,
/// and the person claims it once more with theirs. The agent there is the one it
/// was, and it gets back what it had kept from the other place. What its brain
/// wrote before it heard of that (every fresh home writes settings, and edits
/// them) replaces nothing the agent knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_home_an_agent_began_on_is_started_over() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,ciris_server::agent_state=info,ciris_server::agent_decisions=info,ciris_server::agent_places=info,ciris_server::auth::ownership=info")
        .with_ansi(false)
        .try_init();
    let al: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let bl: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let a = Home::up(rooms_support::node_with_agent("sta", 0x41, 0x42, Some((al, Vec::new())), true).await).await;
    a.node.claimed.as_ref().expect("A is claimed");
    let ada = a.node.person.clone();
    a.waits_for("its owner", || async { (a.about() == (Some(a.key.clone()), 1, 0)).then_some(()) }).await;
    a.keep("notes/harbour", json!({"said": "meet at the old harbour"})).await;
    a.keep("notes/ferry", json!({"said": "it leaves at nine"})).await;
    let b = Home::up(rooms_support::node_with_agent("stb", 0x43, 0x44, Some((bl, vec![al])), false).await).await;
    add_device(&a.node, &b.node).await;
    b.waits_for("its owner", || async { (b.about() == (Some(b.key.clone()), 1, 0)).then_some(()) }).await;
    b.joins(&a.key).await;
    let one = (Some(a.key.clone()), 2, 0);
    for home in [&a, &b] {
        home.waits_for("the one agent", || async { (home.about() == one).then_some(()) }).await;
    }
    b.waits_for("what A knew", || async { b.says("notes/ferry").await }).await;
    assert!(b.brain.agent_graph_forget_node("notes/ferry", GraphScope::Local).await.expect("forgotten"));
    b.keep("notes/mill", json!({"said": "bring the lamp"})).await;
    a.waits_for("what B did", || async {
        (a.says("notes/mill").await.is_some() && a.read("notes/ferry").await.is_none()).then_some(())
    })
    .await;

    // The person starts A over: the node is nobody's, the agent stays theirs.
    let end = ends::sign_ends(&a.node.engine, a.node.pen.signer(), &a.node.node_key).await.expect("signed").expect("an owner");
    let agent = ends::sign_agent_ends(&a.brain, a.node.pen.signer(), &a.node.node_key).await;
    assert!(matches!(agent, AgentEnds::RunsElsewhere), "the agent runs on B too");
    ends::save(&a.node.home, &end).expect("kept in the home");
    ends::note_ended(&end);
    ends::put_all(&a.brain, &end).await;
    a.node.mesh.as_ref().unwrap().store_changed().await;
    let of_b = b.brain.federation_directory();
    b.waits_for("the end of A as a device of Ada's", || async {
        (ownership::nodes_owned_by(of_b.as_ref(), &ada).await.ok()? == [b.node.node_key.clone()]).then_some(())
    })
    .await;

    // They claim it once more, with nobody else there. The brain writes what it
    // writes on every fresh home, and changes some of it.
    let away: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let a = Home::up(a.ends().await.started_over(0x41, 0x42, away, Vec::new()).await).await;
    a.node.claimed.as_ref().expect("A is claimed again");
    assert_eq!(a.node.person, ada);
    a.waits_for("its owner", || async { (a.about() == (Some(a.key.clone()), 1, 0)).then_some(()) }).await;
    assert_eq!(a.read("notes/harbour").await, None, "an empty store");
    for said in ["a fresh start", "a fresh start, and changed at once", "a fresh start, and changed again"] {
        a.keep("notes/harbour", json!({ "said": said })).await;
        a.keep("notes/ferry", json!({ "said": said })).await;
    }
    a.keep("notes/tide", json!({"said": "low at noon"})).await;
    b.keep("notes/harbour", json!({"said": "the harbour is closed"})).await;

    // Then the two find each other again.
    let a = Home::up(a.ends().await.started_again(al, vec![bl]).await).await;
    for home in [&a, &b] {
        home.waits_for("the one agent", || async { (home.about() == one).then_some(()) }).await;
        home.waits_for("what the agent knows", || async {
            let harbour = home.says("notes/harbour").await? == json!({"said": "the harbour is closed"});
            let mill = home.says("notes/mill").await? == json!({"said": "bring the lamp"});
            let tide = home.says("notes/tide").await? == json!({"said": "low at noon"});
            (harbour && mill && tide && home.read("notes/ferry").await.is_none()).then_some(())
        })
        .await;
    }
    // What either writes from now on, the other reads.
    a.keep("notes/harbour", json!({"said": "open again"})).await;
    b.waits_for("what A wrote", || async { (b.says("notes/harbour").await? == json!({"said": "open again"})).then_some(()) }).await;
    b.keep("notes/mill", json!({"said": "and the oil"})).await;
    a.waits_for("what B wrote", || async { (a.says("notes/mill").await? == json!({"said": "and the oil"})).then_some(()) }).await;

    a.down().await;
    b.down().await;
}

/// CIRISServer#1174: only its owner says whether an agent's traces are analysed. Here,
/// because the one who asks is on a device of their own: this program sets no identity
/// for the process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_but_its_owner_says_whether_an_agents_traces_are_analysed() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let phone = rooms_support::node("phone5", 0xC1, None).await;
    let ada = phone.pen.signer();
    let (one, brain, agent) = managed_home::managed("home5", 0xD1, 0xD2, &phone, ada).await;
    managed_home::settled(&phone, ada, &one, &brain).await;
    let bob = rooms_support::node("bob5", 0xE1, None).await;
    let of = format!("/v1/self/consent/capacity-analysis?agent={agent}");
    for (who, is) in [(&bob, StatusCode::FORBIDDEN), (&phone, StatusCode::OK)] {
        rooms_support::carry(&brain, &who.engine).await;
        for method in ["POST", "GET", "DELETE"] {
            let (st, said) = call(&who.chat, method, &of, Some(&who.token), None).await;
            assert_eq!(st, is, "{} {method}: {said}", who.name);
            if is == StatusCode::FORBIDDEN {
                assert_eq!(said["reason_id"], "consent.consent_signer_not_owner", "{said}");
            }
        }
    }
}
