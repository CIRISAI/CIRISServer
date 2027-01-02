//! **A node asks a service outside the mesh itself, and signs what it was
//! answered** (CC 3.1.9.4, CC 2.7.11): the door of `src/units`, on a claimed node
//! with a service on this machine that answers what each test tells it to.
//!
//! What is asked of a model, and what its answers mean, is tested beside the
//! adapter (`src/units/model_tests.rs`). Here: who may ask, the switches, the
//! halt, the key and its place, the row, and the order of the owner's models.
//!
//! And what the node keeps for code it does not hold, which the agent runs: who
//! let it in, and the log that registered it (`src/units/admission.rs`).
//!
//! `cargo test --features test-anchor --test units`

mod rooms_support;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::prelude::Engine;
use ciris_server::graph_config::{set_config, ConfigScope, ConfigValue};
use ciris_server::units::NodeDoor;
use ciris_units::{Ask, Asker, BytesOf, Call, Digest, Door as _, Purpose, Refusal, Row, Status, Unsigned, Whose};
use rooms_support::{call, node, node_with_agent, Node};
use serde_json::{json, Map, Value};

/// One request a service was sent.
#[derive(Debug, Clone)]
struct Got {
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// A service on this machine: it keeps what it was sent and answers what it was
/// told to, the next answer each time and the last one for ever.
#[derive(Clone, Default)]
struct Service {
    at: String,
    got: Arc<Mutex<Vec<Got>>>,
    says: Arc<Mutex<VecDeque<(u16, String)>>>,
}

impl Service {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let at = format!("http://{}", listener.local_addr().expect("address"));
        let this = Self { at, ..Self::default() };
        let app = axum::Router::new().fallback(Self::answer).with_state(this.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        this
    }

    async fn answer(State(this): State<Self>, uri: Uri, headers: HeaderMap, body: Bytes) -> (StatusCode, String) {
        this.got.lock().unwrap().push(Got { path: uri.to_string(), headers, body: body.to_vec() });
        let mut says = this.says.lock().unwrap();
        let (status, said) = if says.len() > 1 { says.pop_front() } else { says.front().cloned() }.unwrap_or((500, String::new()));
        (StatusCode::from_u16(status).unwrap(), said)
    }

    /// Answer these, one after another.
    fn says(&self, all: &[(u16, &str)]) {
        *self.says.lock().unwrap() = all.iter().map(|(status, said)| (*status, (*said).to_owned())).collect();
    }

    /// What it was sent since this was asked last.
    fn got(&self) -> Vec<Got> {
        std::mem::take(&mut self.got.lock().unwrap())
    }
}

/// An answer of a model, with something in it that nobody may find elsewhere.
const ANSWER: &str = r#"{"model":"m-1","choices":[{"message":{"content":"The ANSWER is ja."},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":4}}"#;
const KEY: &str = "sk-KEY-do-not-show";

/// A claimed node, its door, and the door's routes.
struct Here {
    node: Node,
    door: Arc<NodeDoor>,
    routes: axum::Router,
}

impl Here {
    fn of(node: Node) -> Self {
        let data = node.home.join("data");
        // As a boot does before it opens anything.
        std::fs::create_dir_all(&data).expect("the data folder");
        let door = NodeDoor::open(Arc::clone(&node.engine), &data).expect("the door");
        let routes = ciris_server::units::router(Arc::clone(&door));
        Self { node, door, routes }
    }

    async fn ask_route(&self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.routes, method, path, token, body).await
    }

    /// As its owner does it in the app.
    async fn owner(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.ask_route(method, path, Some(&self.node.token), body).await
    }

    /// Set the model `name` at `service`, with a key.
    async fn model(&self, name: &str, service: &Service, rank: i64) {
        let setting = json!({ "address": format!("{}/v1", service.at), "model": format!("m-{name}"), "wants_key": true, "rank": rank });
        let path = format!("/v1/units/model/settings/{name}");
        let said = self.owner("PUT", &path, Some(json!({ "setting": setting, "secret": format!("{KEY}-{name}\n") }))).await;
        assert_eq!(said, (StatusCode::OK, json!({ "kept": true })));
    }

    async fn set(&self, key: &str, value: ConfigValue) {
        set_config(&self.node.engine, key, value, "test", ConfigScope::Local).await.expect("set");
    }

    /// The rows that stand for what models answered this node.
    async fn rows(&self) -> Vec<(AdmittedRow, Vec<u8>)> {
        let dir = self.node.engine.federation_directory();
        let family = ciris_verify_core::namespace_match::family_id("observation:result:{kind}");
        let held = dir.edition2_statements_about(&family, &self.node.node_key).await.expect("the rows");
        held.into_iter().map(|b| (decode_statement(&b).expect("a row"), b)).collect()
    }
}

/// The question of every test, with something in it that nobody may find
/// elsewhere.
fn question() -> Map<String, Value> {
    let q = json!({ "messages": [{ "role": "user", "content": "The QUESTION?" }], "most_tokens": 50, "temperature": 0.5 });
    q.as_object().cloned().expect("arguments")
}

fn the_call() -> Call {
    Call::tool(ciris_units::MODEL_TOOL, question(), "")
}

fn by(purpose: Purpose) -> Asker {
    Asker::Agent { thought: "th-1".into(), task: Some("task-1".into()), purpose }
}

async fn ask(door: &NodeDoor, call: Call, asker: Asker) -> Result<ciris_units::Answer, Refusal> {
    door.ask(Ask { call, asker, patience_ms: Some(20_000) }).await
}

fn holds(all: &[u8], what: &str) -> bool {
    all.windows(what.len()).any(|w| w == what.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_asks_a_model_and_the_node_signs_what_it_answered() {
    let here = Here::of(node("units-row", 0x61, None).await);
    let service = Service::start().await;
    service.says(&[(200, ANSWER)]);
    let asked = json!({ "tool": "model.ask", "arguments": question() });

    // No model yet: nothing is asked, and the owner is told why.
    let (st, no) = here.owner("POST", "/v1/units/ask", Some(asked.clone())).await;
    assert_eq!((st, no["reason_id"].as_str(), no["whose"].as_str()), (StatusCode::CONFLICT, Some("units.no_model"), Some("node")), "{no}");

    here.model("main", &service, 0).await;
    let (st, all) = here.owner("GET", "/v1/units", None).await;
    assert_eq!(st, StatusCode::OK);
    let unit = &all["units"][0];
    assert_eq!((unit["id"].as_str(), unit["on"].as_bool(), unit["recorded"].as_bool()), (Some("model"), Some(true), Some(false)), "{all}");
    assert_eq!(unit["settings"][0]["name"], "main");
    assert_eq!(unit["settings"][0]["secret_for"].as_str(), Some(service.at.as_str()), "the place of the key is shown");
    assert!(!all.to_string().contains(KEY), "and the key is not");

    let before = Instant::now();
    let (st, answer) = here.owner("POST", "/v1/units/ask", Some(asked)).await;
    println!("one question, signed for, took {:?}", before.elapsed());
    assert_eq!((st, answer["said"]["text"].as_str()), (StatusCode::OK, Some("The ANSWER is ja.")), "{answer}");

    // What went out: one request, with the key, without what was typed behind it.
    let got = service.got();
    assert_eq!((got.len(), got[0].path.as_str()), (1, "/v1/chat/completions"));
    assert_eq!(got[0].headers["authorization"], format!("Bearer {KEY}-main"));
    assert!(got[0].headers["user-agent"].to_str().unwrap().starts_with("CIRISServer/"));

    // The row: what was asked and what came back, by their digests.
    let capture: ciris_units::Capture = serde_json::from_value(answer["captures"][0].clone()).expect("a capture");
    let Row::Signed(id) = &capture.row else { panic!("{:?}", capture.row) };
    let rows = here.rows().await;
    assert_eq!(rows.len(), 1);
    let (row, bytes) = &rows[0];
    println!("its row has {} bytes", bytes.len());
    let text = |name: &str| row.payload.get_text(name).and_then(|v| v.as_text()).map(str::to_owned);
    assert_eq!(&row.row_id.hex(), id);
    assert_eq!((row.iss.as_str(), row.sub.as_str()), (here.node.node_key.as_str(), here.node.node_key.as_str()), "the node signs, of itself");
    assert_eq!(text("dimension").as_deref(), Some("observation:result:llm:v1"));
    assert_eq!((text("status").as_deref(), text("cohort_scope").as_deref()), (Some("answered"), Some("self")));
    let host = service.at.trim_start_matches("http://");
    assert_eq!(text("endpoint"), Some(format!("{host}/v1/chat/completions")));
    let mut sent = format!("POST {}/v1/chat/completions\n", service.at).into_bytes();
    sent.extend_from_slice(&got[0].body);
    assert_eq!((capture.request, capture.response), (BytesOf::of(&sent), Some(BytesOf::of(ANSWER.as_bytes()))));
    let digests = |b: BytesOf| (ciris_verify_core::cde::digest_value(&b.digest.0), b.size);
    for (member, of) in [("request", capture.request), ("response", capture.response.unwrap())] {
        let said = row.payload.get_text(member).expect(member);
        let (digest, size) = digests(of);
        assert_eq!((said.get_text("digest"), said.get_text("size").and_then(|v| v.as_u64())), (Some(&digest), Some(size)), "{member}");
    }
    assert_eq!(row.payload.get_text("call"), Some(&ciris_verify_core::cde::digest_value(&the_call().fingerprint().unwrap().0)));
    assert!(row.payload.get_text("refs").and_then(|r| r.get_text("head")).is_some(), "an owned node names its owner's binding");
    for secret in ["QUESTION", "ANSWER", "sk-KEY"] {
        assert!(!holds(bytes, secret), "{secret} stands in the row");
    }

    // The unit is the one that is listed, and its digest is of the file that ships.
    let shipped = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/python/ciris_server/units/model.cbor")).unwrap();
    assert_eq!((capture.unit, unit["digest"].as_str().map(str::to_owned)), (Digest::of(&shipped), Some(Digest::of(&shipped).to_string())));

    // Forgotten, and the key with it.
    let said = here.owner("DELETE", "/v1/units/model/settings/main", None).await;
    assert_eq!(said, (StatusCode::OK, json!({ "forgotten": true })));
    let (_, all) = here.owner("GET", "/v1/units", None).await;
    assert_eq!(all["units"][0].get("settings"), None, "what is not set is not listed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_but_the_owner_sets_or_asks() {
    let here = Here::of(node("units-gate", 0x62, None).await);
    let service = Service::start().await;
    service.says(&[(200, ANSWER)]);
    here.model("main", &service, 0).await;
    let stranger = a_session(&here.node.engine, "wa-stranger", ciris_persist::wa_cert::WaRole::Observer).await;
    let setting = json!({ "setting": { "address": format!("{}/v1", service.at), "model": "m" }, "secret": "sk-theirs" });
    let asked = json!({ "tool": "model.ask", "arguments": question() });
    for (method, path, body) in [
        ("GET", "/v1/units", None),
        ("PUT", "/v1/units/model/settings/main", Some(setting)),
        ("DELETE", "/v1/units/model/settings/main", None),
        ("POST", "/v1/units/ask", Some(asked)),
    ] {
        for (token, want) in [(None, StatusCode::UNAUTHORIZED), (Some("none"), StatusCode::UNAUTHORIZED), (Some(stranger.as_str()), StatusCode::FORBIDDEN)] {
            let (st, said) = here.ask_route(method, path, token, body.clone()).await;
            assert_eq!(st, want, "{method} {path} {token:?}: {said}");
        }
    }
    assert!(service.got().is_empty());

    // What does not read is answered without a word of it: a refusal is logged.
    let (st, no) = here.owner("PUT", "/v1/units/model/settings/main", Some(json!({ "secret": { "oops": KEY } }))).await;
    assert_eq!((st, no["reason_id"].as_str()), (StatusCode::BAD_REQUEST, Some("units.arguments_unreadable")));
    assert!(!no.to_string().contains(KEY), "{no}");
    for (path, body, code, why) in [
        ("/v1/units/none/settings/main", json!({ "setting": {} }), StatusCode::NOT_FOUND, "units.no_such_unit"),
        ("/v1/units/model/settings/main", json!({ "setting": { "address": "http://example.com/v1", "model": "m" } }), StatusCode::BAD_REQUEST, "units.setting_refused"),
        ("/v1/units/model/settings/main", json!({ "setting": { "address": "https://example.com/v1", "model": "m" }, "secret": "two words" }), StatusCode::BAD_REQUEST, "units.setting_refused"),
    ] {
        let (st, no) = here.owner("PUT", path, Some(body)).await;
        assert_eq!((st, no["reason_id"].as_str()), (code, Some(why)), "{no}");
    }
    let (st, no) = here.owner("POST", "/v1/units/ask", Some(json!({ "tool": "web:nothing" }))).await;
    assert_eq!((st, no["reason_id"].as_str()), (StatusCode::NOT_FOUND, Some("units.no_such_tool")), "{no}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_asks_what_was_reviewed_and_what_it_thinks_with() {
    let here = Here::of(node_with_agent("units-agent", 0x63, 0x64, None, true).await);
    let service = Service::start().await;
    service.says(&[(200, ANSWER)]);
    here.model("main", &service, 0).await;
    let reviewed = the_call().fingerprint().unwrap();

    ask(&here.door, the_call(), by(Purpose::Act { reviewed })).await.expect("what was reviewed is done");
    let thought = ask(&here.door, the_call(), by(Purpose::Thinking)).await.expect("a question of its thinking");
    assert!(matches!(thought.captures[0].row, Row::Signed(_)), "{thought:?}");
    assert_eq!(service.got().len(), 2);
    // The home's own key is the agent's. The node signs all the same.
    let agent = here.node.agent.as_ref().expect("an agent").local_derived_key_id().await.unwrap();
    let rows = here.rows().await;
    assert!(rows.len() == 2 && rows.iter().all(|(r, _)| r.iss == here.node.node_key && r.iss != agent), "{rows:?}");

    let mut another = the_call();
    another.arguments.insert("most_tokens".into(), json!(51));
    let mut elsewhere = the_call();
    elsewhere.channel = "room-2".into();
    for (call, purpose) in [(another, Purpose::Act { reviewed }), (elsewhere, Purpose::Act { reviewed }), (the_call(), Purpose::Context)] {
        let no = ask(&here.door, call, by(purpose)).await.expect_err("not reviewed");
        assert_eq!((no.whose, no.reason.as_str(), no.captures.len()), (Whose::Node, "action_not_reviewed", 0));
    }
    let mut too_exact = the_call();
    too_exact.arguments.insert("seed".into(), serde_json::from_str("123456789012345678901234567890").unwrap());
    let no = ask(&here.door, too_exact, Asker::Person).await.expect_err("no fingerprint");
    assert_eq!(no.reason, "call_argument_unrepresentable");
    assert!(service.got().is_empty(), "nothing left the node");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_owner_switched_off_stays_off_even_where_it_cannot_be_read() {
    let here = Here::of(node("units-off", 0x65, None).await);
    let service = Service::start().await;
    service.says(&[(200, ANSWER)]);
    here.model("main", &service, 0).await;

    here.set("units.sign.llm", ConfigValue::Bool(false)).await;
    let answer = ask(&here.door, the_call(), Asker::Person).await.expect("answered");
    assert_eq!(answer.captures[0].row, Row::Unsigned(Unsigned::SwitchedOff));
    assert!(here.rows().await.is_empty(), "and no row was written");

    here.set("units.on.model", ConfigValue::Bool(false)).await;
    let no = ask(&here.door, the_call(), Asker::Person).await.expect_err("switched off");
    assert_eq!((no.whose, no.reason.as_str()), (Whose::Node, "units.switched_off"));
    here.set("units.on.model", ConfigValue::Bool(true)).await;
    ask(&here.door, the_call(), Asker::Person).await.expect("switched on");

    // Anything that is not a yes is none.
    here.set("units.on.model", ConfigValue::Str("yes".into())).await;
    ask(&here.door, the_call(), Asker::Person).await.expect_err("no switch");
    here.set("units.on.model", ConfigValue::Null).await;
    ask(&here.door, the_call(), Asker::Person).await.expect("taken back: as if never set");
    service.got();

    // Two claims of one key that do not know of each other: neither is in force,
    // and one of them may be the owner's no.
    two_claims(&here.node.engine, "units.on.model").await;
    let no = ask(&here.door, the_call(), Asker::Person).await.expect_err("undecided");
    assert_eq!(no.reason, "units.switched_off");
    assert!(service.got().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_a_halt_nothing_is_sent_whoever_asks() {
    let here = Here::of(node("units-halt", 0x66, None).await);
    let service = Service::start().await;
    service.says(&[(200, ANSWER)]);
    here.model("main", &service, 0).await;
    here.model("other", &service, 1).await;
    ask(&here.door, the_call(), Asker::Person).await.expect("no halt");
    service.got();

    // As one that came over the mesh is held: in the store, with no file.
    let family = ciris_server::accord_halt_status::ACCORD_FAMILY_KEY_ID;
    here.node.engine.federation_directory().set_active_halt(family, "ab12", None).await.expect("a halt");
    for asker in [Asker::Person, Asker::Node, by(Purpose::Thinking), by(Purpose::Act { reviewed: the_call().fingerprint().unwrap() })] {
        let no = ask(&here.door, the_call(), asker).await.expect_err("halted");
        assert_eq!((no.whose, no.reason.as_str(), no.captures.len()), (Whose::Node, "admission_halted", 0));
    }
    let (st, no) = here.owner("POST", "/v1/units/ask", Some(json!({ "tool": "model.ask", "arguments": question() }))).await;
    assert_eq!((st, no["reason_id"].as_str()), (StatusCode::CONFLICT, Some("admission_halted")), "{no}");
    assert!(service.got().is_empty(), "nothing left the node, to the second model neither");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_goes_to_the_address_it_was_given_for() {
    let here = Here::of(node("units-key", 0x67, None).await);
    let (theirs, other) = (Service::start().await, Service::start().await);
    theirs.says(&[(200, ANSWER)]);
    other.says(&[(200, ANSWER)]);
    here.model("main", &theirs, 0).await;

    // The address changes and no key comes with it: the old one stays at home.
    let moved = json!({ "setting": { "address": format!("{}/v1", other.at), "model": "m", "wants_key": true } });
    let (st, _) = here.owner("PUT", "/v1/units/model/settings/main", Some(moved.clone())).await;
    assert_eq!(st, StatusCode::OK);
    let no = ask(&here.door, the_call(), Asker::Person).await.expect_err("no key for it");
    assert_eq!((no.whose, no.reason.as_str()), (Whose::Node, "units.key_for_another_place"));
    assert!(theirs.got().is_empty() && other.got().is_empty());

    // A server of one's own that wants none is told none.
    let mut keyless = moved;
    keyless["setting"]["wants_key"] = json!(false);
    here.owner("PUT", "/v1/units/model/settings/main", Some(keyless)).await;
    ask(&here.door, the_call(), Asker::Person).await.expect("answered");
    let got = other.got();
    assert!(got.len() == 1 && !got[0].headers.contains_key("authorization"), "{got:?}");

    // The same setting said again is no new row.
    let door = &here.door;
    let setting = json!({ "address": format!("{}/v1", other.at), "model": "m" });
    let versions = async || {
        let key = "units.model.main";
        ciris_server::graph_config::get_config(&here.node.engine, key).await.unwrap().map(|e| e.version)
    };
    door.keep("model", "main", setting.clone(), None).await.expect("kept");
    let before = versions().await;
    door.keep("model", "main", setting, None).await.expect("kept");
    assert_eq!(versions().await, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn when_a_model_does_not_answer_the_next_one_is_asked() {
    let here = Here::of(node("units-next", 0x68, None).await);
    let (first, second) = (Service::start().await, Service::start().await);
    first.says(&[(503, "busy"), (200, ANSWER)]);
    second.says(&[(200, ANSWER)]);
    here.model("first", &first, 1).await;
    here.model("second", &second, 2).await;

    let answer = ask(&here.door, the_call(), Asker::Person).await.expect("the second answers");
    assert_eq!(answer.said["model"], "second");
    let ended: Vec<_> = answer.captures.iter().map(|c| (c.status, matches!(c.row, Row::Signed(_)), c.response)).collect();
    assert_eq!(ended, [(Status::Failed, true, Some(BytesOf::of(b"busy"))), (Status::Answered, true, Some(BytesOf::of(ANSWER.as_bytes())))], "both are signed for");
    assert_eq!((first.got().len(), second.got().len()), (1, 1));

    // For a while the second is asked first.
    let answer = ask(&here.door, the_call(), Asker::Person).await.expect("answered");
    assert_eq!((answer.said["model"].as_str(), first.got().len()), (Some("second"), 0));
    // Who wants the first gets the first.
    let mut named = the_call();
    named.arguments.insert("model".into(), json!("first"));
    assert_eq!(ask(&here.door, named, Asker::Person).await.expect("answered").said["model"], "first");

    // A no of the service is signed for as well.
    second.says(&[(401, r#"{"error":{"message":"Incorrect API key provided: sk-KEY"}}"#)]);
    let mut named = the_call();
    named.arguments.insert("model".into(), json!("second"));
    let no = ask(&here.door, named, Asker::Person).await.expect_err("refused");
    assert_eq!((no.whose, no.reason.as_str(), no.captures[0].status), (Whose::Service, "units.key_refused", Status::Refused));
    assert!(matches!(no.captures[0].row, Row::Signed(_)) && !serde_json::to_string(&no).unwrap().contains("sk-KEY"), "{no:?}");

    // One that has nothing to say does not help while another can be asked. Of
    // the only one, whoever asked learns it.
    first.says(&[(200, r#"{"choices":[{"message":{"content":" "},"finish_reason":"length"}]}"#)]);
    second.says(&[(200, ANSWER)]);
    let answer = ask(&here.door, the_call(), Asker::Person).await.expect("the second answers");
    assert_eq!((answer.said["model"].as_str(), answer.captures.len()), (Some("second"), 2));
    let mut named = the_call();
    named.arguments.insert("model".into(), json!("first"));
    let empty = ask(&here.door, named, Asker::Person).await.expect("an answer");
    assert_eq!((empty.said["text"].as_str(), empty.said["finish"].as_str()), (Some(" "), Some("length")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn where_nobody_answers_there_is_nothing_to_sign() {
    let here = Here::of(node("units-gone", 0x69, None).await);
    // A port somebody had a moment ago.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let setting = json!({ "address": format!("http://{gone}/v1"), "model": "m", "wants_key": false });
    here.door.keep("model", "main", setting, None).await.expect("kept");
    let no = ask(&here.door, the_call(), Asker::Person).await.expect_err("nobody is there");
    assert_eq!((no.whose, no.reason.as_str()), (Whose::Unreachable, "units.unreachable"));
    assert_eq!((no.captures[0].status, no.captures[0].response, &no.captures[0].row), (Status::Failed, None, &Row::Unsigned(Unsigned::NothingCameBack)));

    // And one that takes the question and never says anything.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let setting = json!({ "address": format!("http://{}/v1", silent.local_addr().unwrap()), "model": "m", "wants_key": false });
    here.door.keep("model", "main", setting, None).await.expect("kept");
    let before = Instant::now();
    let no = here.door.ask(Ask { call: the_call(), asker: Asker::Person, patience_ms: Some(700) }).await.expect_err("late");
    assert_eq!((no.whose, no.reason.as_str()), (Whose::Unreachable, "units.late"));
    assert!((700..5000).contains(&before.elapsed().as_millis()), "{:?}", before.elapsed());
    // Its owner can say how long it may be silent, however long the asker waits.
    let setting = json!({ "address": format!("http://{}/v1", silent.local_addr().unwrap()), "model": "m", "wants_key": false, "silence_s": 1 });
    here.door.keep("model", "main", setting, None).await.expect("kept");
    let before = Instant::now();
    let no = ask(&here.door, the_call(), Asker::Person).await.expect_err("late");
    assert_eq!(no.reason, "units.late");
    assert!((1000..5000).contains(&before.elapsed().as_millis()), "{:?}", before.elapsed());
    assert!(here.rows().await.is_empty());
    let (st, no) = here.owner("POST", "/v1/units/ask", Some(json!({ "tool": "model.ask", "arguments": question(), "patience_ms": 300 }))).await;
    assert_eq!((st, no["reason_id"].as_str()), (StatusCode::BAD_GATEWAY, Some("units.late")), "{no}");
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[test]
fn each_adapter_ships_the_manifest_of_its_own_files() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut adapters = Vec::new();
    for folder in std::fs::read_dir(root.join("src/units")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_dir()) {
        let (mut left, mut files) = (vec![folder.clone()], Vec::new());
        while let Some(dir) = left.pop() {
            for path in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                if path.is_dir() {
                    left.push(path);
                } else {
                    let name = path.strip_prefix(&folder).unwrap().to_str().unwrap().replace('\\', "/");
                    files.push((name, std::fs::read(&path).unwrap()));
                }
            }
        }
        let id = folder.file_name().unwrap().to_str().unwrap().to_owned();
        let shipped = std::fs::read(root.join(format!("python/ciris_server/units/{id}.cbor"))).unwrap_or_default();
        let now = ciris_units::manifest(files.iter().map(|(name, bytes)| (name.as_str(), bytes.as_slice())));
        assert_eq!(shipped, now, "{id}: run `python3 tools/gen_units.py`");
        adapters.push(id);
    }
    assert!(adapters.contains(&"model".to_owned()), "{adapters:?}");
}

/// Somebody's session on this node.
async fn a_session(engine: &Arc<Engine>, wa: &str, role: ciris_persist::wa_cert::WaRole) -> String {
    let cert = json!({
        "wa_id": wa, "name": wa, "role": role, "pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "jwt_kid": format!("kid-{wa}"),
        "auto_minted": false, "scopes": [], "token_type": ciris_persist::wa_cert::TokenType::Session, "created": chrono::Utc::now(), "active": true,
    });
    let cert = serde_json::from_value(cert).expect("a certificate");
    ciris_server::auth::store::upsert(engine, cert).await.expect("kept");
    ciris_server::auth::session::test_support_issue_session_token(wa)
}

/// Two rows of the node's own that set `key` and do not name each other, as two
/// writers leave them that knew nothing of one another.
async fn two_claims(engine: &Arc<Engine>, key: &str) {
    use ciris_persist::ask::produce::{config_set, ClaimScope, ConfigSet, Pen};
    use ciris_verify_core::cde::Value as Cbor;
    let node = engine.local_derived_key_id().await.unwrap();
    let pen = Pen::from_identity_ref(&node).expect("the node's pen");
    for (n, on) in [(1, true), (2, false)] {
        let value = Cbor::Map(vec![(Cbor::Text("value".into()), Cbor::Bool(on))]);
        let set = ConfigSet {
            node: &pen.iss,
            key,
            value: &value,
            scope: ClaimScope::SelfCollective,
            head: None,
            replaces: None,
            asserted_at_ms: chrono::Utc::now().timestamp_millis() as u64 + n,
        };
        let statement = engine.sign_draft(&config_set(&pen, &set).expect("draft")).await.expect("signed");
        engine.put_edition2_statement(&statement, None).await.expect("put");
    }
    ciris_server::graph_config::invalidate();
}

/// A page as SearXNG gives it, and an article as the encyclopaedia does.
const PAGES: &str = r#"{"results":[{"title":"A PAGE","url":"https://example.org/a","content":"What stands on it"}]}"#;
const ARTICLES: &str = r#"{"query":{"pages":[{"index":1,"title":"An ARTICLE","fullurl":"https://de.wikipedia.org/wiki/A","extract":"Its first sentence."}]}}"#;

fn the_search() -> Call {
    Call::tool("web:search", json!({ "query": "SOUGHT words" }).as_object().cloned().expect("arguments"), "")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_search_asks_the_owners_services_and_the_node_signs_for_each() {
    let here = Here::of(node("units-search", 0x6a, None).await);
    let (engine, book) = (Service::start().await, Service::start().await);
    engine.says(&[(200, PAGES)]);
    book.says(&[(200, ARTICLES)]);
    // The one in the world is left out: a test asks nobody outside.
    for (name, setting) in [
        ("searxng", json!({ "address": engine.at })),
        ("mwmbl", json!({ "address": "" })),
        ("wikipedia", json!({ "address": format!("{}/{{language}}", book.at) })),
        ("language", json!({ "code": "de" })),
    ] {
        let said = here.owner("PUT", &format!("/v1/units/search/settings/{name}"), Some(json!({ "setting": setting }))).await;
        assert_eq!(said, (StatusCode::OK, json!({ "kept": true })), "{name}");
    }
    let reviewed = by(Purpose::Act { reviewed: the_search().fingerprint().unwrap() });

    let answer = ask(&here.door, the_search(), reviewed.clone()).await.expect("found");
    assert_eq!(answer.said["results"][0]["title"]["untrusted_text"], "A PAGE", "{}", answer.said);
    assert_eq!(answer.said["encyclopedia"][0]["title"]["untrusted_text"], "An ARTICLE", "{}", answer.said);
    let (asked, looked_up) = (engine.got(), book.got());
    assert_eq!((asked.len(), asked[0].path.as_str()), (1, "/search?q=SOUGHT+words&format=json&language=de"));
    assert!(looked_up.len() == 1 && looked_up[0].path.starts_with("/de/w/api.php?action=query&"), "{looked_up:?}");

    // A row for each that answered. What was looked for stands in none.
    let rows = here.rows().await;
    let text = |row: &AdmittedRow, name: &str| row.payload.get_text(name).and_then(|v| v.as_text()).map(str::to_owned).unwrap_or_default();
    let mut endpoints: Vec<_> = rows.iter().map(|(r, _)| text(r, "endpoint")).collect();
    endpoints.sort();
    let host = |s: &Service| s.at.trim_start_matches("http://").to_owned();
    let mut want = vec![format!("{}/search", host(&engine)), format!("{}/de/w/api.php", host(&book))];
    want.sort();
    assert_eq!(endpoints, want);
    for (row, bytes) in &rows {
        assert_eq!((text(row, "dimension").as_str(), text(row, "status").as_str()), ("observation:result:search:v1", "answered"));
        assert!(!holds(bytes, "SOUGHT") && !holds(bytes, "A PAGE") && !holds(bytes, "ARTICLE"));
    }

    // One that wants no more questions is signed for, named, and left alone.
    engine.says(&[(429, "")]);
    for asked in [1, 0] {
        let answer = ask(&here.door, the_search(), reviewed.clone()).await.expect("the encyclopaedia still answers");
        assert_eq!(answer.said["left_out"], json!(["your own SearXNG takes no more questions from here for now"]), "{}", answer.said);
        assert_eq!(engine.got().len(), asked);
    }
    assert_eq!(here.rows().await.len(), 2 + 1 + 2);
    book.got();

    // Under a halt neither is asked, and it is the halt that is told.
    let family = ciris_server::accord_halt_status::ACCORD_FAMILY_KEY_ID;
    here.node.engine.federation_directory().set_active_halt(family, "ab12", None).await.expect("a halt");
    let no = ask(&here.door, the_search(), Asker::Person).await.expect_err("halted");
    assert_eq!((no.whose, no.reason.as_str()), (Whose::Node, "admission_halted"));
    assert!(engine.got().is_empty() && book.got().is_empty());
}

/// A unit of code from outside, as the agent names it.
const CODE: &str = "canonical:sha256:c18101ef41741fae70bf454ebe233c5669f48fe4b6d71031a0aefd04a9b5b6ff";
const HOUR: u64 = 3_600_000;

fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis() as u64
}

/// What the owner lets in, on the home of `here`.
struct Admissions<'a> {
    here: &'a Here,
    routes: axum::Router,
}

impl<'a> Admissions<'a> {
    fn of(here: &'a Here) -> Self {
        let home = &here.node.home;
        let routes = ciris_server::units::admissions(Arc::clone(&here.node.engine), &home.join("identity"), home.join("user_seeds"));
        Self { here, routes }
    }

    fn log(&self) -> std::path::PathBuf {
        self.here.node.home.join("identity/unit_log.jsonl")
    }

    async fn owner(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.routes, method, path, Some(&self.here.node.token), body).await
    }

    /// Let `unit` in for an hour.
    async fn admit(&self, unit: &str) -> (StatusCode, Value) {
        self.owner("POST", "/v1/units/admitted", Some(json!({ "unit": unit, "capabilities": ["compute"], "hours": 1 }))).await
    }

    /// Trust this device's own log: the row that says so.
    async fn trust(&self) -> String {
        let (status, said) = self.owner("POST", "/v1/units/transparency", None).await;
        assert_eq!(status, StatusCode::OK, "{said}");
        said["row_id"].as_str().expect("a row").to_owned()
    }

    /// What each row does, by its id.
    async fn stand(&self) -> std::collections::BTreeMap<String, String> {
        let (status, said) = self.owner("GET", "/v1/units/admitted", None).await;
        assert_eq!(status, StatusCode::OK, "{said}");
        let state = |r: &Value| [&r["state"], &r["waits_for"]].iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(": ");
        said["admitted"].as_array().expect("rows").iter().map(|r| (r["row_id"].as_str().expect("an id").to_owned(), state(r))).collect()
    }

    /// What the agent's host is told of `CODE`, where it takes `owner` for the
    /// owner of this device.
    async fn told(&self, owner: &str) -> Value {
        json!(ciris_server::units::admitted_rows(&self.here.node.engine, CODE, Some(owner)).await.expect("read"))
    }

    async fn put(&self, statement: &[u8]) -> String {
        self.here.node.engine.put_edition2_statement(statement, None).await.expect("kept");
        ciris_persist::federation::edition2::names::RowId::of_statement(statement).expect("a row").hex()
    }
}

/// A row that lets `CODE` in, as `pen` signs it. Nobody registered it.
async fn an_admission(pen: &ciris_server::rooms::Writer, from_ms: u64, until_ms: u64) -> Vec<u8> {
    use ciris_verify_core::cde::{digest_value, Value as Cbor};
    let text = |s: &str| Cbor::Text(s.to_owned());
    let unit: [u8; 32] = hex::decode(CODE.rsplit(':').next().unwrap()).unwrap().try_into().unwrap();
    let says = Cbor::Map(vec![
        (text("author"), text(pen.iss())),
        (text("dimension"), text("admission:unit:v1")),
        (text("cohort_scope"), text("self")),
        (text("asserted_at"), Cbor::Uint(from_ms)),
        (text("valid_until"), Cbor::Uint(until_ms)),
        (text("unit"), digest_value(&unit)),
        (text("capabilities"), Cbor::Array(vec![text("compute")])),
    ]);
    let draft = ciris_persist::federation::edition2::emit::draft_row(&pen.pen.kid, pen.iss(), CODE, "scores", "admission:unit", &says);
    pen.sign(&draft.expect("a draft")).await.expect("signed")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_from_outside_runs_where_its_owner_let_it_in() {
    let here = Here::of(node("units-admit", 0x6b, None).await);
    let (a, me) = (Admissions::of(&here), here.node.person.clone());
    let wish = json!({ "unit": CODE, "capabilities": ["net_send", "read", "read"], "hours": 2 });

    // Nobody but the owner. And not before they trust a log, which is said.
    assert_eq!(call(&a.routes, "POST", "/v1/units/admitted", None, Some(wish.clone())).await.0, StatusCode::UNAUTHORIZED);
    let guest = a_session(&here.node.engine, "wa-units-guest", ciris_persist::wa_cert::WaRole::Observer).await;
    for (method, path) in [("GET", "/v1/units/admitted"), ("POST", "/v1/units/admitted"), ("GET", "/v1/units/transparency"), ("POST", "/v1/units/transparency")] {
        let body = (method == "POST").then(|| wish.clone());
        assert_eq!(call(&a.routes, method, path, Some(&guest), body).await.0, StatusCode::FORBIDDEN, "{method} {path}");
    }
    let (status, said) = a.owner("POST", "/v1/units/admitted", Some(wish.clone())).await;
    assert_eq!((status, &said["reason_id"]), (StatusCode::CONFLICT, &json!("units.no_log_trusted")), "{said}");
    assert!(a.stand().await.is_empty());

    // They trust the one of this device. To say so twice says it once.
    let (_, said) = a.owner("GET", "/v1/units/transparency", None).await;
    let log = said["own"]["service"].clone();
    assert_eq!(said, json!({ "own": { "service": log, "registered": 0, "trusted": false }, "trusted": [] }));
    let trust = a.trust().await;
    assert_eq!(a.trust().await, trust);

    let (status, row) = a.owner("POST", "/v1/units/admitted", Some(wish)).await;
    assert_eq!(status, StatusCode::OK, "{row}");
    let (id, from) = (row["row_id"].clone(), row["from_ms"].as_u64().expect("an instant"));
    let may = json!(["read", "net_send"]);
    assert_eq!(row, json!({ "row_id": id, "unit": CODE, "author": me, "capabilities": may, "from_ms": from, "until_ms": from + 2 * HOUR, "state": "admits" }));
    let mut told = json!([{
        "row_id": id, "sub": CODE, "author": { "key_id": me, "identity_type": "user" }, "capabilities": may,
        "asserted_at_ms": from, "valid_until_ms": from + 2 * HOUR, "standing": true, "withdrawn": false,
    }]);
    assert_eq!(a.told(&me).await, told);
    let (_, said) = a.owner("GET", "/v1/units/transparency", None).await;
    assert_eq!(said, json!({ "own": { "service": log, "registered": 1, "trusted": true }, "trusted": [{ "row_id": trust, "service": log }] }));

    // They take it back. To take it back twice is no mistake.
    let path = format!("/v1/units/admitted/{}", id.as_str().unwrap());
    for _ in 0..2 {
        assert_eq!(a.owner("DELETE", &path, None).await, (StatusCode::OK, json!({ "withdrawn": true })));
    }
    told[0]["withdrawn"] = json!(true);
    assert_eq!(a.told(&me).await, told);
    assert_eq!(a.stand().await[id.as_str().unwrap()], "withdrawn");

    // What is no unit, no capability, no time of at most a day, or no row of theirs.
    for (unit, may, hours) in [(&CODE[17..], "read", 1), (&CODE[..70], "read", 1), (CODE, "fly", 1), (CODE, "read", 0), (CODE, "read", 25)] {
        let (status, said) = a.owner("POST", "/v1/units/admitted", Some(json!({ "unit": unit, "capabilities": [may], "hours": hours }))).await;
        assert_eq!((status, &said["reason_id"]), (StatusCode::BAD_REQUEST, &json!("units.arguments_unreadable")), "{unit} {may} {hours}");
    }
    for path in [format!("/v1/units/admitted/{trust}"), format!("/v1/units/transparency/{}", id.as_str().unwrap()), "/v1/units/transparency/x".to_owned()] {
        let (status, said) = a.owner("DELETE", &path, None).await;
        assert_eq!((status, &said["reason_id"]), (StatusCode::NOT_FOUND, &json!("units.no_such_row")), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_no_trusted_log_registered_does_not_run() {
    let here = Here::of(node("units-receipt", 0x6c, None).await);
    let (a, me, now) = (Admissions::of(&here), here.node.person.clone(), now_ms());
    let engine = &here.node.engine;
    let roots = || async { ciris_persist::ask::accord_root::node_reader(engine.federation_directory().as_ref(), &here.node.node_key).await.expect("read").map(|r| format!("{r:?}")) };
    // This node accepted the mesh's root with its own key, and its owner has signed none.
    for bundle in ciris_persist::federation::edition2::genesis::bundles_in_force(engine.federation_directory().as_ref()).await.expect("the roots") {
        assert!(engine.accept_root(&bundle.family_key_id).await.expect("accepted").landed);
    }
    let before = roots().await;
    assert!(before.is_some());

    // Signed by the owner, and seen by nobody else: the agent is not told of it,
    // because its model has no word for what is missing.
    let unseen = a.put(&an_admission(&here.node.pen, now, now + HOUR).await).await;
    assert_eq!((a.stand().await[&unseen].as_str(), a.told(&me).await), ("waits: none", json!([])));

    // Registered with a log the owner trusts, and then no longer trusts.
    let trust = a.trust().await;
    // (Their first own trust is about a log. The roots this node goes by stay.)
    assert_eq!(roots().await, before);
    let (status, row) = a.admit(CODE).await;
    assert_eq!(status, StatusCode::OK, "{row}");
    let seen = row["row_id"].as_str().unwrap().to_owned();
    let path = format!("/v1/units/transparency/{trust}");
    assert_eq!(a.owner("DELETE", &path, None).await, (StatusCode::OK, json!({ "withdrawn": true })));
    assert_eq!((a.stand().await[&seen].as_str(), a.told(&me).await), ("waits: untrusted_service", json!([])));
    assert_ne!(a.trust().await, trust);
    assert_eq!((a.stand().await[&seen].as_str(), a.stand().await[&unseen].as_str()), ("admits", "waits: none"));
    assert_eq!(a.told(&me).await.as_array().map(Vec::len), Some(1));

    // Before its time and after it a row admits nothing either, and it lasts a day
    // at most after this device first held it. (The store takes no row of more than
    // five minutes ahead of its clock, and proves none from before its signer's key.)
    let (now, soon) = (now_ms(), now_ms() + 4 * HOUR / 60);
    let over = a.put(&an_admission(&here.node.pen, now, now + 1).await).await;
    let early = a.put(&an_admission(&here.node.pen, soon, soon + 24 * HOUR).await).await;
    let stand = a.stand().await;
    assert_eq!((stand[&over].as_str(), stand[&early].as_str()), ("ended", "not_yet"));
    let told = a.told(&me).await;
    let told = told.as_array().unwrap().iter().find(|r| r["row_id"] == early.as_str()).expect("told of").clone();
    assert!(told["valid_until_ms"].as_u64().unwrap() <= now_ms() + 24 * HOUR, "{told}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_somebody_else_signed_admits_nothing() {
    let here = Here::of(node("units-mine", 0x6d, None).await);
    let theirs = Here::of(node("units-theirs", 0x6e, None).await);
    let (a, b) = (Admissions::of(&here), Admissions::of(&theirs));
    let (me, other) = (here.node.person.clone(), theirs.node.person.clone());
    a.trust().await;
    b.trust().await;
    let (status, row) = b.admit(CODE).await;
    assert_eq!(status, StatusCode::OK, "{row}");
    let id = row["row_id"].as_str().unwrap();
    assert_eq!(b.told(&other).await.as_array().map(Vec::len), Some(1));

    // The row with its receipt, and whose key signed it, come to this device.
    let from = theirs.node.engine.federation_directory();
    let keys = from.edition2_statements_about("key:record", &other).await.expect("their key");
    let rows = from.edition2_statements_about("admission:unit", CODE).await.expect("their row");
    assert!(!keys.is_empty() && rows.len() == 1);
    for statement in keys.iter().chain(&rows) {
        here.node.engine.put_edition2_statement(statement, None).await.expect("kept");
    }
    assert_eq!(a.stand().await[id], "not_the_owners");
    let told = a.told(&me).await;
    assert_eq!((told[0]["standing"].clone(), told[0]["author"]["key_id"].clone()), (json!(false), json!(other)));
    // An agent that still takes the other for the owner is not told of it: by the
    // owner's own row it goes whether the node says that it stands or not.
    assert_eq!(a.told(&other).await, json!([]));
    let (status, said) = a.owner("DELETE", &format!("/v1/units/admitted/{id}"), None).await;
    assert_eq!((status, &said["reason_id"]), (StatusCode::NOT_FOUND, &json!("units.no_such_row")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_that_is_not_whole_registers_nothing_more() {
    let here = Here::of(node("units-log", 0x6f, None).await);
    let a = Admissions::of(&here);
    let unit = |n: u8| format!("canonical:sha256:{}", hex::encode([n; 32]));
    a.trust().await;
    assert_eq!(a.admit(&unit(1)).await.0, StatusCode::OK);
    let first = std::fs::read(a.log()).expect("the log");

    // A write that was cut off is no leaf: no receipt counts on it.
    std::fs::write(a.log(), [&first[..], b"{\"leaf\":\"ab"].concat()).unwrap();
    assert_eq!(a.admit(&unit(2)).await.0, StatusCode::OK);
    let both = std::fs::read_to_string(a.log()).expect("the log");
    assert!(both.as_bytes().starts_with(&first) && both.lines().count() == 2 && both.ends_with('\n'), "{both}");

    // An older copy of it, another one, and none: receipts are held that it does
    // not bear out. It is left as it is.
    let another = both.lines().rev().map(|line| format!("{line}\n")).collect::<String>();
    for found in [Some(String::from_utf8(first).unwrap()), Some(another), None] {
        match &found {
            Some(text) => std::fs::write(a.log(), text).unwrap(),
            None => std::fs::remove_file(a.log()).unwrap(),
        }
        let (status, said) = a.admit(&unit(3)).await;
        assert_eq!((status, &said["reason_id"]), (StatusCode::CONFLICT, &json!("units.log_not_whole")), "{said}");
        assert_eq!(std::fs::read_to_string(a.log()).ok(), found);
    }
    assert_eq!(a.stand().await.into_values().collect::<Vec<_>>(), ["admits", "admits"]);

    std::fs::write(a.log(), &both).unwrap();
    assert_eq!(a.admit(&unit(3)).await.0, StatusCode::OK);
    let (_, said) = a.owner("GET", "/v1/units/transparency", None).await;
    assert_eq!(said["own"]["registered"], 3);
}
