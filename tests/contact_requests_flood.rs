//! **However many ask to be a contact**: pages, a true number, all put away at
//! once, none taken for now, and a stream that says a flood as a number.
//!
//! Until 0.7.11 the node read one page of 512 rows in the order of their ids: with
//! more, which requests a person saw was chance. This test sends more than that,
//! each from a person of their own, through the node's own door.
//!
//! `timeout 900 cargo test --test contact_requests_flood -- --nocapture`

mod rooms_support;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use ciris_persist::ask::produce::{owner_binding_for, Addressed, BindingScope, Pen};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::produce::composite_public_key;
use ciris_persist::prelude::LocalSigner;
use ciris_server::rooms::Writer;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const LIST: &str = "/v1/contacts/requests";
/// More than the 512 of one page, and more than a page of an app.
const STRANGERS: u32 = 700;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn stranger(n: u32) -> Arc<LocalSigner> {
    let mut seed = [0x5A; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    let alias = format!("stranger-{n}");
    let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&seed, format!("{alias}-pqc")).expect("pqc seed");
    let ed = ed25519_dalek::SigningKey::from_bytes(&seed);
    Arc::new(LocalSigner::from_parts(ed, alias.clone(), Some(Arc::new(pqc)), Some(format!("{alias}-pqc"))))
}

/// Person `n` addresses a binding of `node` to the owner of `to`: what a contact
/// request is. `at_ms` is the date they state.
async fn ask(to: &rooms_support::Node, n: u32, node: &str, at_ms: u64) -> String {
    let signer = stranger(n);
    let key = composite_public_key(&signer).await.expect("key");
    let w = Writer::of(signer).await.expect("writer");
    let record = w.sign(&key_record_draft(&key, &["user"], 0, None, None).expect("record draft")).await.expect("signs its record");
    to.engine.put_edition2_statement(&record, None).await.expect("the record is kept");
    let kid = ciris_verify_core::edition2::identity_ref_thumbprint(w.iss()).expect("an identity");
    let pen = Pen { kid, iss: w.iss().to_owned() };
    let addressed = Addressed { contact: &to.person, contact_code: None };
    let d = owner_binding_for(&pen, node, &["infra:serve".to_owned()], &BindingScope::SelfScope, Some(&addressed), at_ms).expect("binding draft");
    let st = w.sign(&d).await.expect("signs the binding");
    to.engine.put_edition2_statement(&st, None).await.expect("the binding is kept");
    w.iss().to_owned()
}

/// The `request` events of the stream.
async fn listen(n: &rooms_support::Node) -> Arc<Mutex<Vec<(Instant, Value)>>> {
    let mut req = Request::get("/v1/self/notifications/events").header("authorization", format!("Bearer {}", n.token)).body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let mut body = n.chat.clone().oneshot(req).await.expect("route").into_body();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let to = Arc::clone(&heard);
    tokio::spawn(async move {
        while let Some(Ok(f)) = body.frame().await {
            let text = String::from_utf8_lossy(f.data_ref().map_or(&[], |d| &d[..])).into_owned();
            for v in text.lines().filter_map(|l| serde_json::from_str::<Value>(l.strip_prefix("data: ")?).ok()) {
                if v["type"] == "request" {
                    to.lock().unwrap().push((Instant::now(), v));
                }
            }
        }
    });
    heard
}

async fn send(n: &rooms_support::Node, method: &str, path: &str, body: Option<Value>) -> Value {
    let (st, v) = rooms_support::call(&n.chat, method, path, Some(&n.token), body).await;
    assert_eq!(st.as_u16(), 200, "{method} {path}: {v}");
    v
}

async fn get(n: &rooms_support::Node, path: &str) -> Value {
    send(n, "GET", path, None).await
}

/// Every entry of the list, page by page.
async fn all(n: &rooms_support::Node, of: &str) -> Vec<Value> {
    let (mut out, mut before) = (Vec::new(), String::new());
    loop {
        let v = get(n, &format!("{LIST}?limit=200{}{before}", if of == "ignored" { "&ignored=true" } else { "" })).await;
        out.extend(v[of].as_array().expect("entries").iter().cloned());
        match v["next"].as_str() {
            Some(c) => before = format!("&before={c}"),
            None => return out,
        }
    }
}

fn who(v: &Value) -> String {
    v["requester_key_id"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_requests_is_a_number_and_a_page() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let b = rooms_support::node("flood", 0x5B, None).await;
    b.claimed.as_ref().expect("claimed");
    let node = {
        let w = Writer::of(stranger(1_000_000)).await.expect("writer");
        w.iss().to_owned()
    };
    // One was there before the list was ever read.
    let first = ask(&b, 0, &node, now_ms() - 60_000).await;
    let v = get(&b, LIST).await;
    assert_eq!((&v["total"], &v["ignored_total"], who(&v["requests"][0])), (&json!(1), &json!(0), first.clone()), "{v}");

    // 1. The flood. Each states a date of its own making.
    let began = Instant::now();
    let mut sent = vec![first];
    for n in 1..STRANGERS {
        let date = now_ms() - u64::from(n.wrapping_mul(7_919) % 1_000) * 60_000;
        sent.push(ask(&b, n, &node, date).await);
    }
    println!("step 1: {STRANGERS} requests taken in {:?}", began.elapsed());
    let began = Instant::now();
    let v = get(&b, LIST).await;
    println!("step 1: the first reading after them took {:?}", began.elapsed());
    assert_eq!(v["total"], json!(STRANGERS), "all are counted");
    assert_eq!(v["requests"].as_array().map(Vec::len), Some(100), "an app that names no number gets the newest");
    let began = Instant::now();
    let _ = get(&b, &format!("{LIST}?limit=3")).await;
    println!("step 1: a page of three took {:?}", began.elapsed());
    let listed: Vec<String> = all(&b, "requests").await.iter().map(who).collect();
    let newest_first: Vec<String> = sent.iter().rev().cloned().collect();
    assert_eq!(listed, newest_first, "every one, once, the last to come first, whatever date it states");
    let inbound = b.rooms.inbound_contact_bindings(&b.person).await.expect("read");
    assert_eq!(inbound.len(), STRANGERS as usize, "who added this person is read from all of them too");

    // 2. All up to the third newest are put away; one that comes later is not.
    let v = get(&b, &format!("{LIST}?limit=3")).await;
    let up_to = v["requests"][2]["cursor"].clone();
    let late = ask(&b, STRANGERS, &node, now_ms() - 3_600_000).await;
    let v = send(&b, "POST", "/v1/contacts/requests/ignore-all", Some(json!({ "up_to": up_to }))).await;
    assert_eq!(v, json!({ "ignored": STRANGERS - 2, "total": 3, "ignored_total": STRANGERS - 2 }), "{v}");
    let v = get(&b, &format!("{LIST}?limit=10")).await;
    assert_eq!(who(&v["requests"][0]), late, "the one nobody had seen is still there: {v}");
    assert!(v.get("ignored").is_none(), "the ignored ones are not sent unasked");
    let away: BTreeSet<String> = all(&b, "ignored").await.iter().map(who).collect();
    assert_eq!(away.len() as u32, STRANGERS - 2);

    // 3. One is brought back by itself, one put away by itself, then all are.
    let one = get(&b, &format!("{LIST}?limit=1&ignored=true")).await["ignored"][0].clone();
    send(&b, "DELETE", one["unignore"]["path"].as_str().unwrap(), None).await;
    let v = get(&b, &format!("{LIST}?limit=10")).await;
    assert_eq!((&v["total"], who(&v["requests"][3])), (&json!(4), who(&one)), "{v}");
    send(&b, "POST", v["requests"][0]["ignore"]["path"].as_str().unwrap(), None).await;
    let v = send(&b, "DELETE", "/v1/contacts/requests/ignore-all", None).await;
    assert_eq!(v, json!({ "unignored": STRANGERS - 3, "total": STRANGERS, "ignored_total": 1 }), "what was put away by itself stays away");

    // 4. Nobody for now, and back.
    let settings = "/v1/contacts/requests/settings";
    assert_eq!(get(&b, settings).await, json!({ "who_may_ask": "anyone" }));
    send(&b, "PUT", settings, Some(json!({ "who_may_ask": "nobody" }))).await;
    assert_eq!(get(&b, LIST).await["total"], json!(0));
    let _ = b.rooms.read_mail(&b.pen).await;
    let heard = listen(&b).await;
    ask(&b, STRANGERS + 1, &node, now_ms()).await;
    let _ = b.rooms.read_mail(&b.pen).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    send(&b, "PUT", settings, Some(json!({ "who_may_ask": "anyone" }))).await;
    assert_eq!(get(&b, LIST).await["total"], json!(STRANGERS + 1));
    let (st, v) = rooms_support::call(&b.chat, "PUT", settings, Some(&b.token), Some(json!({ "who_may_ask": "friends" }))).await;
    assert_eq!(st.as_u16(), 400, "{v}");

    // 5. The stream: twenty more, and it says a number, not twenty things.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(heard.lock().unwrap().is_empty(), "what came while nobody might ask is not told, then or later");
    let mut last = String::new();
    let began = std::time::Instant::now();
    for n in 0..20 {
        last = ask(&b, STRANGERS + 2 + n, &node, now_ms()).await;
        let _ = b.rooms.read_mail(&b.pen).await;
    }
    let told = rooms_support::until(30, || async {
        heard.lock().unwrap().last().filter(|(_, v)| v["waiting"] == json!(STRANGERS + 21)).cloned()
    })
    .await;
    let all_told = heard.lock().unwrap().clone();
    let (_, end) = told.unwrap_or_else(|| panic!("the whole number was never told: {all_told:?}"));
    assert_eq!(end["person"], json!(last), "{end}");
    assert_eq!(end["tell"]["sound"], Value::Null, "{end}");
    // At once, then every five seconds while they come, however long a slow machine
    // takes for the twenty.
    let most = 2 + usize::try_from(began.elapsed().as_secs() / 5).unwrap();
    assert!(all_told.len() <= most.min(19), "{} events for twenty requests in {:?}", all_told.len(), began.elapsed());
    assert!(all_told.windows(2).all(|w| w[1].0 - w[0].0 >= Duration::from_millis(4_900)), "not more often than every five seconds");
    println!("step 5: twenty requests were {} events, the last said {}", all_told.len(), end["waiting"]);
}
