//! 0.7.14 — **a closed phone hears that a device is being taken off**
//! (`src/rooms/wake.rs`, `wake_own_devices`; `FSD/NOTIFICATIONS.md`).
//!
//! Ada has a laptop, a phone and a tablet, and a gateway as a canonical runs it.
//! The phone sleeps. On the laptop she takes the tablet off: one device alone does
//! not decide that, so the phone has to hear of it. Only the last step, to Apple
//! and Google, is a recorder here.
//!
//! `timeout 1500 cargo test --features test-anchor --test own_phone_is_woken_for_a_removal -- --nocapture`

#![cfg(feature = "test-anchor")]

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ciris_server::add_device::AddDevice;
use ciris_server::wake::{self, Gateway, Limits, Phone, Platform, Push, Pushed, Sender};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rooms_support::{call, until, Node};
use serde_json::{json, Value};

const SETTINGS: &str = "/v1/self/notifications";
const PUSH: &str = "/v1/self/notifications/push";
const DEVICES: &str = "/v1/self/devices";

fn addresses<const N: usize>() -> [SocketAddr; N] {
    // Held together, so no two are the same.
    let held: Vec<TcpListener> = std::iter::repeat_with(|| TcpListener::bind("127.0.0.1:0").expect("bind"))
        .filter(|l| (20000..60000).contains(&l.local_addr().unwrap().port()))
        .take(N)
        .collect();
    std::array::from_fn(|n| held[n].local_addr().unwrap())
}

fn b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// In place of Apple and Google.
#[derive(Default)]
struct Recorder(Mutex<Vec<(String, Push)>>);

#[async_trait::async_trait]
impl Sender for Recorder {
    fn serves(&self, p: Platform) -> bool {
        p != Platform::Web
    }
    fn vapid(&self) -> Option<String> {
        None
    }
    async fn push(&self, to: &Phone, push: &Push) -> Pushed {
        self.0.lock().unwrap().push((to.token.clone(), push.clone()));
        Pushed::Sent
    }
}

async fn linked(a: &Node, b: &Node) {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let ok = until(120, || async { (ma.knows_peer(&b.node_key) && mb.knows_peer(&a.node_key)).then_some(()) }).await;
    assert!(ok.is_some(), "{} and {} did not link", a.name, b.name);
}

async fn ears(n: &Node) -> Arc<AddDevice> {
    AddDevice::install(n.rooms.clone(), n.mesh.clone().unwrap()).await.expect("the node's ears")
}

/// `new` joins as another device of the person of `at`, confirmed there.
async fn add(at: &Node, ears_at: &Arc<AddDevice>, new: &Node, class: &str) {
    let ears_new = ears(new).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let route = |n: &Node, e: &Arc<AddDevice>| {
        ciris_server::add_device::router(Arc::clone(&n.engine), n.home.join("user_seeds"), n.rooms.clone(), Some(Arc::clone(e)))
    };
    let (r1, r2) = (route(at, ears_at), route(new, &ears_new));
    let (st, opened) = call(&r1, "POST", "/v1/self/add-device", Some(&at.token), Some(json!({}))).await;
    assert_eq!(st, 200, "open: {opened}");
    let (st, v) = call(&r2, "POST", "/v1/setup/add-device", None, Some(json!({ "code": opened["code"], "device_class": class }))).await;
    assert_eq!(st, 202, "join: {v}");
    let held = until(90, || async {
        let (_, l) = call(&r1, "GET", "/v1/self/add-device", Some(&at.token), None).await;
        l["requests"].as_array().and_then(|r| r.iter().find(|x| x["state"] == "held").cloned())
    })
    .await
    .expect("the join is held");
    let (st, c) = call(&r1, "POST", &format!("/v1/self/add-device/{}/confirm", held["link"]), Some(&at.token), Some(json!({}))).await;
    assert_eq!(st, 200, "confirm: {c}");
    let end = until(150, || async {
        let s = call(&r2, "GET", "/v1/setup/add-device", None, None).await.1;
        matches!(s["state"].as_str(), Some("seated" | "denied" | "failed" | "expired")).then_some(s)
    })
    .await
    .expect("the join ends");
    assert_eq!(end["state"], "seated", "{class}: {end}");
}

async fn put(n: &Node, path: &str, body: Value) -> Value {
    let (st, v) = call(&n.chat, "PUT", path, Some(&n.token), Some(body)).await;
    assert_eq!(st.as_u16(), 200, "{path}: {v}");
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_that_sleeps_hears_that_a_device_is_taken_off() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let [gl, ll, pl, tl] = addresses::<4>();
    let g = rooms_support::node("gate", 0x41, Some((gl, Vec::new()))).await;
    let l = rooms_support::node("laptop", 0x42, Some((ll, vec![gl]))).await;
    let p = rooms_support::node_unclaimed("phone", 0x43, Some((pl, vec![gl, ll]))).await;
    let t = rooms_support::node_unclaimed("tablet", 0x44, Some((tl, vec![gl, ll, pl]))).await;
    let sent = Arc::new(Recorder::default());
    let gateway = Gateway::new(None, Limits { messages_gap_ms: 0, ..Limits::default() }, Arc::clone(&sent) as Arc<dyn Sender>);
    wake::install(g.mesh.as_ref().unwrap(), Arc::clone(&gateway)).await;
    for n in [&l, &p, &t] {
        linked(n, &g).await;
    }
    linked(&l, &p).await;
    linked(&l, &t).await;
    linked(&p, &t).await;
    l.rooms.ensure_device_occurrence(&l.pen).await.expect("as its mail loop does at the first pass");
    let at_laptop = ears(&l).await;
    add(&l, &at_laptop, &p, "phone").await;
    add(&l, &at_laptop, &t, "laptop").await;
    println!("step 1: a laptop, a phone and a tablet of one person");

    // 2. The phone asks to be woken. It wants no messages shown at all: that is no
    // word about its person's own devices.
    for n in [&l, &p, &t] {
        let r = ciris_server::claim_remote::router(
            Arc::clone(&n.engine),
            n.node_key.clone(),
            format!("qa-{}-owner", n.name),
            n.home.join("user_seeds"),
            String::new(),
            ciris_server::gone::persist::prelude::HybridPolicy,
            None,
            n.rooms.clone(),
        );
        let (st, v) = call(&r, "POST", "/v1/federation/announce", Some(&n.token), Some(json!({}))).await;
        assert!(st.is_success(), "{} is not announced: {st}: {v}", n.name);
    }
    p.rooms.gateways_for_tests(vec![g.node_key.clone()]);
    let key = p256::SecretKey::from_slice(&[0x22; 32]).unwrap();
    let (p256dh, auth) = (b64(key.public_key().to_encoded_point(false).as_bytes()), b64(&[8; 16]));
    let reach = json!({ "platform": "fcm", "token": "token-of-the-phone", "p256dh": p256dh, "auth": auth });
    let (_, now) = p.get(SETTINGS).await;
    let mut s = now["settings"].clone();
    s["push"]["on"] = json!(true);
    s["messages"]["mode"] = json!("off");
    put(&p, SETTINGS, s).await;
    let ready = until(120, || async {
        let v = put(&p, PUSH, reach.clone()).await;
        let own = v["handles"].as_array()?.iter().filter(|h| h["room"] == "own-devices").count();
        (v["state"] == "registered" && own == 2 && v["devices_told"] == 2).then_some(v)
    })
    .await;
    let Some(ready) = ready else { panic!("the phone did not register, or the others were not told: {}", p.get(PUSH).await.1) };
    for h in ready["handles"].as_array().unwrap() {
        assert_eq!((&h["person"], &h["message"]["show"], &h["message"]["sound"]), (&json!(l.person), &json!(true), &Value::Null), "{ready}");
    }
    println!("step 2: registered, and both others were told");

    // 3. It sleeps, and the tablet is taken off on the laptop.
    p.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(16)).await;
    assert!(sent.0.lock().unwrap().is_empty(), "nothing happened yet");
    // Each device is shown with its own key, though all are announced: the press
    // is meant for the one she sees.
    let (st, v) = l.get(DEVICES).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let shown = |n: &Node| v["devices"].as_array().and_then(|d| d.iter().find(|d| d["node"] == json!(n.node_key)).cloned()).unwrap_or_else(|| panic!("no {}: {v}", n.name));
    for n in [&p, &t] {
        let pen = n.rooms.seated_device_pen(&l.person).await.expect("seat lane").expect("a device's pen");
        assert_eq!(shown(n)["keys"], json!([ciris_verify_core::edition2::identity_ref(&pen.pen.kid)]), "{}: {v}", n.name);
    }
    assert_eq!((&shown(&l)["keys"], &shown(&l)["this_device"]), (&json!([l.person]), &json!(true)), "{v}");
    let tablet = shown(&t);
    let path = format!("{DEVICES}/{}/remove", tablet["key"].as_str().unwrap());
    let began = std::time::Instant::now();
    let (st, v) = l.post(&path, json!({})).await;
    assert!(st.is_success(), "{st}: {v}");
    println!("step 3: {} after {:?}", v["state"], began.elapsed());
    assert_eq!((v["state"].as_str(), &v["key"]), (Some("waiting"), &tablet["key"]), "{v}");
    let (to, push) = until(40, || async { sent.0.lock().unwrap().first().cloned() }).await.expect("the phone was not woken");
    println!("step 3: woken {:?} after the press", began.elapsed());
    assert_eq!((to.as_str(), push.loud), ("token-of-the-phone", false), "without a sound");
    let text = wake::seal::open_for_tests(&key, &[8; 16], push.sealed.as_ref().expect("sealed")).expect("the phone opens it");
    let said: Value = serde_json::from_slice(&text).unwrap();
    let from_laptop = ready["handles"].as_array().unwrap().iter().any(|h| h["handle"] == said["handle"]);
    assert!(from_laptop, "a handle the phone does not know: {said}");
    assert!(!String::from_utf8_lossy(&text).contains(tablet["key"].as_str().unwrap()), "which device is not said: {said}");

    for n in [&g, &l, &t] {
        n.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    }
    for n in [&g, &l, &p, &t] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
