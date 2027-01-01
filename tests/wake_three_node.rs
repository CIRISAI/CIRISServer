//! **A phone that sleeps is woken** (`FSD/NOTIFICATIONS.md` sections 4 and 5),
//! over three real nodes: a gateway as a canonical runs it, somebody who writes and
//! calls, and a phone that stops. Only the last step, to Apple and Google, is a
//! recorder here.
//!
//! `timeout 1500 cargo test --test wake_three_node -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use ciris_server::wake::{self, Gateway, Limits, Phone, Platform, Push, Pushed, Sender};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde_json::{json, Value};

const SETTINGS: &str = "/v1/self/notifications";
const PUSH: &str = "/v1/self/notifications/push";
const WOKEN: &str = "/v1/self/notifications/woken";
const WAITING: &str = "/v1/self/notifications/waiting";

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

impl Recorder {
    fn all(&self) -> Vec<(String, Push)> {
        self.0.lock().unwrap().clone()
    }
    async fn nth(&self, n: usize) -> Option<(String, Push)> {
        rooms_support::until(30, || async { self.all().get(n).cloned() }).await
    }
}

/// A name no node has.
fn a_node_that_is_not_there(n: u8) -> String {
    ciris_verify_core::edition2::identity_ref(&[n; 32])
}

async fn put(n: &rooms_support::Node, path: &str, body: Value) -> Value {
    let (st, v) = rooms_support::call(&n.chat, "PUT", path, Some(&n.token), Some(body)).await;
    assert_eq!(st.as_u16(), 200, "{path}: {v}");
    v
}

async fn set(n: &rooms_support::Node, change: impl FnOnce(&mut Value)) {
    let (_, now) = n.get(SETTINGS).await;
    let mut s = now["settings"].clone();
    change(&mut s);
    put(n, SETTINGS, s).await;
}

/// The devices tell each other what they have to: a node outside these tests does
/// it with its mail loop.
async fn ears(n: &rooms_support::Node) {
    let mesh = n.mesh.clone().unwrap();
    ciris_server::add_device::AddDevice::install(n.rooms.clone(), mesh).await.expect("the node's ears");
}

async fn known_to_each_other(a: &rooms_support::Node, b: &rooms_support::Node) {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || async { (ma.knows_peer(&b.node_key) && mb.knows_peer(&a.node_key)).then_some(()) }).await;
    assert!(linked.is_some(), "{} and {} did not link", a.name, b.name);
}

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Whoever had no link to the phone while it was open can wake it all the same: it
/// was written to (2027-01-01, a phone that was open for 70 seconds).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_is_woken_by_somebody_it_wrote_to() {
    let _one = ONE_AT_A_TIME.lock().await;
    let [gl, al, bl] = addresses::<3>();
    let g = rooms_support::node("gatel", 0x35, Some((gl, Vec::new()))).await;
    let a = rooms_support::node("adal", 0x36, Some((al, vec![gl]))).await;
    let b = rooms_support::node("phonel", 0x37, Some((bl, vec![gl, al]))).await;
    let sent = Arc::new(Recorder::default());
    let gateway = Gateway::new(None, Limits { messages_gap_ms: 0, ..Limits::default() }, Arc::clone(&sent) as Arc<dyn Sender>);
    wake::install(g.mesh.as_ref().unwrap(), Arc::clone(&gateway)).await;
    ears(&a).await;
    ears(&b).await;
    for (x, y) in [(&a, &g), (&b, &g), (&a, &b)] {
        known_to_each_other(x, y).await;
    }
    for n in [&g, &a, &b] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key).await.expect("announce");
    }
    b.rooms.gateways_for_tests(vec![g.node_key.clone()]);
    b.rooms.letters_only_for_tests();
    let (_, k) = b.get("/v1/self/device-rows").await;
    let (st, chat) = a.post("/v1/chat", json!({ "key_id": b.person, "introduction": k["rows_hex"] })).await;
    assert_eq!(st.as_u16(), 200, "{chat}");
    let room = chat["community_id"].as_str().unwrap().to_owned();
    let invited = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array().is_some_and(|l| !l.is_empty()).then_some(())
    })
    .await;
    assert!(invited.is_some(), "the phone never held the invitation");
    assert_eq!(b.post("/v1/chat", json!({ "key_id": a.person })).await.0.as_u16(), 200);
    let reach = json!({ "platform": "fcm", "token": "token-of-the-phone" });
    let told = rooms_support::until(150, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let _ = b.rooms.read_mail(&b.pen).await;
        let v = put(&b, PUSH, reach.clone()).await;
        (v["state"] == "registered" && v["devices"] == 1 && v["devices_told"] == 1).then_some(())
    })
    .await;
    assert!(told.is_some(), "the letter did not arrive: {}", b.get(PUSH).await.1);
    // Delivered; whoever it is for reads it with their mail.
    let _ = a.rooms.read_mail(&a.pen).await;
    b.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(16)).await;
    let (st, v) = a.post(&format!("/v1/chat/{room}/messages"), json!({ "body": "are you there?" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let (to, push) = sent.nth(0).await.expect("the phone was not woken");
    assert_eq!((to.as_str(), push.loud), ("token-of-the-phone", true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_that_sleeps_is_woken_by_those_it_allows() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let [gl, al, bl] = addresses::<3>();
    let g = rooms_support::node("gate", 0x31, Some((gl, Vec::new()))).await;
    let a = rooms_support::node("ada", 0x32, Some((al, vec![gl]))).await;
    let b = rooms_support::node("phone", 0x33, Some((bl, vec![gl, al]))).await;
    for n in [&g, &a, &b] {
        n.claimed.as_ref().unwrap_or_else(|e| panic!("claim of {}: {e}", n.name));
    }
    let sent = Arc::new(Recorder::default());
    let gateway = Gateway::new(None, Limits { messages_gap_ms: 0, ..Limits::default() }, Arc::clone(&sent) as Arc<dyn Sender>);
    wake::install(g.mesh.as_ref().unwrap(), Arc::clone(&gateway)).await;
    ears(&a).await;
    ears(&b).await;
    known_to_each_other(&a, &g).await;
    known_to_each_other(&b, &g).await;
    known_to_each_other(&a, &b).await;

    // 1. Not announced: no push, and the app can say why.
    b.rooms.gateways_for_tests(vec![g.node_key.clone()]);
    let key = p256::SecretKey::from_slice(&[0x21; 32]).unwrap();
    let (p256dh, auth) = (b64(key.public_key().to_encoded_point(false).as_bytes()), b64(&[7; 16]));
    let reach = json!({ "platform": "fcm", "token": "token-of-the-phone", "p256dh": p256dh, "auth": auth });
    assert_eq!(b.get(PUSH).await.1["state"], json!("no_token"), "the app has handed over nothing");
    // One switch: off is off for the closed device too, whatever the second says.
    set(&b, |s| (s["on"], s["push"]["on"]) = (json!(false), json!(true))).await;
    assert_eq!(put(&b, PUSH, reach.clone()).await["state"], json!("off"));
    set(&b, |s| (s["on"], s["push"]["on"]) = (json!(true), json!(false))).await;
    let v = put(&b, PUSH, reach.clone()).await;
    assert_eq!(v["state"], json!("not_announced"), "{v}");
    assert!(!v.to_string().contains("token-of-the-phone"), "the token is not told back: {v}");
    for bad in [
        json!({ "platform": "fcm", "token": 7 }),
        json!({ "platform": "fcm", "token": "" }),
        json!({ "platform": "fcm" }),
        json!({ "platform": "apns", "token": "no hex" }),
        json!({ "platform": "web", "token": "https://push.example.org/x" }),
        json!({ "platform": "fcm", "token": "secret-token", "auth": "AAAA" }),
    ] {
        let (st, v) = rooms_support::call(&b.chat, "PUT", PUSH, Some(&b.token), Some(bad.clone())).await;
        assert_eq!((st.as_u16(), &v["reason_id"]), (400, &json!("notifications.not_a_push_address")), "{bad}: {v}");
        assert!(!v.to_string().contains("secret-token"), "{v}");
    }
    for n in [&g, &a, &b] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key).await.expect("announce");
    }
    println!("step 1: only an announced device is woken");

    // 1b. No gateway answers: the state is true at once all the same, and gone at
    // once when the token is taken back.
    b.rooms.gateways_for_tests(vec![a_node_that_is_not_there(1), a_node_that_is_not_there(2), a_node_that_is_not_there(3)]);
    let began = std::time::Instant::now();
    let v = put(&b, PUSH, reach.clone()).await;
    assert_eq!((&v["state"], &v["platform"]), (&json!("waiting"), &json!("fcm")), "{v}");
    let (_, v) = b.delete(PUSH).await;
    assert_eq!((&v["state"], &v["platform"], &v["gateways"]), (&json!("no_token"), &Value::Null, &json!([])), "{v}");
    assert!(began.elapsed() < Duration::from_secs(12), "{:?}", began.elapsed());
    println!("step 1b: said at once, {:?} for both, with no gateway in reach", began.elapsed());
    b.rooms.gateways_for_tests(vec![g.node_key.clone()]);

    // 2. Ada and the phone have a chat; each device of hers gets a handle.
    for (at, of) in [(&a, &b), (&b, &a)] {
        let known = rooms_support::until(90, || async {
            let dir = at.engine.federation_directory();
            let owner = ciris_server::auth::ownership::owner_of(dir.as_ref(), &of.node_key).await.ok().flatten();
            (owner.as_deref() == Some(of.person.as_str())).then_some(())
        })
        .await;
        assert!(known.is_some(), "{} never read whose node {}'s is", at.name, of.name);
    }
    let (_, k) = b.get("/v1/self/device-rows").await;
    let (st, chat) = a.post("/v1/chat", json!({ "key_id": b.person, "introduction": k["rows_hex"] })).await;
    assert_eq!(st.as_u16(), 200, "{chat}");
    let room = chat["community_id"].as_str().unwrap().to_owned();
    let invited = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array().is_some_and(|l| !l.is_empty()).then_some(())
    })
    .await;
    assert!(invited.is_some(), "the phone never held the invitation");
    let (st, acc) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert_eq!(st.as_u16(), 200, "{acc}");
    let ready = rooms_support::until(120, || async {
        let _ = a.rooms.read_mail(&a.pen).await;
        let _ = b.rooms.read_mail(&b.pen).await;
        let v = put(&b, PUSH, reach.clone()).await;
        (v["state"] == "registered" && v["devices_told"] == 1 && v["handles"].as_array().is_some_and(|h| h.len() == 1)).then_some(v)
    })
    .await;
    let ready = match ready {
        Some(v) => v,
        None => panic!("the phone did not register, or Ada was not told: {}", b.get(PUSH).await.1),
    };
    let mine = ready["handles"][0].clone();
    assert_eq!((&mine["person"], &mine["room"]), (&json!(a.person), &json!(room)), "{ready}");
    assert_eq!(gateway.phones(), 1);
    println!("step 2: registered, and Ada was told her handle");

    // 3. The phone is awake: nothing goes through Google.
    let say = |text: &'static str| {
        let (chat, token, path) = (a.chat.clone(), a.token.clone(), format!("/v1/chat/{room}/messages"));
        async move {
            let (st, v) = rooms_support::call(&chat, "POST", &path, Some(&token), Some(json!({ "body": text }))).await;
            assert_eq!(st.as_u16(), 200, "{v}");
            v["attestation_id"].as_str().and_then(|id| <[u8; 32]>::try_from(hex::decode(id).ok()?).ok()).expect("the message's row")
        }
    };
    say("are you awake?").await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(sent.all().len(), 0, "a phone that answers is not woken");

    // 4. It sleeps. A message wakes it, then a call: sealed, and nothing else.
    b.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(16)).await;
    let began = std::time::Instant::now();
    let plum = say("the secret word is plum").await;
    let (to, push) = sent.nth(0).await.expect("step 4: the phone was not woken for a message");
    println!("step 4: woken {:?} after the message was sent", began.elapsed());
    assert_eq!((to.as_str(), push.loud), ("token-of-the-phone", true));
    let open = |p: &Push| -> Value {
        let text = wake::seal::open_for_tests(&key, &[7; 16], p.sealed.as_ref().expect("sealed")).expect("the phone opens it");
        serde_json::from_slice(&text).unwrap()
    };
    let said = open(&push);
    assert_eq!((&said["kind"], &said["handle"]), (&json!("message"), &mine["handle"]), "{said}");
    assert_eq!(said.as_object().unwrap().len(), 4, "who and what for, and no more: {said}");
    // Ada's device waits for the phone to come for it, and the phone's app can show
    // that something is on its way, and from whom (CIRISServer#1182).
    let woken_at = std::time::Instant::now();
    let stay = ciris_server::node_lifecycle::stay_awake_for();
    assert!(stay > Duration::from_secs(20) && stay <= Duration::from_secs(60), "{stay:?}");
    let (st, v) = b.post(WOKEN, json!({ "kind": "message", "handle": mine["handle"] })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let w = &v["waiting"][0];
    assert_eq!((&w["person"], &w["room"], &w["state"]), (&json!(a.person), &json!(room), &json!("fetching")), "{v}");
    let (st, v) = b.post(WOKEN, json!({ "kind": "a cake" })).await;
    assert_eq!((st.as_u16(), &v["reason_id"]), (400, &json!("notifications.not_a_wake")), "{v}");
    let began = std::time::Instant::now();
    let (st, v) = a.post(&format!("/v1/chat/{room}/call"), json!({ "video": false, "relay": false, "alert": "ring" })).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    let (_, push) = sent.nth(1).await.expect("step 4: the phone was not woken for a call");
    println!("step 4: woken {:?} after the call began", began.elapsed());
    assert_eq!((&open(&push)["kind"], push.loud), (&json!("call"), true));
    a.delete(&format!("/v1/chat/{room}/call")).await;

    // 5. It is up again, silences Ada's messages altogether, and sleeps: she
    // cannot wake it with one, and learns nothing of it.
    let b = b.started_again(bl, vec![gl, al]).await;
    ears(&b).await;
    b.rooms.gateways_for_tests(vec![g.node_key.clone()]);
    known_to_each_other(&b, &g).await;
    // The message is here before the node's first look at what came in, as on a phone
    // that the push started: that look finds it all the same.
    let dir = b.engine.federation_directory();
    let held = rooms_support::until(90, || async { dir.edition2_statement(&plum).await.expect("read").map(|_| ()) }).await;
    assert!(held.is_some(), "the message never came");
    assert_ne!(b.get(WAITING).await.1["waiting"], json!([]), "nobody looked yet");
    b.rooms.read_mail(&b.pen).await.expect("the first look");
    assert_eq!(b.get(WAITING).await.1["waiting"], json!([]), "it is here");
    // Nothing waits any more, and Ada's device may sleep.
    let here = rooms_support::until(90, || async {
        let (_, v) = b.get(WAITING).await;
        (v["waiting"] == json!([]) && ciris_server::node_lifecycle::stay_awake_for().is_zero()).then_some(())
    })
    .await;
    let (_, chat) = b.get(&format!("/v1/chat/{room}/messages")).await;
    assert!(here.is_some(), "still waiting: {} {chat}", b.get(WAITING).await.1);
    assert!(chat.to_string().contains("the secret word is plum"), "{chat}");
    // Past its minute Ada's device would sleep in any case, and this would prove nothing.
    println!("step 5: what the phone was woken for is here, and both know, after {:?} (said by the phone: {})", woken_at.elapsed(), woken_at.elapsed() < stay);
    let them = a.person.clone();
    set(&b, |s| s["people"][&them] = json!({ "messages": { "mode": "off" } })).await;
    let off = rooms_support::until(60, || async {
        let v = put(&b, PUSH, reach.clone()).await;
        (v["state"] == "registered" && v["handles"][0]["message"]["show"] == json!(false)).then_some(())
    })
    .await;
    assert!(off.is_some(), "the change did not reach the gateway: {}", b.get(PUSH).await.1);
    b.mesh.as_ref().unwrap().shutdown(Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(16)).await;
    say("hello?").await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(sent.all().len(), 2, "silenced");
    println!("step 5: somebody silenced wakes nobody");

    // 6. It wants no push any more: the gateway forgets it.
    let b = b.started_again(bl, vec![gl, al]).await;
    ears(&b).await;
    b.rooms.gateways_for_tests(vec![g.node_key.clone()]);
    known_to_each_other(&b, &g).await;
    let gone = rooms_support::until(60, || async {
        let (st, v) = b.delete(PUSH).await;
        assert_eq!(st.as_u16(), 200, "{v}");
        (gateway.phones() == 0).then_some(v)
    })
    .await;
    assert_eq!(gone.expect("the gateway still has it")["state"], json!("no_token"));
    println!("step 6: taken back");
}
