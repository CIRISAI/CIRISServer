//! Notifications between two nodes (`FSD/NOTIFICATIONS.md`): the settings of a
//! device are kept and guarded; a contact request, a message and a ring reach the
//! app with what this device does with them (`tell`); somebody who calls again
//! gets through do not disturb; one's own words are not told.
//!
//! `timeout 1500 cargo test --test notifications_two_node -- --nocapture`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use http_body_util::BodyExt;
#[allow(unused_imports)]
use ciris_persist::federation::FederationDirectory as _;
use serde_json::{json, Value};
use tower::ServiceExt;

const SETTINGS: &str = "/v1/self/notifications";

fn free_port() -> u16 {
    loop {
        let p = TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().unwrap().port();
        if (20000..60000).contains(&p) {
            return p;
        }
    }
}

/// The events of a stream, as they come.
#[derive(Clone, Default)]
struct Heard(Arc<Mutex<Vec<Value>>>);

impl Heard {
    async fn on(n: &rooms_support::Node, path: &str) -> Self {
        let mut req = Request::get(path).header("authorization", format!("Bearer {}", n.token)).body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let resp = n.chat.clone().oneshot(req).await.expect("route");
        assert_eq!(resp.status().as_u16(), 200, "{path}");
        let (heard, mut body) = (Self::default(), resp.into_body());
        let to = heard.clone();
        tokio::spawn(async move {
            let mut text = String::new();
            while let Some(Ok(f)) = body.frame().await {
                text.push_str(&String::from_utf8_lossy(f.data_ref().map_or(&[], |d| &d[..])));
                while let Some(end) = text.find("\n\n") {
                    let one: String = text.drain(..end + 2).collect();
                    if let Some(d) = one.lines().find_map(|l| l.strip_prefix("data: ")) {
                        to.0.lock().unwrap().push(serde_json::from_str(d).unwrap_or(Value::Null));
                    }
                }
            }
        });
        heard
    }
    fn all(&self, ty: &str) -> Vec<Value> {
        self.0.lock().unwrap().iter().filter(|v| v["type"] == ty).cloned().collect()
    }
    /// The `n`th event of `ty` (from 0), reading `on`'s mail meanwhile.
    async fn nth(&self, ty: &str, n: usize, on: &rooms_support::Node) -> Value {
        let got = rooms_support::until(90, || async {
            let _ = on.rooms.read_mail(&on.pen).await;
            self.all(ty).get(n).cloned()
        })
        .await;
        got.unwrap_or_else(|| panic!("no {ty} number {n}; heard {:?}", self.0.lock().unwrap()))
    }
}

async fn put(n: &rooms_support::Node, body: &Value) -> (u16, Value) {
    let (st, v) = rooms_support::call(&n.chat, "PUT", SETTINGS, Some(&n.token), Some(body.clone())).await;
    (st.as_u16(), v)
}

/// Change the settings as an app does: read, change, send back.
async fn set(n: &rooms_support::Node, change: impl FnOnce(&mut Value)) -> Value {
    let (_, now) = n.get(SETTINGS).await;
    let mut s = now["settings"].clone();
    change(&mut s);
    let (st, v) = put(n, &s).await;
    assert_eq!(st, 200, "{v}");
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_in_is_told_as_this_device_wants_it() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let al: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut p = free_port();
    while p == al.port() {
        p = free_port();
    }
    let bl: SocketAddr = format!("127.0.0.1:{p}").parse().unwrap();
    let a = rooms_support::node("na", 0x51, Some((al, Vec::new()))).await;
    let b = rooms_support::node("nb", 0x52, Some((bl, vec![al]))).await;
    for n in [&a, &b] {
        n.claimed.as_ref().unwrap_or_else(|e| panic!("claim of {}: {e}", n.name));
    }

    // 1. The settings: the defaults, a change, and what is refused.
    let (st, v) = b.get(SETTINGS).await;
    assert_eq!(st.as_u16(), 200, "{v}");
    assert_eq!((&v["settings"]["revision"], &v["settings"]["on"], &v["dnd_on"]), (&json!(0), &json!(true), &json!(false)), "{v}");
    let (st, _) = rooms_support::call(&b.chat, "GET", SETTINGS, None, None).await;
    assert_eq!(st.as_u16(), 401, "nobody else reads them");
    let (st, _) = rooms_support::call(&b.chat, "PUT", SETTINGS, None, Some(json!({"v": 1}))).await;
    assert_eq!(st.as_u16(), 401, "nor changes them");
    let bells = json!({"v": 1, "people": {a.person.clone(): {"messages": {"sound": "bells"}, "calls": {"sound": "bells"}}}});
    let (st, v) = put(&b, &bells).await;
    assert_eq!((st, &v["settings"]["revision"]), (200, &json!(1)), "{v}");
    let (st, v) = put(&b, &json!({"v": 1})).await;
    assert_eq!((st, &v["reason_id"]), (409, &json!("notifications.changed_meanwhile")), "{v}");
    assert_eq!(v["settings"]["people"][&a.person]["calls"]["sound"], json!("bells"), "the answer brings the present ones: {v}");
    let (st, v) = put(&b, &json!({"v": 1, "revision": 1, "colour": "red"})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["detail"].as_str().is_some_and(|d| d.contains("colour")), "the field is named: {v}");
    println!("step 1: the settings are kept and guarded");

    // Linked, and each node known as its person's.
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || async { (ma.knows_peer(&b.node_key) && mb.knows_peer(&a.node_key)).then_some(()) }).await;
    assert!(linked.is_some(), "A and B did not link");
    for n in [&a, &b] {
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key).await.expect("announce");
    }
    for (at, of) in [(&a, &b), (&b, &a)] {
        let known = rooms_support::until(90, || async {
            let dir = at.engine.federation_directory();
            let owner = ciris_server::auth::ownership::owner_of(dir.as_ref(), &of.node_key).await.ok().flatten();
            (owner.as_deref() == Some(of.person.as_str())).then_some(())
        })
        .await;
        assert!(known.is_some(), "{} never read whose node {}'s is", at.name, of.name);
    }

    // 2. A asks to be B's contact: shown, without a sound.
    let _ = b.rooms.read_mail(&b.pen).await;
    let heard = Heard::on(&b, "/v1/self/notifications/events").await;
    let own = Heard::on(&a, "/v1/self/notifications/events").await;
    assert!(a.rooms.address_to_contact(&a.pen, &b.person, None).await.expect("A addresses its rows to B"));
    let asked = rooms_support::until(90, || async {
        let _ = b.rooms.fetch_person_rows(&a.person).await;
        let _ = b.rooms.read_mail(&b.pen).await;
        heard.all("request").first().cloned()
    })
    .await
    .expect("step 2: B was never told of A's request");
    assert_eq!(asked["person"], json!(a.person), "{asked}");
    assert_eq!(asked["tell"], json!({"show": true, "sound": null, "vibrate": false, "through_dnd": false}), "{asked}");
    println!("step 2: {asked}");

    // 3. The chat, and a message in it: with A's own sound, and where.
    let (_, k) = b.get("/v1/self/device-rows").await;
    let (st, chat) = a.post("/v1/chat", json!({"key_id": b.person, "introduction": k["rows_hex"]})).await;
    assert_eq!(st.as_u16(), 200, "{chat}");
    let room = chat["community_id"].as_str().unwrap().to_owned();
    let invited = rooms_support::until(90, || async {
        let (_, v) = b.get("/v1/self/invites").await;
        v["invites"].as_array().is_some_and(|l| l.iter().any(|i| i["group_id"] == json!(room))).then_some(())
    })
    .await;
    assert!(invited.is_some(), "B never held the invitation");
    let i = heard.nth("invitation", 0, &b).await;
    assert_eq!(i["room"], json!(room), "{i}");
    assert!(i["person"].is_null() || i["person"] == json!(a.person), "{i}");
    assert_eq!(i["tell"], json!({"show": true, "sound": null, "vibrate": false, "through_dnd": false}), "{i}");
    let (st, acc) = b.post("/v1/chat", json!({"key_id": a.person})).await;
    assert_eq!(st.as_u16(), 200, "{acc}");
    let seated = rooms_support::until(90, || async {
        let _ = b.get("/v1/self/invites").await;
        let (_, v) = a.get(&format!("/v1/communities/{room}")).await;
        (v["member_count"].as_u64() == Some(2)).then_some(())
    })
    .await;
    assert!(seated.is_some(), "A never seated B");
    let say = |n: &rooms_support::Node, text: &'static str| {
        let (chat, token, path) = (n.chat.clone(), n.token.clone(), format!("/v1/chat/{room}/messages"));
        async move {
            let (st, v) = rooms_support::call(&chat, "POST", &path, Some(&token), Some(json!({"body": text}))).await;
            assert_eq!(st.as_u16(), 200, "{v}");
        }
    };
    say(&a, "hello").await;
    let m = heard.nth("message", 0, &b).await;
    assert_eq!((&m["room"], &m["person"]), (&json!(room), &json!(a.person)), "{m}");
    assert_eq!(m["tell"], json!({"show": true, "sound": "bells", "vibrate": true, "through_dnd": false}), "{m}");
    assert!(!m.to_string().contains("hello"), "never what it says: {m}");
    println!("step 3: {m}");

    // 4. B answers: told to A, and not to B. Do not disturb: the next is silent.
    say(&b, "hello yourself").await;
    let answer = own.nth("message", 0, &a).await;
    assert_eq!(answer["person"], json!(b.person), "{answer}");
    let v = set(&b, |s| s["dnd"]["now"] = json!({"until_ms": null})).await;
    assert_eq!(v["dnd_on"], json!(true), "{v}");
    say(&a, "are you there?").await;
    let m = heard.nth("message", 1, &b).await;
    assert_eq!(m["person"], json!(a.person), "B is told of no words of its own: {m}");
    assert_eq!(m["tell"], json!({"show": true, "sound": null, "vibrate": false, "through_dnd": false}), "{m}");
    println!("step 4: do not disturb holds; one's own words are not told");

    // 5. A calls, gives up and calls again: the second one rings.
    let rings = Heard::on(&b, "/v1/calls/events").await;
    let call = format!("/v1/chat/{room}/call");
    let mut told = Vec::new();
    for n in 0..2 {
        let started = rooms_support::until(60, || async {
            let (st, v) = a.post(&call, json!({"video": false, "relay": false, "alert": "ring"})).await;
            (st.as_u16() == 200).then_some(v)
        })
        .await;
        assert!(started.is_some(), "A could not call");
        let r = rings.nth("call_ringing", n, &b).await;
        // Whoever asks again hears the same.
        let (_, now) = b.get("/v1/calls/ringing").await;
        assert_eq!(now["ringing"][0]["tell"], r["tell"], "{now}");
        told.push(r["tell"].clone());
        let (st, v) = a.delete(&call).await;
        assert!(st.is_success(), "A hangs up: {v}");
        rings.nth("call_ring_ended", n, &b).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(told[0], json!({"show": true, "sound": null, "vibrate": false, "through_dnd": false}), "the first call");
    assert_eq!(told[1], json!({"show": true, "sound": "bells", "vibrate": true, "through_dnd": true}), "calling again");
    println!("step 5: the second call gets through");

    // 6. Switched off: nothing is shown, whoever calls again.
    assert_eq!((heard.all("request").len(), heard.all("invitation").len()), (1, 1), "each is told once");
    set(&b, |s| s["on"] = json!(false)).await;
    say(&a, "hello?").await;
    let m = heard.nth("message", 2, &b).await;
    assert_eq!(m["tell"]["show"], json!(false), "{m}");
}
