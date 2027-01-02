//! **On a node that has its owner, nobody without a session changes anything.**
//!
//! Every POST, PUT and DELETE of `python/ciris_server/routes.tsv` (the list the
//! node's own router is checked against) is asked on this machine without a
//! session, with one that was never given out, and as a web page of somebody
//! else's would. Each answers 401 or 403. What a stranger may ask stands in
//! [`OPEN`], each with its reason: a new route that forgets its gate is red here.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ciris-server");
const ROUTES: &str = include_str!("../python/ciris_server/routes.tsv");

/// Routes that somebody without a session may ask, each kind with its reason. A
/// route here is a decision; one that is red in this test is none yet.
const OPEN: &[(&str, &[&str])] = &[
    (
        "this IS the signing in: what it takes proves who asks",
        &[
            "POST /v1/auth/login",
            "POST /v1/auth/native/apple",
            "POST /v1/auth/native/google",
            "POST /v1/auth/oauth/exchange",
            "POST /v1/auth/oauth/{provider}/callback",
            "POST /v1/auth/owner/challenge",
            "POST /v1/auth/owner/login",
            "POST /v1/auth/remember/session",
            "POST /v1/auth/remember/forget",
            "POST /v1/setup/add-device/session",
            "POST /v1/setup/claimed-session",
        ],
    ),
    ("closed for good once the node has its owner", &["POST /v1/setup/root"]),
    ("gives a number and changes nothing; 404 where there is no proof (#1185)", &["POST /v1/own-app/hello"]),
    (
        "takes only what is signed already, whoever brings it, or drafts what a holder signs elsewhere",
        &[
            "POST /v1/accord/rows",
            "POST /v1/accord/halt",
            "POST /v1/accord/drill",
            "POST /v1/accord/halt/confirm",
            "POST /v1/accord/halt/resume",
            "POST /v1/accord/canonical/add",
            "POST /v1/accord/canonical/cosign",
            "POST /v1/accord/canonical/propose",
            "POST /v1/accord/canonical/supersede",
            "POST /v1/accord/canonical/voice-draft",
            "POST /v1/accord/canonical/withdraw",
            "POST /v1/builds",
            "POST /v1/builds/draft",
            "PUT /v1/builds/{a}/{b}",
            "POST /v1/ceremony/pipeline/acceptance-draft",
            "POST /v1/ceremony/pipeline/binding-draft",
            "POST /v1/ceremony/pipeline/grant-draft",
            "POST /v1/ceremony/pipeline/grant-status",
            "POST /v1/ceremony/pipeline/key-record-draft",
            "POST /v1/ceremony/pipeline/seat-drafts",
            "POST /v1/ceremony/pipeline/statements",
            "POST /v1/ceremony/pipeline/voice-draft",
            "POST /v1/trust-root/import",
        ],
    ),
    (
        "sets this device up, before anybody has a session; only from the device itself",
        &[
            "POST /v1/setup/add-device",
            "DELETE /v1/setup/add-device",
            "POST /v1/setup/connect-node",
            "POST /v1/setup/reset-device-auth",
            "POST /v1/auth/oauth/providers",
        ],
    ),
];

/// What a route needs to be asked at all, where it reads that before it asks who
/// is there: without it the answer would only say that something is missing.
fn body_of(route: &str) -> &'static str {
    match route {
        "/v1/chat/{room}/call/layers" => r#"{"member":"x","policy":"audio_only"}"#,
        "/v1/chat/{room}/call/relay" => r#"{"relay":true}"#,
        "/v1/chat/{room}/call/shows" => r#"{"shows":[]}"#,
        _ => "{}",
    }
}

fn free_port_pair() -> u16 {
    for _ in 0..200 {
        let p = TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().unwrap().port();
        if (20000..60000).contains(&p) && TcpListener::bind(("127.0.0.1", p)).is_ok() && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return p;
        }
    }
    panic!("no free port pair");
}

struct Stop(Child);
impl Drop for Stop {
    fn drop(&mut self) {
        let _ = Command::new("kill").arg("-TERM").arg(self.0.id().to_string()).status();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_changing_route_refuses_a_stranger() {
    let root = std::env::temp_dir().join(format!("ciris-strangers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("node");
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port_pair();
    let base = format!("http://127.0.0.1:{}", port + 1);
    let log = std::fs::File::create(root.join("node.log")).unwrap();
    let node = Command::new(BIN)
        .arg("--home")
        .arg(&home)
        .args(["--listen", &format!("127.0.0.1:{port}"), "--bootstrap", "none"])
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("spawn");
    let _stop = Stop(node);
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let healthy = async || http.get(format!("{base}/health")).send().await.is_ok_and(|r| r.status().is_success());
    let t0 = Instant::now();
    while !healthy().await {
        assert!(t0.elapsed() < Duration::from_secs(180), "no /health");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let json = async |p: &str| http.get(format!("{base}{p}")).send().await.unwrap().json::<serde_json::Value>().await.unwrap();
    let code = json("/v1/federation/node-code").await["code"].as_str().unwrap().to_owned();
    let pin = json("/v1/setup/status").await["data"]["claim_pin_file"].as_str().unwrap().to_owned();
    assert!(Command::new(BIN).args(["identity", "create", "--backend", "software", "--home"]).arg(&home).output().unwrap().status.success());
    let out = Command::new(BIN)
        .args(["claim", "--home"])
        .arg(&home)
        .args(["--node-code", &code, "--claim-pin-file", &pin, "--target-url", &base])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "claim: {said} {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_str(&said[said.find('{').unwrap()..]).unwrap();
    let owner = v["access_token"].as_str().unwrap().to_owned();

    let mut let_in: BTreeMap<String, String> = BTreeMap::new();
    let mut asked = 0;
    let open: Vec<&str> = OPEN.iter().flat_map(|(_, r)| r.iter().copied()).collect();
    for r in &open {
        assert!(ROUTES.lines().any(|l| l.replace('\t', " ").trim() == *r), "{r} is no route any more");
    }
    for l in ROUTES.lines() {
        let Some((method, route)) = l.split_once('\t') else { continue };
        if method == "GET" {
            continue;
        }
        let route = route.trim();
        // A path parameter as a stranger would fill it in.
        let path: String = route
            .split('/')
            .map(|s| if s.starts_with('{') || s.starts_with(':') || s.starts_with('*') { "x" } else { s })
            .collect::<Vec<_>>()
            .join("/");
        for who in ["nobody", "a made-up session", "another site's page"] {
            let mut r = http.request(method.parse().unwrap(), format!("{base}{path}")).header("content-type", "application/json").body(body_of(route));
            match who {
                "a made-up session" => r = r.bearer_auth("sess:wa-root-x:9999999999~00.00"),
                "another site's page" => r = r.header("origin", "https://example.org").header("sec-fetch-site", "cross-site"),
                _ => {}
            }
            asked += 1;
            let (st, why) = match r.send().await {
                Ok(r) => (r.status().as_u16(), r.text().await.unwrap_or_default()),
                Err(e) => (0, e.to_string()),
            };
            // "Not on this version" (501) and "retired" (410) do nothing for anybody.
            let nothing = matches!(st, 501 | 410) && why.contains("reason_id");
            let open = open.contains(&format!("{method} {route}").as_str()) && !matches!(st, 0 | 500..);
            if !matches!(st, 401 | 403) && !nothing && !open {
                let_in.insert(format!("{method} {route} [{who}]"), format!("{st} {}", why.chars().take(150).collect::<String>()));
            }
        }
        assert!(healthy().await, "{method} {route}: a stranger stopped the node");
    }
    assert!(asked > 400, "the list of routes was read: {asked}");
    let r = http.get(format!("{base}/v1/auth/me")).bearer_auth(&owner).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "the owner's session has gone on");
    assert!(let_in.is_empty(), "{} let a stranger in:\n{}", let_in.len(), let_in.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n"));
    let _ = std::fs::remove_dir_all(&root);
}

/// On a phone every other app is "on this device" too (CIRISServer#1185). Once CIRIS's
/// own app has shown the proof, no other one sets the device up or stops the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_phone_another_app_is_a_stranger_too() {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let root = std::env::temp_dir().join(format!("ciris-own-app-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("node");
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port_pair();
    let base = format!("http://127.0.0.1:{}", port + 1);
    let log = std::fs::File::create(root.join("node.log")).unwrap();
    let node = Command::new(BIN)
        .arg("--home")
        .arg(&home)
        .args(["--listen", &format!("127.0.0.1:{port}"), "--bootstrap", "none"])
        .env("CIRIS_OWN_APP_PROOF", "1")
        .env("CIRIS_DEVICE_CLASS", "phone")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("spawn");
    let mut node = Stop(node);
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    let t0 = Instant::now();
    while !http.get(format!("{base}/health")).send().await.is_ok_and(|r| r.status().is_success()) {
        assert!(t0.elapsed() < Duration::from_secs(180), "no /health");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let said = http.get(format!("{base}/v1/federation/conformance")).send().await.unwrap().text().await.unwrap();
    assert!(said.contains(ciris_server::own_app::FEATURE), "{said}");

    let file = home.join(ciris_server::own_app::TOKEN_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let word = hex::decode(std::fs::read_to_string(&file).expect("the word is there before the port answers")).unwrap();
    let mac = |fields: &[&str]| {
        let mut m = Hmac::<Sha256>::new_from_slice(&word).unwrap();
        for f in fields {
            m.update(&u32::try_from(f.len()).unwrap().to_be_bytes());
            m.update(f.as_bytes());
        }
        hex::encode(m.finalize().into_bytes())
    };
    let on = (port + 1).to_string();
    let hello = async || {
        let app = hex::encode(Sha256::digest(format!("{:?}", Instant::now())));
        let v: serde_json::Value = http.post(format!("{base}{}", ciris_server::own_app::HELLO)).json(&serde_json::json!({ "app": app })).send().await.unwrap().json().await.unwrap();
        let number = v["node"].as_str().expect("a number").to_owned();
        assert_eq!(v["proof"].as_str(), Some(mac(&["ciris-own-app/1 node", &on, &app, &number]).as_str()), "the node has the word");
        number
    };
    let proof = async |path: &str, body: &str| {
        let n = hello().await;
        let p = mac(&["ciris-own-app/1 app", &on, &n, "POST", path, &hex::encode(Sha256::digest(body))]);
        format!("{n}.{p}")
    };
    let post = async |path: &str, header: Option<&str>| {
        let mut r = http.post(format!("{base}{path}")).header("content-type", "application/json").body("{}");
        if let Some(h) = header {
            r = r.header(ciris_server::own_app::HEADER, h);
        }
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap_or_default())
    };

    // Ours proves itself with a call that changes nothing; then the door is closed.
    let here = "/v1/setup/reset-device-auth";
    let first = proof(here, "{}").await;
    let (st, why) = post(here, Some(&first)).await;
    assert!(!why.contains("own_app."), "{st} {why}");
    let (st, why) = post(here, Some(&first)).await;
    assert!(st == 403 && why.contains("own_app.proof_missing"), "the same proof twice: {st} {why}");
    let of_device: Vec<&str> = OPEN.iter().filter(|(why, _)| why.contains("only from the device itself")).flat_map(|(_, r)| r.iter().copied()).collect();
    assert!(of_device.len() >= 5);
    for r in of_device.iter().chain(&["POST /v1/system/local-shutdown"]) {
        let (method, path) = r.split_once(' ').unwrap();
        let r = http.request(method.parse().unwrap(), format!("{base}{path}")).header("content-type", "application/json").body("{}").send().await.unwrap();
        let (st, why) = (r.status().as_u16(), r.text().await.unwrap_or_default());
        // Some of them the owner may ask from elsewhere, too: they ask for the session then.
        let no = (st == 403 && why.contains("own_app.proof_missing")) || (st == 401 && why.contains("auth.owner_gate.missing_bearer"));
        assert!(no, "{method} {path} without the proof: {st} {why}");
    }
    // To claim it takes the one-time number, from a file another app can't read.
    let me: serde_json::Value = http.get(format!("{base}/v1/federation/node-code")).send().await.unwrap().json().await.unwrap();
    let claim = serde_json::json!({ "node_code": me["code"].as_str().expect("its code") });
    let r = http.post(format!("{base}/v1/setup/root")).json(&claim).send().await.unwrap();
    let (st, why) = (r.status().as_u16(), r.text().await.unwrap_or_default());
    assert!(st == 401 && why.contains("auth.claim.pin_missing"), "{st} {why}");
    assert!(http.get(format!("{base}/v1/setup/status")).send().await.unwrap().status().is_success(), "open to everybody");

    // Ours stops it.
    let stop = "/v1/system/local-shutdown";
    let good = proof(stop, "{}").await;
    let (st, why) = post(stop, Some(&good)).await;
    assert_eq!(st, 202, "{why}");
    let t0 = Instant::now();
    while node.0.try_wait().unwrap().is_none() {
        assert!(t0.elapsed() < Duration::from_secs(60), "it did not stop");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = std::fs::remove_dir_all(&root);
}
