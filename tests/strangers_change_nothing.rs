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
    (
        "takes only what is signed already, whoever brings it, or drafts what a holder signs elsewhere",
        &[
            "POST /v1/accord/rows",
            "POST /v1/accord/halt",
            "POST /v1/accord/drill",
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
