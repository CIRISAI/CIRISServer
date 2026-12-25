//! 0.6 rev 16 — **a claimed node restarts without reaching a stub.**
//!
//! The `ciris-server` binary boots a fresh home; the owner key is minted in
//! the node's home (`identity create --backend software`) and the node is claimed the way a
//! script claims it (`claim --node-code --claim-pin-file --target-url`); the
//! node is stopped with SIGTERM and started again on the same home. Then:
//! - the restarted node serves `/health`;
//! - the claim's session still answers `GET /v1/auth/me` (sessions are kept in
//!   the node's sealed store, with their expiry);
//! - `ciris-server login` (the owner's key signs the node's challenge) gives a
//!   fresh session, and the rooms routes answer with it: list communities,
//!   found a public room, post and list a message;
//! - another person's key is refused (`auth.owner_login.not_the_owner`);
//! - after `POST /v1/auth/logout` and a third start, the logged-out session is
//!   still refused (the logout is kept too).
//! - CIRISServer#992: a remember token and an owner password set before the
//!   third start still sign the owner in after it (the token once, then its
//!   replacement; a forgotten one opens nothing).
//! - after `POST /v1/auth/sessions/end-all` and a fourth start every session
//!   from before is refused, the asker's new one answers, and a kept sign-in
//!   opens nothing.
//! No boot may log a panic.
//!
//! `cargo test --test claimed_node_restarts -- --nocapture`

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ciris-server");

fn free_port_pair() -> u16 {
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        drop(l);
        if (20000..60000).contains(&p)
            && TcpListener::bind(("127.0.0.1", p)).is_ok()
            && TcpListener::bind(("127.0.0.1", p + 1)).is_ok()
        {
            return p;
        }
    }
    panic!("no free port pair");
}

fn start(home: &Path, port: u16, log: &str) -> Child {
    let f = std::fs::File::create(home.parent().unwrap().join(log)).unwrap();
    Command::new(BIN)
        .arg("--home")
        .arg(home)
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--bootstrap")
        .arg("none")
        .stdout(f.try_clone().unwrap())
        .stderr(f)
        .spawn()
        .expect("spawn the node")
}

async fn wait_health(http: &reqwest::Client, base: &str, node: &mut Child) {
    let t0 = Instant::now();
    loop {
        if let Some(st) = node.try_wait().unwrap() {
            panic!("the node exited before serving: {st}");
        }
        if let Ok(r) = http.get(format!("{base}/health")).send().await {
            if r.status().is_success() {
                return;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(180), "the node never answered /health");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn stop(node: &mut Child) {
    let _ = Command::new("kill").arg("-TERM").arg(node.id().to_string()).status();
    let t0 = Instant::now();
    while node.try_wait().unwrap().is_none() {
        assert!(t0.elapsed() < Duration::from_secs(60), "the node did not stop on SIGTERM");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn panics_in(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("panicked") || l.contains("PANIC"))
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_node_restarts_and_serves_health_and_rooms() {
    let root = std::env::temp_dir().join(format!("ciris-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    // The owner's key is minted in the NODE's home, so the node holds the
    // owner's pen (a desktop or home node); a room row is signed by the person,
    // so a node without the pen refuses to found one
    // (`community.author_signer_unavailable`). The non-owner key is elsewhere.
    let node_home = root.join("node");
    let owner_home = node_home.clone();
    std::fs::create_dir_all(&node_home).unwrap();
    std::fs::create_dir_all(&owner_home).unwrap();
    let port = free_port_pair();
    let base = format!("http://127.0.0.1:{}", port + 1);
    let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();

    // 1. Boot and claim.
    let mut node = start(&node_home, port, "boot1.log");
    wait_health(&http, &base, &mut node).await;
    let code = http.get(format!("{base}/v1/federation/node-code")).send().await.unwrap();
    let code: serde_json::Value = code.json().await.unwrap();
    let code = code["code"].as_str().expect("node code").to_owned();
    let status: serde_json::Value = http.get(format!("{base}/v1/setup/status")).send().await.unwrap().json().await.unwrap();
    let pin_file = status["data"]["claim_pin_file"].as_str().expect("claim_pin_file").to_owned();
    let out = Command::new(BIN)
        .args(["identity", "create", "--backend", "software", "--home"])
        .arg(&owner_home)
        .output()
        .unwrap();
    assert!(out.status.success(), "identity create: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(BIN)
        .args(["claim", "--backend", "software", "--home"])
        .arg(&owner_home)
        .args(["--node-code", &code, "--claim-pin-file", &pin_file, "--target-url", &base])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success() && stdout.contains("claim accepted"), "claim: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    let claimed: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').expect("claim JSON")..]).expect("claim JSON");
    let claim_token = claimed["access_token"].as_str().expect("the claim's session").to_owned();
    let st: serde_json::Value = http.get(format!("{base}/v1/setup/status")).send().await.unwrap().json().await.unwrap();
    assert_eq!(st["data"]["setup_required"], serde_json::json!(false), "{st}");

    // 2. Stop, and start again on the same home.
    stop(&mut node);
    let mut node = start(&node_home, port, "boot2.log");
    wait_health(&http, &base, &mut node).await;
    println!("restarted claimed node serves /health");

    // 3. The claim's session survived; the owner logs in with their key.
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(&claim_token).send().await.unwrap();
    println!("claim session after restart: GET /v1/auth/me -> {}", me.status());
    assert_eq!(me.status().as_u16(), 200, "the claim's session survives a restart");
    let out = Command::new(BIN)
        .args(["login", "--backend", "software", "--home"])
        .arg(&owner_home)
        .args(["--target-url", &base])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "login: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    let login: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').expect("login JSON")..]).expect("login JSON");
    println!("ciris-server login -> role {}", login["role"]);
    let token = login["access_token"].as_str().expect("access_token").to_owned();
    // Another person's key is refused.
    let other = root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    let out = Command::new(BIN).args(["identity", "create", "--backend", "software", "--home"]).arg(&other).output().unwrap();
    assert!(out.status.success());
    let out = Command::new(BIN)
        .args(["login", "--backend", "software", "--home"])
        .arg(&other)
        .args(["--target-url", &base])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(!out.status.success() && err.contains("auth.owner_login.not_the_owner"), "a non-owner key: {err}");
    println!("a non-owner key: refused (auth.owner_login.not_the_owner)");
    let get = |p: &str| http.get(format!("{base}{p}")).bearer_auth(&token).send();
    let r = get("/v1/communities").await.unwrap();
    println!("GET /v1/communities -> {}", r.status());
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap_or_default());
    // The server as it ships: public rooms are off.
    let r = http
        .post(format!("{base}/v1/communities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"name": "town square", "private": false}))
        .send()
        .await
        .unwrap();
    let rs = r.status().as_u16();
    let no: serde_json::Value = r.json().await.unwrap_or_default();
    println!("POST /v1/communities (public) -> {rs}");
    assert_eq!((rs, no["reason_id"].as_str()), (403, Some(ciris_server::rooms::PUBLIC_ROOMS_OFF)), "{no}");
    let r = http
        .post(format!("{base}/v1/communities"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"name": "after restart", "private": true}))
        .send()
        .await
        .unwrap();
    let rs = r.status().as_u16();
    let room: serde_json::Value = r.json().await.unwrap_or_default();
    println!("POST /v1/communities -> {rs}");
    assert_eq!(rs, 201, "found a room: {room}");
    let id = room["community_id"].as_str().expect("community_id").to_owned();
    let r = http
        .post(format!("{base}/v1/chat/{id}/messages"))
        .bearer_auth(&token)
        .json(&serde_json::json!({"body": "hello after a restart"}))
        .send()
        .await
        .unwrap();
    println!("POST messages -> {}", r.status());
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap_or_default());
    let r = get(&format!("/v1/chat/{id}/messages")).await.unwrap();
    println!("GET messages -> {}", r.status());
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap_or_default());

    let alive = node.try_wait().unwrap().is_none();
    assert!(alive, "the restarted node died");

    // 3b. CIRISServer#992: the app asks to stay signed in, and the owner sets
    // a local password. Both are kept across the restart below.
    let r = http.post(format!("{base}/v1/auth/remember")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "remember");
    let kept: serde_json::Value = r.json().await.unwrap();
    let remember = kept["remember_token"].as_str().expect("remember_token").to_owned();
    let r = http
        .post(format!("{base}/v1/auth/owner/password"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "password": "short" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400, "a short owner password is refused");
    let r = http
        .post(format!("{base}/v1/auth/owner/password"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "password": "a-long-enough-password", "username": "owner-992" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "owner password");
    // The new password ended the account's other sessions and every kept
    // sign-in; the session it was set with goes on and asks for a new one.
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(&claim_token).send().await.unwrap();
    assert_eq!(me.status().as_u16(), 401, "the claim's session ends with the new password");
    let r = http.post(format!("{base}/v1/auth/remember/session")).json(&serde_json::json!({ "remember_token": remember })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "a sign-in kept before the new password opens nothing");
    let r = http.post(format!("{base}/v1/auth/remember")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "remember, again");
    let kept: serde_json::Value = r.json().await.unwrap();
    let remember = kept["remember_token"].as_str().expect("remember_token").to_owned();

    // 4. A logout is kept across a restart too.
    let r = http
        .post(format!("{base}/v1/auth/login"))
        .json(&serde_json::json!({ "username": "owner-992", "password": "a-long-enough-password" }))
        .send()
        .await
        .unwrap();
    let l: serde_json::Value = r.json().await.unwrap();
    let logged_out = l["access_token"].as_str().expect("a session of its own to log out").to_owned();
    let r = http.post(format!("{base}/v1/auth/logout")).bearer_auth(&logged_out).send().await.unwrap();
    println!("logout -> {}", r.status());
    assert!(r.status().is_success(), "logout: {}", r.status());
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop(&mut node);
    let mut node = start(&node_home, port, "boot3.log");
    wait_health(&http, &base, &mut node).await;
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(&logged_out).send().await.unwrap();
    println!("logged-out session after a restart -> {}", me.status());
    let of_claim = http.get(format!("{base}/v1/auth/me")).bearer_auth(&claim_token).send().await.unwrap();
    assert_eq!(of_claim.status().as_u16(), 401, "what the new password ended stays ended, too");
    assert_eq!(me.status().as_u16(), 401, "a logged-out session stays ended across a restart");
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(me.status().as_u16(), 200, "the login's session survives the third start");
    // CIRISServer#992 after a restart: the kept sign-in opens a SYSTEM_ADMIN
    // session and is replaced (the old one is spent); the local password signs
    // the owner in; a forgotten token opens nothing.
    let r = http.post(format!("{base}/v1/auth/remember/session")).json(&serde_json::json!({ "remember_token": remember })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "a kept sign-in survives the restart");
    let s1: serde_json::Value = r.json().await.unwrap();
    assert_eq!(s1["role"], serde_json::json!("SYSTEM_ADMIN"), "{s1}");
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(s1["access_token"].as_str().unwrap()).send().await.unwrap();
    assert_eq!(me.status().as_u16(), 200, "the kept sign-in's session works");
    let r = http.post(format!("{base}/v1/auth/remember/session")).json(&serde_json::json!({ "remember_token": remember })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "a remember token is good once");
    let next = s1["remember_token"].as_str().expect("the replacement remember_token").to_owned();
    let r = http.post(format!("{base}/v1/auth/remember/forget")).json(&serde_json::json!({ "remember_token": next })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "forget");
    let r = http.post(format!("{base}/v1/auth/remember/session")).json(&serde_json::json!({ "remember_token": next })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "a forgotten sign-in opens nothing");
    let r = http
        .post(format!("{base}/v1/auth/login"))
        .json(&serde_json::json!({ "username": "owner-992", "password": "a-long-enough-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "the owner signs in with the local password");
    let l: serde_json::Value = r.json().await.unwrap();
    assert_eq!(l["role"], serde_json::json!("SYSTEM_ADMIN"), "{l}");

    // 5. Sign out everywhere: every session and every kept sign-in ends, the
    // asker goes on with a new session, and a start brings none of them back
    // (the old secret would, if the new one were not kept).
    let second = l["access_token"].as_str().unwrap().to_owned();
    let r = http.post(format!("{base}/v1/auth/remember")).bearer_auth(&token).send().await.unwrap();
    let stays: serde_json::Value = r.json().await.unwrap();
    let stays = stays["remember_token"].as_str().expect("remember_token").to_owned();
    let all = format!("{base}/v1/auth/sessions/end-all");
    let r = http.post(&all).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "without a session nobody is signed out");
    let r = http.post(&all).bearer_auth(&token).body("{\"keep_thsi\":true}").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400, "a misspelt request ends nothing");
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(&second).send().await.unwrap();
    assert_eq!(me.status().as_u16(), 200, "nothing has ended yet");
    let r = http.post(&all).bearer_auth(&token).json(&serde_json::json!({ "keep_this": true })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "sign out everywhere");
    let e: serde_json::Value = r.json().await.unwrap();
    assert_eq!(e["ended"], serde_json::json!(true), "{e}");
    let fresh = e["session"]["access_token"].as_str().expect("the asker's new session").to_owned();
    stop(&mut node);
    let mut node = start(&node_home, port, "boot4.log");
    wait_health(&http, &base, &mut node).await;
    for (what, t, want) in [("the asker's old session", &token, 401), ("another session", &second, 401), ("the asker's new session", &fresh, 200)] {
        let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(t).send().await.unwrap();
        assert_eq!(me.status().as_u16(), want, "after sign out everywhere and a start: {what}");
    }
    let r = http.post(format!("{base}/v1/auth/remember/session")).json(&serde_json::json!({ "remember_token": stays })).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "a kept sign-in is gone too");
    let r = http.post(&all).bearer_auth(&fresh).send().await.unwrap();
    let e: serde_json::Value = r.json().await.unwrap();
    assert!(e.get("session").is_none(), "without `keep_this` the asker is signed out as well: {e}");
    let me = http.get(format!("{base}/v1/auth/me")).bearer_auth(&fresh).send().await.unwrap();
    assert_eq!(me.status().as_u16(), 401, "the asker is signed out as well");
    stop(&mut node);
    let p: Vec<String> = ["boot1.log", "boot2.log", "boot3.log", "boot4.log"].iter().flat_map(|l| panics_in(&root.join(l))).collect();
    assert!(p.is_empty(), "panics logged: {p:?}");
    let _ = std::fs::remove_dir_all(&root);
}
