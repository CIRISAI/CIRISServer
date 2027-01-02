//! 0.6 rev 17 (CIRISServer#897) — **the read routes that answered
//! `server.not_in_0_6`, retired or ported.**
//!
//! The `ciris-server` binary boots a fresh home and is claimed the way a script
//! claims it; then, with the owner's session, without a session, and for a row
//! or family the caller is not in:
//! - RETIRED (Eric): `GET /v1/accord/final-genesis`, `/recovery-keys`,
//!   `/v1/accord/genesis/remint-source`, `/v1/federation/peers/{id}/sas` answer
//!   404 (no route);
//! - `GET /v1/contacts`: 200 with the owner's session, 401 without;
//! - notes, the drive and files by row: the owner founds a room of their own,
//!   writes a note and a file into it, and reads them back by `GET /v1/notes`,
//!   `GET /v1/drive`, `GET /v1/files/{id}`, `/meta` and `/custody` (the
//!   `custody:ack:v1` fold; no device has reported, so `devices` is empty);
//!   `DELETE /v1/files/{id}` withdraws it; each answers 401 without a session
//!   and 404 `files.not_found` for a row in no room of the caller's;
//! - households (`/v1/families/*`) and the 0.5 accord duty routes are not
//!   mounted on 0.6 (persist 62 retired their rows): 404;
//! - `GET /v1/trust-root` (loopback), `/bundle`, `/transit-row` (public): a real
//!   answer over persist 62's genesis plane (a node with no genesis: 409
//!   `trust_root.bundle_not_in_force`, 404 `trust_root.not_a_seat`).
//!
//! `cargo test --test routes_897_v62 -- --nocapture`

use std::net::TcpListener;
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

struct Stop(Child);
impl Drop for Stop {
    fn drop(&mut self) {
        let _ = Command::new("kill").arg("-TERM").arg(self.0.id().to_string()).status();
        let _ = self.0.wait();
    }
}

async fn reason(r: reqwest::Response) -> (u16, String, serde_json::Value) {
    let st = r.status().as_u16();
    let v: serde_json::Value = r.json().await.unwrap_or_default();
    (st, v["reason_id"].as_str().unwrap_or_default().to_owned(), v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_897_routes_are_retired_or_answer() {
    let root = std::env::temp_dir().join(format!("ciris-897-{}", std::process::id()));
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
    let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();
    let t0 = Instant::now();
    while http.get(format!("{base}/health")).send().await.map(|r| r.status().is_success()).ok() != Some(true) {
        assert!(t0.elapsed() < Duration::from_secs(180), "no /health");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Claim.
    let code: serde_json::Value = http.get(format!("{base}/v1/federation/node-code")).send().await.unwrap().json().await.unwrap();
    let code = code["code"].as_str().unwrap().to_owned();
    let st: serde_json::Value = http.get(format!("{base}/v1/setup/status")).send().await.unwrap().json().await.unwrap();
    let pin_file = st["data"]["claim_pin_file"].as_str().unwrap().to_owned();
    let out = Command::new(BIN).args(["identity", "create", "--backend", "software", "--home"]).arg(&home).output().unwrap();
    assert!(out.status.success());
    let out = Command::new(BIN)
        .args(["claim", "--home"])
        .arg(&home)
        .args(["--node-code", &code, "--claim-pin-file", &pin_file, "--target-url", &base])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "claim with no --backend: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    let claimed: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').unwrap()..]).unwrap();
    let token = claimed["access_token"].as_str().unwrap().to_owned();
    let get = |p: &str, auth: bool| {
        let r = http.get(format!("{base}{p}"));
        if auth { r.bearer_auth(&token) } else { r }
    };

    // RETIRED.
    for p in [
        "/v1/accord/final-genesis",
        "/v1/accord/final-genesis/recovery-keys",
        "/v1/accord/genesis/remint-source",
        "/v1/federation/peers/x/sas",
    ] {
        let st = get(p, true).send().await.unwrap().status().as_u16();
        println!("retired GET {p} -> {st}");
        assert_eq!(st, 404, "{p} is retired");
    }

    // CONTACTS.
    let (st, _, v) = reason(get("/v1/contacts", true).send().await.unwrap()).await;
    println!("GET /v1/contacts (owner) -> {st} {v}");
    assert_eq!(st, 200);
    assert!(v["contacts"].is_array());
    assert_eq!(get("/v1/contacts", false).send().await.unwrap().status().as_u16(), 401);

    // NOTES, DRIVE, FILES: day 1 — a fresh person has no self room; their
    // first note founds it, and a drive upload with no room lands in it.
    let (st, _, v) = reason(get("/v1/drive", true).send().await.unwrap()).await;
    println!("GET /v1/drive on a fresh install -> {st} {v}");
    assert_eq!((st, v["self_rooms"].as_array().map(Vec::len)), (200, Some(0)), "{v}");
    let (st, why, v) = reason(http.post(format!("{base}/v1/notes")).bearer_auth(&token).json(&serde_json::json!({"body": "a note"})).send().await.unwrap()).await;
    println!("POST /v1/notes -> {st} {why} {v}");
    assert_eq!(st, 201, "{v}");
    let (st, _, v) = reason(get("/v1/notes", true).send().await.unwrap()).await;
    println!("GET /v1/notes -> {st} total {}", v["total"]);
    assert_eq!(st, 200);
    assert_eq!(v["total"], serde_json::json!(1), "{v}");
    let (_, _, v) = reason(get("/v1/drive", true).send().await.unwrap()).await;
    let founded = v["self_rooms"].as_array().cloned().unwrap_or_default();
    assert_eq!(founded.len(), 1, "the first note founded one self room: {v}");
    let room_id = founded[0].as_str().unwrap().to_owned();
    let data = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"hello drive");
    let (st, why, v) = reason(
        http.post(format!("{base}/v1/files"))
            .bearer_auth(&token)
            .json(&serde_json::json!({"name": "a.txt", "format": "text/plain", "data_base64": data}))
            .send()
            .await
            .unwrap(),
    )
    .await;
    println!("POST /v1/files -> {st} {why}");
    assert_eq!(st, 201, "{v}");
    let file = v["attestation_id"].as_str().unwrap().to_owned();
    let (st, _, v) = reason(get("/v1/drive", true).send().await.unwrap()).await;
    println!("GET /v1/drive -> {st} total {}", v["total"]);
    assert_eq!(st, 200);
    assert_eq!(v["total"], serde_json::json!(1), "{v}");
    assert_eq!(v["files"][0]["community_id"].as_str(), Some(room_id.as_str()), "the upload with no room landed in the self room: {v}");
    assert_eq!(v["self_rooms"].as_array().map(Vec::len), Some(1), "still one self room: {v}");
    // 0.7.9: what taking a file back does is said beside the files, as beside
    // messages, and the notes room is marked among the groups.
    assert_eq!(v["withdraw_effect"]["file"], "bytes_removed_except_signer", "{v}");
    let (st, _, v) = reason(get("/v1/communities", true).send().await.unwrap()).await;
    assert_eq!(st, 200, "{v}");
    let marked: Vec<&str> = v["communities"]
        .as_array()
        .expect("communities")
        .iter()
        .filter(|c| c["is_notes_room"] == true)
        .filter_map(|c| c["community_id"].as_str())
        .collect();
    assert_eq!(marked, [room_id.as_str()], "the notes room, and only it: {v}");
    let (st, _, v) = reason(get(&format!("/v1/files/{file}"), true).send().await.unwrap()).await;
    println!("GET /v1/files/{{id}} -> {st} size {}", v["size"]);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["data_base64"].as_str(), Some(data.as_str()));
    let (st, _, v) = reason(get(&format!("/v1/files/{file}/meta"), true).send().await.unwrap()).await;
    println!("GET /meta -> {st} {}", v["name"]);
    assert_eq!((st, v["name"].as_str()), (200, Some("a.txt")));
    let (st, why, v) = reason(get(&format!("/v1/files/{file}/custody"), true).send().await.unwrap()).await;
    println!("GET /custody -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert!(v["devices"].is_array() && v["sha256"].is_string(), "{v}");
    assert_eq!(v["devices"], serde_json::json!([]), "its bytes ride in the row: no receipt stands for them: {v}");

    // A file with bytes of its own: this device signed that it holds them, and the
    // answer says so. Until 0.7.13 it was an empty list for every file.
    let bytes = vec![7u8; 60_000];
    let data60 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes);
    let (st, _, v) = reason(http.post(format!("{base}/v1/files")).bearer_auth(&token).json(&serde_json::json!({"name": "b.bin", "format": "application/octet-stream", "data_base64": data60})).send().await.unwrap()).await;
    assert_eq!(st, 201, "{v}");
    let larger = v["attestation_id"].as_str().unwrap().to_owned();
    let (st, _, v) = reason(get(&format!("/v1/files/{larger}/custody"), true).send().await.unwrap()).await;
    println!("GET /custody of a larger one -> {st} {v}");
    assert_eq!((st, v["copies_here"].as_u64(), v["devices"].as_array().map(Vec::len)), (200, Some(1), Some(1)), "{v}");
    let here = &v["devices"][0];
    assert_eq!((here["state"].as_str(), here["size"].as_u64(), &here["live"]), (Some("here"), Some(60_000), &serde_json::json!(true)), "{v}");
    assert!(here["device_key_id"].as_str().is_some_and(|k| !k.is_empty()), "{v}");
    let (st, _, v) = reason(http.delete(format!("{base}/v1/files/{larger}")).bearer_auth(&token).send().await.unwrap()).await;
    assert_eq!(st, 200, "{v}");
    for p in ["/v1/notes", "/v1/drive", &format!("/v1/files/{file}"), &format!("/v1/files/{file}/meta"), &format!("/v1/files/{file}/custody")] {
        assert_eq!(get(p, false).send().await.unwrap().status().as_u16(), 401, "{p} without a session");
    }
    let unknown = "00".repeat(32);
    for p in [format!("/v1/files/{unknown}"), format!("/v1/files/{unknown}/meta"), format!("/v1/files/{unknown}/custody")] {
        let (st, why, _) = reason(get(&p, true).send().await.unwrap()).await;
        assert_eq!((st, why.as_str()), (404, "files.not_found"), "{p}");
    }
    let (st, why, v) = reason(http.delete(format!("{base}/v1/files/{file}")).bearer_auth(&token).send().await.unwrap()).await;
    println!("DELETE /v1/files/{{id}} -> {st} {why}");
    assert_eq!(st, 200, "{v}");
    let (_, _, v) = reason(get("/v1/drive", true).send().await.unwrap()).await;
    assert_eq!(v["total"], serde_json::json!(0), "a withdrawn file leaves the drive: {v}");

    // A photo as a phone takes it, with no room named: above the 2 MB a route
    // takes that names no limit of its own (Client, 2026-12-26: 413 from
    // 1.5 MB on, while the same photo went into a room).
    let photo: Vec<u8> = (0..3_000_017u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let data = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &photo);
    let r = http.post(format!("{base}/v1/files")).bearer_auth(&token);
    let (st, why, v) = reason(r.json(&serde_json::json!({"name": "a.bin", "format": "application/octet-stream", "data_base64": data})).send().await.unwrap()).await;
    assert_eq!(st, 201, "{why} {v}");
    let photo_row = v["attestation_id"].as_str().unwrap().to_owned();
    let (st, _, v) = reason(get(&format!("/v1/files/{photo_row}"), true).send().await.unwrap()).await;
    assert!(st == 200 && v["data_base64"].as_str() == Some(data.as_str()), "it comes back as it was: {st} size {}", v["size"]);

    // HOUSEHOLDS, the decision inbox, invitation withdrawal and room
    // changes: not in the 0.6.0 cut, each answered by name.
    for (path, why) in [
        ("/v1/families/x/invites", "families.not_in_0_6"),
        ("/v1/families", "families.not_in_0_6"),
        ("/v1/self/decisions", "self.decisions_not_in_0_6"),
    ] {
        let (st, got, _) = reason(get(path, true).send().await.unwrap()).await;
        assert_eq!((st, got.as_str()), (501, why), "{path}");
    }
    for (path, why) in [
        ("/v1/communities/x/changes/assemble", "community.changes_not_in_0_6"),
        ("/v1/communities/x/changes/cosign", "community.changes_not_in_0_6"),
        ("/v1/self/decisions/x/answer", "self.decisions_not_in_0_6"),
    ] {
        let r = http.post(format!("{base}{path}")).bearer_auth(&token).json(&serde_json::json!({})).send().await.unwrap();
        let (st, got, _) = reason(r).await;
        assert_eq!((st, got.as_str()), (501, why), "{path}");
    }
    let r = http.delete(format!("{base}/v1/communities/x/invites/y")).bearer_auth(&token).send().await.unwrap();
    let (st, got, _) = reason(r).await;
    assert_eq!((st, got.as_str()), (501, "community.invite_withdraw_not_in_0_6"));

    // NOT IN 0.6: delegation (CIRISPersist#1296) and the 0.5 local
    // attestation/consent writes answer one named refusal.
    for (p, why) in [
        ("/v1/auth/device/code", "auth.delegation_unavailable"),
        ("/v1/auth/device/approve", "auth.delegation_unavailable"),
        ("/v1/auth/attestation", "auth.attestation_unavailable"),
        ("/v1/auth/consent", "auth.attestation_unavailable"),
    ] {
        let r = http.post(format!("{base}{p}")).bearer_auth(&token).json(&serde_json::json!({})).send().await.unwrap();
        let (st, got, _) = reason(r).await;
        assert_eq!((st, got.as_str()), (501, why), "{p}");
    }
    let (st, got, _) = reason(get("/v1/auth/device/grants", true).send().await.unwrap()).await;
    assert_eq!((st, got.as_str()), (501, "auth.delegation_unavailable"));
    // THE PERSON'S OWN AGE BAND (persist 62.0.5): stated by the owner's key,
    // kept at self, read back only by the owner's own session.
    let r = http.post(format!("{base}/v1/self/age")).bearer_auth(&token).json(&serde_json::json!({"band": "elderly"})).send().await.unwrap();
    let (st, got, _) = reason(r).await;
    assert_eq!((st, got.as_str()), (400, "self.age_band_unknown"));
    assert_eq!(http.post(format!("{base}/v1/self/age")).json(&serde_json::json!({"band": "13_15"})).send().await.unwrap().status().as_u16(), 401, "no session");
    assert_eq!(get("/v1/self/age", false).send().await.unwrap().status().as_u16(), 401, "no session");
    let r = http.post(format!("{base}/v1/self/age")).bearer_auth(&token).json(&serde_json::json!({"band": "13_15"})).send().await.unwrap();
    let st = r.status().as_u16();
    let stated: serde_json::Value = r.json().await.unwrap();
    assert_eq!(st, 200, "the owner states their band: {stated}");
    assert_eq!(stated["stated"], serde_json::json!("13_15"), "{stated}");
    assert_eq!(stated["scope"], serde_json::json!("self"), "{stated}");
    let r = get("/v1/self/age", true).send().await.unwrap();
    let st = r.status().as_u16();
    let read: serde_json::Value = r.json().await.unwrap();
    assert_eq!(st, 200, "the owner reads their own band: {read}");
    assert_eq!(read["band"], serde_json::json!("13_15"), "{read}");
    // A minor band stays once stated: a later self-declared adult lifts
    // nothing (0.6.10, Constitution rc24; `src/self_age.rs` reads the lowest
    // band among the person's own statements). This asserted `unknown` until
    // 0.7.4: the rule changed in 0.6.10 and CI did not run this file.
    let r = http.post(format!("{base}/v1/self/age")).bearer_auth(&token).json(&serde_json::json!({"band": "adult"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let read: serde_json::Value = get("/v1/self/age", true).send().await.unwrap().json().await.unwrap();
    assert_eq!(read["band"], serde_json::json!("13_15"), "{read}");

    // TRUST ROOT.
    let (st, _, v) = reason(get("/v1/trust-root", false).send().await.unwrap()).await;
    println!("GET /v1/trust-root -> {st} {v}");
    assert_eq!(st, 200, "{v}");
    assert!(v["held"].is_number());
    let (st, why, _) = reason(get("/v1/trust-root/statements", false).send().await.unwrap()).await;
    println!("GET /v1/trust-root/statements -> {st} {why}");
    assert!(st == 200 || (st, why.as_str()) == (409, "trust_root.bundle_not_in_force"), "{st} {why}");
    let (st, why, _) = reason(get("/v1/trust-root/transit-row", false).send().await.unwrap()).await;
    println!("GET /v1/trust-root/transit-row -> {st} {why}");
    assert!(st == 200 || (st, why.as_str()) == (404, "trust_root.not_a_seat"), "{st} {why}");

    // EMERGENCY SHUTDOWN COMPOSE: the owner's session signs; no session, no command.
    let compose = format!("{base}/v1/self/emergency-shutdown/compose");
    let r = http.post(&compose).json(&serde_json::json!({"reason": "x"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401, "compose without a session");
    let (st, why, v) = reason(http.post(&compose).bearer_auth(&token).json(&serde_json::json!({"reason": "route check"})).send().await.unwrap()).await;
    println!("POST /v1/self/emergency-shutdown/compose -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["command_type"], "SHUTDOWN_NOW");
    assert!(v["signer_key_id"].as_str().unwrap().starts_with("urn:ietf:params:oauth:ckt:sha-256:"), "{v}");
    assert!(v["expires_at"].is_null() && v["target_agent_id"].is_null(), "{v}");
    assert_eq!(v["signature"].as_str().map(str::len), Some(4500), "3373 bytes as padded base64: {v}");
    let resume = format!("{base}/v1/self/emergency-shutdown/resume/compose");
    assert_eq!(http.post(&resume).json(&serde_json::json!({"reason": "x"})).send().await.unwrap().status().as_u16(), 401);
    // A resume needs no body: one step, no field.
    let (st, _, v) = reason(http.post(&resume).bearer_auth(&token).send().await.unwrap()).await;
    assert_eq!((st, v["command_type"].as_str(), v["reason"].as_str()), (200, Some("RESUME"), Some("owner resumes the agent")), "{v}");
    // A stop needs no body either; its reason defaults.
    let (st, _, v) = reason(http.post(&compose).bearer_auth(&token).send().await.unwrap()).await;
    assert_eq!((st, v["reason"].as_str()), (200, Some("owner stops the agent")), "{v}");

    // The open co-scrub partial door is not mounted on 0.6.
    let r = http.post(format!("{base}/v1/accord/canonical/gossip-partial")).json(&serde_json::json!({"partial": {}})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 404, "gossip-partial is unmounted");

    // The holders in force: open, by key reference.
    let (st, _, v) = reason(http.get(format!("{base}/v1/accord/holders")).send().await.unwrap()).await;
    println!("GET /v1/accord/holders -> {st} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["holders"].as_array().map(Vec::len), Some(3), "{v}");
    assert!(v["holders"][0]["identity_ref"].as_str().unwrap().starts_with("urn:ietf:params:oauth:ckt:sha-256:"), "{v}");

    // CONFIG: the capture switch is the owner's write; unset reads 404 by name.
    let cap = format!("{base}/v1/config/traces.capture");
    let (st, why, _) = reason(http.get(&cap).send().await.unwrap()).await;
    assert_eq!((st, why.as_str()), (401, "config.missing_bearer"));
    let (st, why, _) = reason(http.get(&cap).bearer_auth(&token).send().await.unwrap()).await;
    assert_eq!((st, why.as_str()), (404, "config.not_set"));
    let (st, _, v) = reason(http.put(&cap).bearer_auth(&token).json(&serde_json::json!({"value": true})).send().await.unwrap()).await;
    assert_eq!((st, &v["value"], v["version"].as_u64()), (200, &serde_json::json!(true), Some(1)), "{v}");
    let (st, _, v) = reason(http.get(&cap).bearer_auth(&token).send().await.unwrap()).await;
    assert_eq!((st, &v["value"]), (200, &serde_json::json!(true)), "{v}");

    // A HOLDER'S HALT AND DRILL: mounted; a body naming no key is refused by name.
    for path in ["/v1/accord/halt", "/v1/accord/drill"] {
        let (st, why, v) = reason(http.post(format!("{base}{path}")).json(&serde_json::json!({"key_id": "A1"})).send().await.unwrap()).await;
        println!("POST {path} -> {st} {why}");
        assert_eq!((st, why.as_str()), (400, "accord.invoke.bad_request"), "{v}");
    }

    // CONSENT TO CAPACITY ANALYSIS: the owner's routes.
    let consent = format!("{base}/v1/self/consent/capacity-analysis");
    assert_eq!(http.get(&consent).send().await.unwrap().status().as_u16(), 401);
    assert_eq!(http.post(&consent).send().await.unwrap().status().as_u16(), 401);
    // This node is one key (no separate agent): a named 409, never a 5xx.
    for send in [http.get(&consent), http.post(&consent), http.delete(&consent)] {
        let (st, why, v) = reason(send.bearer_auth(&token).send().await.unwrap()).await;
        println!("/v1/self/consent/capacity-analysis -> {st} {why}");
        assert_eq!((st, why.as_str()), (409, "consent.single_key_node"), "{v}");
    }

    // THE ROUTE LIST the wheel ships (python/ciris_server/routes.tsv, written
    // by tools/gen_routes.py from the route declarations): every line is a
    // path this node mounts with that verb, and the file is not stale. A
    // method no route takes is sent to each path, so no handler runs: a
    // mounted path answers 405 and names its verbs in `Allow`; an unmounted
    // one answers axum's 404.
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let fresh = Command::new("python3").arg(repo.join("tools/gen_routes.py")).arg("--check").output().expect("python3");
    assert!(fresh.status.success(), "{}", String::from_utf8_lossy(&fresh.stderr));
    let listed = std::fs::read_to_string(repo.join("python/ciris_server/routes.tsv")).expect("routes.tsv");
    assert!(listed.lines().count() > 100, "routes.tsv lists {} routes", listed.lines().count());
    let probe = reqwest::Method::from_bytes(b"PROBE").unwrap();
    let mut wrong: Vec<String> = Vec::new();
    for line in listed.lines() {
        let (verb, path) = line.split_once('\t').expect("VERB<TAB>/path");
        let mut concrete = String::new();
        let mut in_param = false;
        for c in path.chars() {
            match c {
                '{' => {
                    in_param = true;
                    concrete.push('x');
                }
                '}' => in_param = false,
                _ if in_param => {}
                c => concrete.push(c),
            }
        }
        // As the owner: some routes ask who is there before anything else.
        let r = http.request(probe.clone(), format!("{base}{concrete}")).bearer_auth(&token).send().await.unwrap();
        let status = r.status().as_u16();
        let allow = r.headers().get("allow").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        let has_verb = allow.split(',').any(|a| a.trim().eq_ignore_ascii_case(verb));
        if status != 405 || !has_verb {
            wrong.push(format!("{verb} {path}: {status} allow=[{allow}]"));
        }
    }
    assert!(wrong.is_empty(), "routes.tsv lists {} route(s) this node does not mount as listed:\n{}", wrong.len(), wrong.join("\n"));

    // THE OPERATIONS THE NODE LISTS ARE THE ONES IT SERVES (CIRISServer#1035
    // step 0). From 0.6.0 to 0.7.3 `GET /v1/operations` listed eleven
    // `/v1/admin/*` acts and every one answered 404 (#914). Both directions,
    // asked of this node: a listed operation's route takes POST, and a route
    // of the designed ladder that the node mounts is listed.
    let ops = http.get(format!("{base}/v1/operations")).send().await.unwrap();
    assert_eq!(ops.status().as_u16(), 200);
    let ops: serde_json::Value = ops.json().await.unwrap();
    let listed_ops: Vec<(String, String)> = ops["operations"]
        .as_array()
        .expect("operations is a list")
        .iter()
        .map(|o| (o["op"].as_str().unwrap_or_default().to_owned(), o["route"].as_str().unwrap_or_default().to_owned()))
        .collect();
    println!("GET /v1/operations lists {} operation(s)", listed_ops.len());
    let mut wrong: Vec<String> = Vec::new();
    for o in ciris_server::operations_catalogue::OPERATIONS {
        let r = http.request(probe.clone(), format!("{base}{}", o.route)).send().await.unwrap();
        let status = r.status().as_u16();
        let allow = r.headers().get("allow").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        let mounted = status == 405 && allow.split(',').any(|a| a.trim().eq_ignore_ascii_case("POST"));
        let listed = listed_ops.iter().any(|(op, route)| op == o.op && route == o.route);
        match (listed, mounted) {
            (true, false) => wrong.push(format!("{} is listed and POST {} is not mounted ({status})", o.op, o.route)),
            (false, true) => wrong.push(format!("POST {} is mounted and {} is not listed", o.route, o.op)),
            _ => {}
        }
    }
    for (op, route) in &listed_ops {
        if !ciris_server::operations_catalogue::OPERATIONS.iter().any(|o| o.op == op && o.route == route) {
            wrong.push(format!("{op} ({route}) is listed and is no row of the ladder"));
        }
    }
    assert!(wrong.is_empty(), "GET /v1/operations and the mounted routes disagree:\n{}", wrong.join("\n"));

    drop(_stop);
    let panics: Vec<String> = std::fs::read_to_string(root.join("node.log"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("panicked"))
        .map(str::to_owned)
        .collect();
    assert!(panics.is_empty(), "panics: {panics:?}");
    let _ = std::fs::remove_dir_all(&root);
}
