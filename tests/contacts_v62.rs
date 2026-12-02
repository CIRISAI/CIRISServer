//! 0.6 rev 18 — **contact add and remove by a node or user code**, over
//! persist 62's contact rows (`federation::edition2::contact`).
//!
//! The `ciris-server` binary boots a fresh home and is claimed the way a script
//! claims it. With the owner's session:
//! - `POST /v1/contacts {"code": <CIRIS-V4 node code>}` records the node's dial
//!   hint; `GET /v1/contacts` lists it (node, kind `node`, its hint count);
//! - a user code naming two nodes records both under the person's identity,
//!   and `DELETE /v1/contacts/{person}` removes both;
//! - `DELETE /v1/contacts/{node}` removes a node contact, and a second delete
//!   answers 404 `contacts.no_contact_record`;
//! - refusals by name: an empty body `contacts.malformed_body`, a broken code
//!   `contacts.malformed_code`, a bare id `contacts.unknown_fed_id`, this
//!   node's own code `contacts.self_contact`, an agent code
//!   `contacts.unresolvable`, a user code with no node
//!   `contacts.code_names_no_node`; without a session 401.
//!
//! `cargo test --test contacts_v62 -- --nocapture`

use std::net::TcpListener;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use ciris_verify_core::edition2::fedcode::{EmbeddedNode, Endpoint, FedCodeE2, Hint, Kind};
use ciris_verify_core::edition2::identity_ref;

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

fn endpoint(seed: u8, hints: usize) -> Endpoint {
    let mut t = [0u8; 64];
    for (i, b) in t.iter_mut().enumerate() {
        *b = seed.wrapping_add(u8::try_from(i).unwrap());
    }
    Endpoint {
        transport_identity: t,
        hints: (0..hints)
            .map(|i| Hint::Tcp { host: format!("10.0.0.{}", i + 1), port: 4242 })
            .collect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contacts_are_added_and_removed_by_code() {
    let root = std::env::temp_dir().join(format!("ciris-contacts-{}", std::process::id()));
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
    let nc: serde_json::Value = http.get(format!("{base}/v1/federation/node-code")).send().await.unwrap().json().await.unwrap();
    let claim_code = nc["code"].as_str().unwrap().to_owned();
    let my_node = nc["key_id"].as_str().unwrap().to_owned();
    let st: serde_json::Value = http.get(format!("{base}/v1/setup/status")).send().await.unwrap().json().await.unwrap();
    let pin_file = st["data"]["claim_pin_file"].as_str().unwrap().to_owned();
    let out = Command::new(BIN).args(["identity", "create", "--backend", "software", "--home"]).arg(&home).output().unwrap();
    assert!(out.status.success());
    let out = Command::new(BIN)
        .args(["claim", "--home"])
        .arg(&home)
        .args(["--node-code", &claim_code, "--claim-pin-file", &pin_file, "--target-url", &base])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "claim: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    let claimed: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').unwrap()..]).unwrap();
    let token = claimed["access_token"].as_str().unwrap().to_owned();

    let post = |body: serde_json::Value, auth: bool| {
        let r = http.post(format!("{base}/v1/contacts")).json(&body);
        if auth { r.bearer_auth(&token) } else { r }
    };
    let delete = |id: &str| http.delete(format!("{base}/v1/contacts/{id}")).bearer_auth(&token);
    let list = || async {
        let v: serde_json::Value = http.get(format!("{base}/v1/contacts")).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
        v["contacts"].as_array().cloned().unwrap_or_default()
    };
    assert!(list().await.is_empty(), "a fresh node holds no contact");

    // A node code: recorded, listed, removed.
    let peer_kid = [0x51u8; 32];
    let peer = identity_ref(&peer_kid);
    let node_code = FedCodeE2::node(peer_kid, endpoint(0x10, 2)).encode().unwrap();
    let (st, why, v) = reason(post(serde_json::json!({ "code": node_code }), false).send().await.unwrap()).await;
    println!("POST /v1/contacts (no session) -> {st} {why}");
    assert_eq!(st, 401, "{v}");
    let (st, why, v) = reason(post(serde_json::json!({ "code": node_code }), true).send().await.unwrap()).await;
    println!("POST /v1/contacts (node code) -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["key_id"], serde_json::json!(peer));
    assert_eq!(v["kind"], "node");
    assert_eq!(v["nodes"][0]["dial_hints"], 2);
    assert_eq!(v["freshly_added"], true, "a first add is fresh: {v}");
    let held = list().await;
    println!("GET /v1/contacts -> {held:?}");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["node"], serde_json::json!(peer));
    assert_eq!(held[0]["dial_hints"], 2);
    assert_eq!(held[0]["kind"], "node");
    // Pasting the same code again replaces the one record.
    let (st, _, v) = reason(post(serde_json::json!({ "key_id": node_code }), true).send().await.unwrap()).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["freshly_added"], false, "a repeat add is not fresh: {v}");
    assert_eq!(list().await.len(), 1, "one record per node");

    // A user code naming two nodes: both recorded under the person.
    let person_kid = [0x61u8; 32];
    let person = identity_ref(&person_kid);
    let user_code = FedCodeE2::user(
        person_kid,
        vec![
            EmbeddedNode { kid: [0x62u8; 32], endpoint: endpoint(0x20, 1) },
            EmbeddedNode { kid: [0x63u8; 32], endpoint: endpoint(0x30, 0) },
        ],
    )
    .encode()
    .unwrap();
    let (st, why, v) = reason(post(serde_json::json!({ "contact": user_code }), true).send().await.unwrap()).await;
    println!("POST /v1/contacts (user code) -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["key_id"], serde_json::json!(person));
    assert_eq!(v["kind"], "user");
    assert_eq!(v["nodes"].as_array().map(Vec::len), Some(2));
    let held = list().await;
    assert_eq!(held.len(), 3);
    assert_eq!(held.iter().filter(|c| c["identity"] == serde_json::json!(person)).count(), 2);

    // Remove the person: both of their nodes go, the node contact stays.
    let (st, why, v) = reason(delete(&person).send().await.unwrap()).await;
    println!("DELETE /v1/contacts/{{person}} -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["removed"].as_array().map(Vec::len), Some(2));
    let held = list().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["node"], serde_json::json!(peer));
    // Remove the node contact; a second remove is a named 404.
    let (st, _, v) = reason(delete(&peer).send().await.unwrap()).await;
    assert_eq!(st, 200, "{v}");
    assert!(list().await.is_empty());
    let (st, why, _) = reason(delete(&peer).send().await.unwrap()).await;
    println!("DELETE again -> {st} {why}");
    assert_eq!((st, why.as_str()), (404, "contacts.no_contact_record"));

    // Refusals by name; nothing is written on any of them.
    let mut cases = vec![
        (serde_json::json!({ "code": "" }), 400, "contacts.malformed_body"),
        (serde_json::json!({ "code": "CIRIS-V4-AAAAAAAA" }), 400, "contacts.malformed_code"),
        (serde_json::json!({ "code": my_node.clone() }), 404, "contacts.unknown_fed_id"),
        (
            serde_json::json!({ "code": FedCodeE2::identity(Kind::Agent, [0x71u8; 32]).encode().unwrap() }),
            400,
            "contacts.unresolvable",
        ),
        (
            serde_json::json!({ "code": FedCodeE2::user([0x72u8; 32], Vec::new()).encode().unwrap() }),
            400,
            "contacts.code_names_no_node",
        ),
    ];
    if let Some(mine) = ciris_verify_core::edition2::identity_ref_thumbprint(&my_node) {
        cases.push((
            serde_json::json!({ "code": FedCodeE2::node(mine, endpoint(0x40, 1)).encode().unwrap() }),
            400,
            "contacts.self_contact",
        ));
    } else {
        panic!("this node's key id {my_node} is not an identity-ref");
    }
    for (body, want_st, want) in cases {
        let (st, why, v) = reason(post(body.clone(), true).send().await.unwrap()).await;
        println!("POST {body} -> {st} {why}");
        assert_eq!((st, why.as_str()), (want_st, want), "{v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains(' ')), "a sentence beside the id: {v}");
    }
    assert!(list().await.is_empty(), "no refusal wrote a record");
    let _ = std::fs::remove_dir_all(&root);
}

/// A booted, claimed `ciris-server` binary: its read API, owner session and
/// node key id.
struct Claimed {
    _stop: Stop,
    base: String,
    token: String,
    node: String,
    owner: String,
}

async fn boot_and_claim(root: &std::path::Path, name: &str, http: &reqwest::Client) -> Claimed {
    let home = root.join(name);
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port_pair();
    let base = format!("http://127.0.0.1:{}", port + 1);
    let log = std::fs::File::create(root.join(format!("{name}.log"))).unwrap();
    let node = Command::new(BIN)
        .arg("--home")
        .arg(&home)
        .args(["--listen", &format!("127.0.0.1:{port}"), "--bootstrap", "none"])
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("spawn");
    let stop = Stop(node);
    let t0 = Instant::now();
    while http.get(format!("{base}/health")).send().await.map(|r| r.status().is_success()).ok() != Some(true) {
        assert!(t0.elapsed() < Duration::from_secs(180), "{name}: no /health");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let nc: serde_json::Value = http.get(format!("{base}/v1/federation/node-code")).send().await.unwrap().json().await.unwrap();
    let st: serde_json::Value = http.get(format!("{base}/v1/setup/status")).send().await.unwrap().json().await.unwrap();
    let pin_file = st["data"]["claim_pin_file"].as_str().unwrap().to_owned();
    let out = Command::new(BIN).args(["identity", "create", "--backend", "software", "--home"]).arg(&home).output().unwrap();
    assert!(out.status.success());
    let out = Command::new(BIN)
        .args(["claim", "--home"])
        .arg(&home)
        .args(["--node-code", nc["code"].as_str().unwrap(), "--claim-pin-file", &pin_file, "--target-url", &base])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{name} claim: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    let claimed: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').unwrap()..]).unwrap();
    let token = claimed["access_token"].as_str().unwrap().to_owned();
    let me: serde_json::Value = http.get(format!("{base}/v1/auth/me")).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    let owner = me["username"].as_str().unwrap().split_once(':').unwrap().1.to_owned();
    Claimed { _stop: stop, base, token, node: nc["key_id"].as_str().unwrap().to_owned(), owner }
}

/// CIRISServer#920: two claimed binaries. A's node serves a CIRIS-V4 node
/// code (`contact_code`, beside the V1 claim handle `code`) and, after a
/// scripted claim, a CIRIS-V4 user code (`GET /v1/self/contact-code`, 200);
/// B adds A by each with `POST /v1/contacts`. The V1 `code` is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_and_a_person_are_added_by_the_codes_their_nodes_serve() {
    use ciris_verify_core::edition2::identity_ref_thumbprint;
    let root = std::env::temp_dir().join(format!("ciris-contacts-920-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();
    let a = boot_and_claim(&root, "a", &http).await;
    let b = boot_and_claim(&root, "b", &http).await;

    // A's node code: V1 `code` (the claim pin) and V4 `contact_code`.
    let nc: serde_json::Value = http.get(format!("{}/v1/federation/node-code", a.base)).send().await.unwrap().json().await.unwrap();
    println!("A node-code: code {}…, contact_code {:?}", &nc["code"].as_str().unwrap()[..12], nc["contact_code"].as_str().map(|c| &c[..12]));
    assert!(nc["code"].as_str().unwrap().starts_with("CIRIS-V1-"), "the claim handle stays V1: {nc}");
    let node_v4 = nc["contact_code"].as_str().unwrap_or_else(|| panic!("no contact_code: {nc}")).to_owned();
    let decoded = FedCodeE2::decode(&node_v4).expect("the contact_code decodes as CIRIS-V4");
    assert_eq!(decoded.kind, Kind::Node);
    assert_eq!(Some(decoded.kid), identity_ref_thumbprint(&a.node), "the node code names A's node");
    assert!(!decoded.endpoint.as_ref().unwrap().hints.is_empty(), "a specific listen rides as a dial hint");
    assert_eq!(FedCodeE2::decode(nc["contact_qr_payload"].as_str().unwrap()).unwrap(), decoded);

    // A's person code after a scripted claim: 200, CIRIS-V4, naming A's node.
    let r = http.get(format!("{}/v1/self/contact-code", a.base)).bearer_auth(&a.token).send().await.unwrap();
    let (st, why, cc) = reason(r).await;
    println!("A GET /v1/self/contact-code -> {st} {why} included {}", cc["included_nodes"]);
    assert_eq!(st, 200, "{cc}");
    let user_v4 = cc["code"].as_str().unwrap().to_owned();
    let du = FedCodeE2::decode(&user_v4).expect("the contact code decodes as CIRIS-V4");
    assert_eq!(du.kind, Kind::User);
    assert_eq!(Some(du.kid), identity_ref_thumbprint(&a.owner), "the user code names A's person");
    assert_eq!(du.nodes.len(), 1, "it embeds A's node");
    assert_eq!(Some(du.nodes[0].kid), identity_ref_thumbprint(&a.node));
    assert_eq!(cc["format"], "fedcode-e2");

    // B adds A by each code.
    let add = |body: serde_json::Value| http.post(format!("{}/v1/contacts", b.base)).bearer_auth(&b.token).json(&body);
    let (st, why, v) = reason(add(serde_json::json!({ "code": node_v4 })).send().await.unwrap()).await;
    println!("B POST /v1/contacts {{A's node code}} -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["kind"], "node");
    let (st, why, v) = reason(add(serde_json::json!({ "code": user_v4 })).send().await.unwrap()).await;
    println!("B POST /v1/contacts {{A's user code}} -> {st} {why} {v}");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["identity"], a.owner.as_str());
    // The V1 claim handle is still not a contact code.
    let (st, why, _) = reason(add(serde_json::json!({ "code": nc["code"] })).send().await.unwrap()).await;
    assert_eq!((st, why.as_str()), (400, "contacts.code_without_pqc_commitment"));
    let listed: serde_json::Value = http.get(format!("{}/v1/contacts", b.base)).bearer_auth(&b.token).send().await.unwrap().json().await.unwrap();
    println!("B GET /v1/contacts -> {listed}");
    assert!(listed.to_string().contains(&a.node), "B lists A's node: {listed}");
    let _ = std::fs::remove_dir_all(&root);
}
