//! 0.7.13 — **a device becomes its person's by their portable keyset alone.**
//!
//! Two `ciris-server` programs on fresh homes: a server of the person's, which
//! runs somewhere else and gets no key of theirs, and the laptop they sit at,
//! which knows the server's address and nothing more. The keyset lies in a folder
//! of its own, as on a removable medium.
//!
//! - both are claimed with the keyset (`claim --owner-key-dir`);
//! - a home whose keys are kept in software is refused, by name (a test machine
//!   has no security chip; that a store under one is taken is tried by hand);
//! - `identity add-device` makes the laptop's own key a live device of the
//!   person's, asked again it says so, and somebody else's keyset gets nowhere;
//! - the server reads it too, over the mesh;
//! - the folder of the keyset is as it was, and neither home holds the keyset.
//!
//! `cargo test --test device_by_keyset -- --nocapture`

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ciris_persist::ask::seats::{self, Reader};
use ciris_persist::prelude::Engine;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_ciris-server");

struct Node {
    child: Child,
    home: PathBuf,
    port: u16,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port_pair() -> u16 {
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        if (20000..60000).contains(&p) && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return p;
        }
    }
    panic!("no free port pair");
}

fn program() -> Command {
    let mut c = Command::new(BIN);
    // Never this machine's security chip, whoever runs the test.
    c.env("CIRIS_TPM_PLUGIN", "/nonexistent/no-tpm-in-tests.so");
    c
}

impl Node {
    fn start(root: &Path, name: &str, bootstrap: &str) -> Self {
        let home = root.join(name);
        std::fs::create_dir_all(&home).unwrap();
        let port = free_port_pair();
        let log = std::fs::File::create(root.join(format!("{name}.log"))).unwrap();
        let child = program()
            .arg("--home")
            .arg(&home)
            .args(["--listen", &format!("127.0.0.1:{port}"), "--bootstrap", bootstrap])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("spawn the node");
        Self { child, home, port }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port + 1)
    }

    async fn get(&self, path: &str) -> Option<Value> {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
        http.get(format!("{}{path}", self.url())).send().await.ok()?.error_for_status().ok()?.json().await.ok()
    }

    async fn is_up(&mut self) {
        let began = Instant::now();
        while self.get("/health").await.is_none() {
            assert!(self.child.try_wait().unwrap().is_none(), "the node at {} ended", self.home.display());
            assert!(began.elapsed() < Duration::from_secs(180), "the node at {} never answered", self.home.display());
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn is_claimed(&self, keys: &Path, scope: &str) {
        let code = self.get("/v1/federation/node-code").await.expect("the node's code");
        let status = self.get("/v1/setup/status").await.expect("the setup's state");
        let out = program()
            .args(["claim", "--owner-key-dir"])
            .arg(keys)
            .args(["--node-code", code["code"].as_str().unwrap()])
            .args(["--claim-pin-file", status["data"]["claim_pin_file"].as_str().unwrap()])
            .args(["--target-url", &self.url(), "--cohort-scope", scope])
            .output()
            .unwrap();
        assert!(out.status.success(), "claim: {}", said(&out));
    }

    fn add_device(&self, keys: &Path, more: &[&str]) -> Output {
        program()
            .args(["identity", "add-device", "--owner-key-dir"])
            .arg(keys)
            .args(["--target-url", &self.url()])
            .args(more)
            .output()
            .unwrap()
    }
}

fn said(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn answer(out: &Output) -> Value {
    assert!(out.status.success(), "{}", said(out));
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text[text.find('{').expect("an answer")..]).expect("JSON")
}

fn keyset(root: &Path, name: &str) -> PathBuf {
    let dir = root.join(name);
    let out = program().args(["identity", "create", "--alias", "k", "--portable"]).arg(&dir).output().unwrap();
    assert!(out.status.success(), "the keyset: {}", said(&out));
    dir
}

fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else if p.is_file() {
            out.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
        }
    }
    out.sort();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_portable_keyset_makes_the_laptop_a_device_of_its_persons() {
    let root = std::env::temp_dir().join(format!("ciris-device-by-keyset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let (keys, others) = (keyset(&root, "usb"), keyset(&root, "somebody-elses"));
    let before = files(&keys);

    let mut server = Node::start(&root, "server", "none");
    server.is_up().await;
    let mut laptop = Node::start(&root, "laptop", &format!("127.0.0.1:{}", server.port));
    laptop.is_up().await;

    // 1. The laptop is nobody's yet: the keyset adds nothing to it.
    let out = laptop.add_device(&keys, &["--yes", "--software-key"]);
    assert!(!out.status.success() && said(&out).contains("it has to be yours first"), "{}", said(&out));
    server.is_claimed(&keys, "federation").await;
    laptop.is_claimed(&keys, "self").await;

    // 2. Its home keeps its keys in software: no, and by name.
    let out = laptop.add_device(&keys, &["--yes"]);
    assert!(!out.status.success() && said(&out).contains("this_device.no_hardware_store"), "{}", said(&out));
    assert!(!said(&out).contains("this device: "), "no key was made: {}", said(&out));
    // Nor for somebody else's keyset, nor as a server.
    let out = laptop.add_device(&others, &["--yes", "--software-key"]);
    assert!(!out.status.success(), "{}", said(&out));
    let out = laptop.add_device(&keys, &["--yes", "--software-key", "--device-class", "server"]);
    assert!(!out.status.success() && said(&out).contains("add_device.device_class_unknown"), "{}", said(&out));
    // Without --yes it asks, and no answer is a no.
    let out = laptop.add_device(&keys, &["--software-key"]);
    assert!(!out.status.success() && said(&out).contains("nothing was added"), "{}", said(&out));

    // 3. A software key, asked for by name.
    let added = answer(&laptop.add_device(&keys, &["--yes", "--software-key"]));
    println!("step 3: {added}");
    assert_eq!((&added["state"], &added["live"]), (&json!("seated"), &json!(true)), "{added}");
    let (person, device) = (added["person"].as_str().unwrap().to_owned(), added["device"].as_str().unwrap().to_owned());
    assert_ne!(person, device, "the laptop's key is its own");
    let again = answer(&laptop.add_device(&keys, &["--yes"]));
    assert_eq!((&again["state"], &again["device"]), (&json!("already"), &json!(device)), "{again}");
    assert_eq!(again["hardware"], json!(false), "{again}");

    // 4. The person's server reads it, over the mesh.
    let began = Instant::now();
    let reader = ciris_server::identity::portable_owner_local_signer(&keys, "k").await.unwrap();
    let store = files(&server.home).into_iter().map(|(p, _)| p).find(|p| p.ends_with("ciris.db")).expect("the server's store");
    let store = Engine::with_signer_pre_genesis(Arc::new(reader), &format!("sqlite:///{}", store.display())).await.expect("its store");
    let dir = store.federation_directory();
    loop {
        let list = seats::devices_of(dir.as_ref(), &person, false, Reader::Everyone).await;
        if list.as_ref().is_ok_and(|l| l.iter().any(|d| d.key == device && d.live)) {
            println!("step 4: the server reads the laptop as a device {:?} after it was added", began.elapsed());
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(120), "the server never read the laptop as a device: {list:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // 5. The keyset is where it was, as it was, and nowhere else.
    assert_eq!(files(&keys), before, "the keyset's folder is as it was");
    let seeds: Vec<Vec<u8>> = before.iter().filter(|(p, _)| p.extension().is_some_and(|e| e == "seed")).map(|(_, b)| b.clone()).collect();
    assert_eq!(seeds.len(), 2);
    let kept = [&laptop.home, &server.home].into_iter().flat_map(|h| files(h));
    for (path, bytes) in kept.chain(["laptop.log", "server.log"].map(|l| (root.join(l), std::fs::read(root.join(l)).unwrap()))) {
        for seed in &seeds {
            let hex = hex::encode(seed).into_bytes();
            let found = bytes.windows(32).any(|w| w == seed.as_slice()) || bytes.windows(64).any(|w| w == hex.as_slice());
            assert!(!found, "{} holds the keyset", path.display());
        }
    }
    drop((laptop, server));
    let _ = std::fs::remove_dir_all(&root);
}
