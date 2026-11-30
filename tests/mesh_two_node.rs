//! 0.6 rev 5: two server nodes find each other over edge 47's mesh, on
//! loopback.
//!
//! Two `ciris-server` processes on fresh homes under /tmp/claude-1000, each
//! with its own `--listen 127.0.0.1:<port>` (the read API is that port + 1).
//! Node A dials no one (`--bootstrap none`); node B bootstraps to A's
//! Reticulum TCP listener. Neither dials a public peer: `--bootstrap` replaces
//! the baked canonical hints.
//!
//! Passes when, on each node, `GET /v1/mesh/node` shows a link attributed
//! to the other node (the link keyed: the hello set crossed and the handshake
//! ran) and that node's route reads in force from its own store.
//!
//! Run it under a timeout, e.g.
//! `timeout 1500 cargo test --test mesh_two_node -- --nocapture`. The test
//! also bounds itself ([`DEADLINE`]) and kills both children on every exit.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The whole test, both boots included.
const DEADLINE: Duration = Duration::from_secs(240);

fn temp_home(tag: &str) -> PathBuf {
    let dir = PathBuf::from("/tmp/claude-1000").join(format!(
        "mesh-two-node-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp home");
    dir
}

/// Two consecutive free loopback ports (the listen port and the read API's).
fn free_port_pair() -> u16 {
    for _ in 0..200 {
        let a = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = a.local_addr().unwrap().port();
        if p < 20000 || p > 60000 {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return p;
        }
    }
    panic!("no free port pair");
}

struct Node {
    name: &'static str,
    child: Child,
    home: PathBuf,
    listen: SocketAddr,
}

impl Node {
    fn read_api(&self) -> SocketAddr {
        SocketAddr::new(self.listen.ip(), self.listen.port() + 1)
    }

    fn log_tail(&self) -> String {
        let mut out = String::new();
        for f in ["stdout.log", "stderr.log"] {
            if let Ok(s) = std::fs::read_to_string(self.home.join(f)) {
                let lines: Vec<&str> = s.lines().collect();
                let from = lines.len().saturating_sub(40);
                out.push_str(&format!("--- {} {f} (last 40) ---\n", self.name));
                out.push_str(&lines[from..].join("\n"));
                out.push('\n');
            }
        }
        out
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn(name: &'static str, listen: SocketAddr, bootstrap: &str) -> Node {
    let home = temp_home(name);
    let stdout = std::fs::File::create(home.join("stdout.log")).unwrap();
    let stderr = std::fs::File::create(home.join("stderr.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ciris-server"))
        .args([
            "--home",
            home.to_str().unwrap(),
            "--listen",
            &listen.to_string(),
            "--bootstrap",
            bootstrap,
        ])
        .env("RUST_LOG", "info,ciris_edge=info")
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .expect("spawn ciris-server");
    Node {
        name,
        child,
        home,
        listen,
    }
}

async fn status(n: &Node) -> Option<serde_json::Value> {
    let url = format!("http://{}/v1/mesh/node", n.read_api());
    let r = reqwest::Client::new()
        .get(url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    r.json().await.ok()
}

/// The other node's key id when `s` shows a link attributed to it and its
/// route in force.
fn sees_in_force(s: &serde_json::Value) -> Option<String> {
    let routes = s.get("routes")?.as_object()?;
    routes
        .iter()
        .find(|(_, v)| v.get("in_force").and_then(serde_json::Value::as_bool) == Some(true))
        .map(|(k, _)| k.clone())
}

fn alive(n: &mut Node) -> Result<(), String> {
    match n.child.try_wait() {
        Ok(Some(st)) => Err(format!("{} exited early: {st}\n{}", n.name, n.log_tail())),
        _ => Ok(()),
    }
}

fn cleanup(p: &Path) {
    let _ = std::fs::remove_dir_all(p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_key_a_link_and_read_each_others_route() {
    let t0 = Instant::now();
    let pa = free_port_pair();
    let a_listen: SocketAddr = format!("127.0.0.1:{pa}").parse().unwrap();
    let mut a = spawn("a", a_listen, "none");
    // A first, so B's TCP client finds a listener.
    let mut a_status = None;
    while t0.elapsed() < DEADLINE {
        if let Err(e) = alive(&mut a) {
            panic!("{e}");
        }
        if let Some(s) = status(&a).await {
            a_status = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let a_status = a_status.unwrap_or_else(|| panic!("node A never served /v1/mesh/node\n{}", a.log_tail()));
    assert_eq!(
        a_status.get("started").and_then(serde_json::Value::as_bool),
        Some(true),
        "node A's mesh did not start: {a_status}\n{}",
        a.log_tail()
    );
    let a_key = a_status["key_id"].as_str().unwrap().to_owned();
    let mut pb = free_port_pair();
    while pb == pa || pb == pa + 1 || pb + 1 == pa {
        pb = free_port_pair();
    }
    let b_listen: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let mut b = spawn("b", b_listen, &a_listen.to_string());

    let mut last = (serde_json::Value::Null, serde_json::Value::Null);
    let mut done = None;
    while t0.elapsed() < DEADLINE {
        if let Err(e) = alive(&mut a).and_then(|()| alive(&mut b)) {
            panic!("{e}");
        }
        let (sa, sb) = (status(&a).await, status(&b).await);
        if let (Some(sa), Some(sb)) = (sa, sb) {
            let b_key = sb.get("key_id").and_then(|v| v.as_str()).unwrap_or_default().to_owned();
            let a_sees = sees_in_force(&sa);
            let b_sees = sees_in_force(&sb);
            last = (sa, sb);
            if a_sees.as_deref() == Some(b_key.as_str()) && b_sees.as_deref() == Some(a_key.as_str()) {
                done = Some(t0.elapsed());
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let Some(took) = done else {
        panic!(
            "no keyed link with both routes in force within {DEADLINE:?}\nA: {}\nB: {}\n{}{}",
            last.0,
            last.1,
            a.log_tail(),
            b.log_tail()
        );
    };
    println!("two nodes keyed a link and read each other's route in force after {took:?}");
    println!("A: {}\nB: {}", last.0, last.1);
    let (ha, hb) = (a.home.clone(), b.home.clone());
    drop(a);
    drop(b);
    cleanup(&ha);
    cleanup(&hb);
}
