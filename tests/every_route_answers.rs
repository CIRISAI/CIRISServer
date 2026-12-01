//! 0.6 rev 16 — **no route panics.** A fresh, unclaimed node (the
//! `ciris-server` binary, `--bootstrap none`) is asked `GET` on every route the
//! read API registers, and every one answers: below 500, or a 5xx that is a
//! documented refusal (a JSON body with a `reason_id`). A reset connection, a
//! timeout before the status line, or a bare 500 fails. The node must still be
//! serving at the end.
//!
//! The routes are read from the source: every `.route("<path>", ...)` and every
//! `.route(CONST, ...)` whose `const CONST: &str = "<path>"` sits in the same
//! file. `{param}` segments are filled with `x`.
//!
//! Every route that still answers through the backstop
//! (`crate::panic_refusal`, `server.not_in_0_6`: a 0.6 rev1 stub) is printed,
//! with the route's count, so the remaining stubs are a list, not a surprise.
//!
//! `cargo test --test every_route_answers -- --nocapture`

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read src") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Every route path the source registers, `{param}` filled.
fn routes() -> BTreeSet<String> {
    let mut files = Vec::new();
    rs_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let mut out = BTreeSet::new();
    for f in files {
        let src = std::fs::read_to_string(&f).expect("source");
        // `const NAME: &str = "/..."` in this file.
        let mut consts = BTreeMap::new();
        for line in src.lines() {
            let t = line.trim();
            let t = t.strip_prefix("pub ").unwrap_or(t);
            let t = t.strip_prefix("pub(crate) ").unwrap_or(t);
            if let Some(rest) = t.strip_prefix("const ") {
                if let Some((name, val)) = rest.split_once(": &str = \"") {
                    if let Some(v) = val.split('"').next() {
                        if v.starts_with('/') {
                            consts.insert(name.trim().to_owned(), v.to_owned());
                        }
                    }
                }
            }
        }
        let mut rest = src.as_str();
        while let Some(i) = rest.find(".route(") {
            rest = &rest[i + ".route(".len()..];
            let arg = rest.trim_start();
            let path = if let Some(lit) = arg.strip_prefix('"') {
                lit.split('"').next().map(str::to_owned)
            } else {
                let name: String = arg.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                consts.get(&name).cloned()
            };
            if let Some(p) = path.filter(|p| p.starts_with('/')) {
                let filled: Vec<String> = p
                    .split('/')
                    .map(|seg| {
                        if seg.starts_with('{') || seg.starts_with(':') || seg.starts_with('*') {
                            "x".to_owned()
                        } else {
                            seg.to_owned()
                        }
                    })
                    .collect();
                out.insert(filled.join("/"));
            }
        }
    }
    out
}

fn free_port_pair() -> u16 {
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        drop(l);
        if !(20000..60000).contains(&p) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", p)).is_ok() && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return p;
        }
    }
    panic!("no free port pair");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_route_answers_on_a_fresh_unclaimed_node() {
    let all = routes();
    assert!(all.len() > 50, "the route scan found only {} routes", all.len());

    let home = std::env::temp_dir().join(format!("ciris-every-route-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let port = free_port_pair();
    let log = std::fs::File::create(home.join("node.log")).unwrap();
    let mut node = std::process::Command::new(env!("CARGO_BIN_EXE_ciris-server"))
        .arg("--home")
        .arg(&home)
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--bootstrap")
        .arg("none")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("spawn the node");
    let base = format!("http://127.0.0.1:{}", port + 1);
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    let t0 = Instant::now();
    loop {
        if let Some(st) = node.try_wait().unwrap() {
            panic!("the node exited before serving: {st}; log {}", home.join("node.log").display());
        }
        if let Ok(r) = http.get(format!("{base}/health")).send().await {
            if r.status().is_success() {
                break;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(180), "the node never answered /health");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let mut failures = Vec::new();
    let mut backstop = Vec::new();
    let mut refusals5xx = Vec::new();
    let mut by_status: BTreeMap<u16, usize> = BTreeMap::new();
    for path in &all {
        let url = format!("{base}{path}");
        let resp = match http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                failures.push(format!("GET {path}: no answer ({e})"));
                continue;
            }
        };
        let st = resp.status().as_u16();
        *by_status.entry(st).or_default() += 1;
        if st >= 500 {
            let body = resp.text().await.unwrap_or_default();
            let reason = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("reason_id").and_then(|r| r.as_str()).map(str::to_owned));
            match reason {
                Some(r) if r == "server.not_in_0_6" => backstop.push(format!("GET {path} -> {st}: {body}")),
                Some(r) => refusals5xx.push(format!("GET {path} -> {st} {r}")),
                None => failures.push(format!("GET {path} -> {st} with no reason_id: {body}")),
            }
        }
    }
    let alive = node.try_wait().unwrap().is_none();
    let health = http.get(format!("{base}/health")).send().await.map(|r| r.status().as_u16());
    let _ = node.kill();
    let _ = node.wait();

    println!("{} routes; statuses {by_status:?}", all.len());
    println!("5xx documented refusals ({}):", refusals5xx.len());
    for r in &refusals5xx {
        println!("  {r}");
    }
    println!("answered by the backstop, server.not_in_0_6 ({}):", backstop.len());
    for r in &backstop {
        println!("  {r}");
    }
    for f in &failures {
        println!("FAIL {f}");
    }
    assert!(alive, "the node died during the sweep; log {}", home.join("node.log").display());
    assert_eq!(health.ok(), Some(200), "the node stopped serving /health");
    assert!(failures.is_empty(), "{} route(s) did not answer", failures.len());
    let _ = std::fs::remove_dir_all(&home);
}
