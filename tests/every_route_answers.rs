//! 0.6 rev 16/17 — **no route reaches a stub.**
//!
//! The `ciris-server` binary (`--bootstrap none`) is asked every method of
//! every route the read API registers, twice:
//! - `every_registered_route_answers_on_a_fresh_unclaimed_node`: a fresh,
//!   unclaimed home, no session;
//! - `every_registered_route_answers_on_a_claimed_node` (rev 17): the node is
//!   claimed the way a script claims it (`identity create --backend software`
//!   in the node's home, then `claim`), and every call carries the owner's
//!   session.
//!
//! Every method a `.route(...)` names is called: `GET` plain; `POST`, `PUT`,
//! `PATCH` and `DELETE` with a JSON body. The body starts as `{}` and is grown
//! from the node's own deserialize refusals (`missing field `x``, `invalid
//! type: ..., expected ...`, `unknown variant ..., expected one of ...`), up to
//! a bound, so a write reaches its handler rather than stopping at its
//! extractor. A query string is grown the same way.
//!
//! Every call must answer: below 500, or a 5xx that is a documented refusal (a
//! JSON body with a `reason_id`). A reset connection, a timeout before the
//! status line, or a bare 5xx fails. A call answered by the backstop
//! (`crate::panic_refusal`, `server.not_in_0_6`: it reached a `todo!`) fails:
//! rev 17's target is zero reachable stubs. A call that stops the node
//! (`/v1/system/local-shutdown`) or ends the session (`/v1/auth/logout`,
//! `/v1/auth/device/revoke`) is noted, the node is started again or the owner
//! logs in again (`ciris-server login`), and the sweep goes on.
//!
//! The routes are read from the source: every `.route("<path>", ...)` and
//! every `.route(CONST, ...)` whose `const CONST: &str = "<path>"` sits in the
//! same file. `{param}` segments are filled with `x`.
//!
//! `cargo test --test every_route_answers -- --nocapture --test-threads=1`

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ciris-server");
const WRITES: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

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

/// The text of a call's argument list, from just after its `(` to the
/// matching `)`.
fn balanced(s: &str) -> &str {
    let mut depth = 1usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &s[..i];
                }
            }
            _ => {}
        }
    }
    s
}

/// Every route path the source registers, `{param}` filled, with the methods
/// its `.route(...)` names.
fn routes() -> BTreeMap<String, BTreeSet<&'static str>> {
    let mut files = Vec::new();
    rs_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let mut out: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    for f in files {
        let src = std::fs::read_to_string(&f).expect("source");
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
            let args = balanced(rest);
            let arg = args.trim_start();
            let path = if let Some(lit) = arg.strip_prefix('"') {
                lit.split('"').next().map(str::to_owned)
            } else {
                let name: String = arg.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                consts.get(&name).cloned()
            };
            let Some(p) = path.filter(|p| p.starts_with('/')) else { continue };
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
            let mut methods = BTreeSet::new();
            for (m, tok) in [("GET", "get"), ("POST", "post"), ("PUT", "put"), ("PATCH", "patch"), ("DELETE", "delete")] {
                let hit = args.match_indices(tok).any(|(j, _)| {
                    let before = args[..j].chars().last();
                    let after = args[j + tok.len()..].trim_start().chars().next();
                    matches!(before, Some('.') | Some(':') | Some(' ') | Some('\n') | Some('(') | Some(','))
                        && after == Some('(')
                });
                if hit {
                    methods.insert(m);
                }
            }
            if methods.is_empty() {
                methods.insert("GET");
            }
            out.entry(filled.join("/")).or_default().extend(methods);
        }
    }
    out
}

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

struct Node {
    home: PathBuf,
    port: u16,
    child: Child,
    boots: usize,
}

impl Node {
    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port + 1)
    }

    fn start(home: &Path, port: u16, boots: usize) -> Child {
        let log = std::fs::File::create(home.parent().unwrap().join(format!("{}-boot{boots}.log", home.file_name().unwrap().to_string_lossy()))).unwrap();
        Command::new(BIN)
            .arg("--home")
            .arg(home)
            .arg("--listen")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--bootstrap")
            .arg("none")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("spawn the node")
    }

    async fn boot(home: PathBuf, http: &reqwest::Client) -> Self {
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let port = free_port_pair();
        let child = Self::start(&home, port, 1);
        let mut n = Node { home, port, child, boots: 1 };
        n.wait_health(http).await;
        n
    }

    async fn wait_health(&mut self, http: &reqwest::Client) {
        let t0 = Instant::now();
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                panic!("the node exited before serving: {st}; home {}", self.home.display());
            }
            if let Ok(r) = http.get(format!("{}/health", self.base())).send().await {
                if r.status().is_success() {
                    return;
                }
            }
            assert!(t0.elapsed() < Duration::from_secs(180), "the node never answered /health");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// The node stopped (a shutdown route, or a crash): start it again.
    async fn restart(&mut self, http: &reqwest::Client) {
        let _ = self.child.wait();
        self.boots += 1;
        self.child = Self::start(&self.home, self.port, self.boots);
        self.wait_health(http).await;
    }

    fn stop(&mut self) {
        let _ = Command::new("kill").arg("-TERM").arg(self.child.id().to_string()).status();
        let t0 = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            if t0.elapsed() > Duration::from_secs(60) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn panics(&self) -> Vec<String> {
        let dir = self.home.parent().unwrap();
        let stem = self.home.file_name().unwrap().to_string_lossy().to_string();
        (1..=self.boots)
            .flat_map(|b| {
                std::fs::read_to_string(dir.join(format!("{stem}-boot{b}.log")))
                    .unwrap_or_default()
                    .lines()
                    .filter(|l| l.contains("panicked"))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

/// The value a deserialize refusal asks for, if it names one.
fn value_for(expected: &str) -> serde_json::Value {
    let e = expected.to_ascii_lowercase();
    if e.contains("bool") {
        serde_json::json!(true)
    } else if e.contains("u8") || e.contains("u16") || e.contains("u32") || e.contains("u64") || e.contains("usize") || e.contains("integer") || e.contains("i64") || e.contains("i32") || e.contains("f64") || e.contains("number") {
        serde_json::json!(1)
    } else if e.contains("sequence") || e.contains("array") || e.contains("vec") || e.contains("tuple") {
        serde_json::json!([])
    } else if e.contains("map") || e.contains("struct") || e.contains("object") {
        serde_json::json!({})
    } else {
        serde_json::json!("x")
    }
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let i = s.find(open)? + open.len();
    let j = s[i..].find(close)?;
    Some(&s[i..i + j])
}

/// Grow `body` (or `query`) from one deserialize refusal. `false` when the
/// refusal names nothing more to supply.
fn grow(text: &str, body: &mut serde_json::Map<String, serde_json::Value>, last: &mut Option<String>) -> bool {
    if let Some(f) = between(text, "missing field `", "`") {
        let f = f.to_owned();
        if body.contains_key(&f) {
            return false;
        }
        body.insert(f.clone(), serde_json::json!("x"));
        *last = Some(f);
        return true;
    }
    if text.contains("unknown variant") {
        if let (Some(f), Some(v)) = (last.clone(), between(text, "expected one of `", "`").or_else(|| between(text, "expected `", "`"))) {
            if body.get(&f) != Some(&serde_json::json!(v)) {
                body.insert(f, serde_json::json!(v));
                return true;
            }
        }
        return false;
    }
    if let Some(exp) = text.find("invalid type:").and_then(|i| text[i..].find("expected ").map(|j| &text[i + j + "expected ".len()..])) {
        if let Some(f) = last.clone() {
            let v = value_for(exp.split(" at line").next().unwrap_or(exp));
            if body.get(&f) != Some(&v) {
                body.insert(f, v);
                return true;
            }
        }
    }
    false
}

#[derive(Default)]
struct Sweep {
    calls: usize,
    by_status: BTreeMap<u16, usize>,
    failures: Vec<String>,
    backstop: Vec<String>,
    refusals5xx: Vec<String>,
    stopped_node: Vec<String>,
    ended_session: Vec<String>,
}

/// One call, its body (or query) grown from the node's refusals.
async fn call(http: &reqwest::Client, base: &str, method: &str, path: &str, bearer: Option<&str>) -> Result<(u16, String), String> {
    let mut body = serde_json::Map::new();
    let mut query = serde_json::Map::new();
    let mut last_body = None;
    let mut last_query = None;
    let mut out = None;
    for _ in 0..16 {
        let mut url = format!("{base}{path}");
        if !query.is_empty() {
            let q: Vec<String> = query
                .iter()
                .map(|(k, v)| format!("{k}={}", v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string())))
                .collect();
            url = format!("{url}?{}", q.join("&"));
        }
        let mut req = http.request(method.parse().unwrap(), &url);
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        if method != "GET" {
            req = req.json(&serde_json::Value::Object(body.clone()));
        }
        let resp = req.send().await.map_err(|e| format!("no answer ({e})"))?;
        let st = resp.status().as_u16();
        if (200..300).contains(&st) {
            return Ok((st, String::new()));
        }
        let text = resp.text().await.unwrap_or_default();
        let grew = if (400..500).contains(&st) {
            if text.contains("query string") {
                grow(&text, &mut query, &mut last_query)
            } else if text.contains("JSON body") || text.contains("missing field") || text.contains("invalid type") || text.contains("unknown variant") {
                grow(&text, &mut body, &mut last_body)
            } else {
                false
            }
        } else {
            false
        };
        out = Some((st, text));
        if !grew {
            break;
        }
    }
    Ok(out.unwrap())
}

async fn sweep(node: &mut Node, http: &reqwest::Client, mut bearer: Option<String>, relogin: Option<&dyn Fn() -> Result<String, String>>) -> Sweep {
    let all = routes();
    let mut s = Sweep::default();
    // The calls that end a session or stop the node go last.
    let late = |p: &str| p.contains("local-shutdown") || p.ends_with("/auth/logout") || p.ends_with("/auth/sessions/end-all") || p.contains("/auth/device/revoke");
    let mut order: Vec<(String, &'static str)> = Vec::new();
    for pass in [false, true] {
        for (path, methods) in &all {
            if late(path) != pass {
                continue;
            }
            for m in methods {
                order.push((path.clone(), m));
            }
        }
    }
    for (path, m) in order {
        let base = node.base();
        s.calls += 1;
        match call(http, &base, m, &path, bearer.as_deref()).await {
            Err(e) => {
                if node.child.try_wait().unwrap().is_some() {
                    s.stopped_node.push(format!("{m} {path}"));
                    node.restart(http).await;
                } else {
                    s.failures.push(format!("{m} {path}: {e}"));
                }
                continue;
            }
            Ok((st, text)) => {
                *s.by_status.entry(st).or_default() += 1;
                if st >= 500 {
                    let reason = serde_json::from_str::<serde_json::Value>(&text)
                        .ok()
                        .and_then(|v| v.get("reason_id").and_then(|r| r.as_str()).map(str::to_owned));
                    match reason {
                        Some(r) if r == "server.not_in_0_6" => s.backstop.push(format!("{m} {path} -> {st}: {text}")),
                        Some(r) => s.refusals5xx.push(format!("{m} {path} -> {st} {r}")),
                        None => s.failures.push(format!("{m} {path} -> {st} with no reason_id: {text}")),
                    }
                }
            }
        }
        // Did the call stop the node, or end the owner's session?
        tokio::time::sleep(Duration::from_millis(20)).await;
        if node.child.try_wait().unwrap().is_some() {
            s.stopped_node.push(format!("{m} {path}"));
            node.restart(http).await;
        } else if http.get(format!("{}/health", node.base())).send().await.map(|r| r.status().as_u16()).ok() != Some(200) {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if node.child.try_wait().unwrap().is_some() {
                s.stopped_node.push(format!("{m} {path}"));
                node.restart(http).await;
            }
        }
        if let (Some(b), Some(login)) = (bearer.as_deref(), relogin) {
            let me = http.get(format!("{}/v1/auth/me", node.base())).bearer_auth(b).send().await.map(|r| r.status().as_u16());
            if me.ok() == Some(401) {
                s.ended_session.push(format!("{m} {path}"));
                match login() {
                    Ok(t) => bearer = Some(t),
                    Err(e) => {
                        s.failures.push(format!("after {m} {path} the owner cannot log in again: {e}"));
                        bearer = None;
                    }
                }
            }
        }
    }
    s
}

fn report(name: &str, s: &Sweep, routes: usize) {
    println!("[{name}] {routes} routes, {} calls; statuses {:?}", s.calls, s.by_status);
    println!("[{name}] 5xx documented refusals ({}):", s.refusals5xx.len());
    for r in &s.refusals5xx {
        println!("  {r}");
    }
    println!("[{name}] stopped the node: {:?}; ended the session: {:?}", s.stopped_node, s.ended_session);
    println!("[{name}] answered by the backstop, server.not_in_0_6 ({}):", s.backstop.len());
    for r in &s.backstop {
        println!("  {r}");
    }
    for f in &s.failures {
        println!("[{name}] FAIL {f}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_route_answers_on_a_fresh_unclaimed_node() {
    let n_routes = routes().len();
    assert!(n_routes > 50, "the route scan found only {n_routes} routes");
    let root = std::env::temp_dir().join(format!("ciris-every-route-fresh-{}", std::process::id()));
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let mut node = Node::boot(root.join("node"), &http).await;
    let s = sweep(&mut node, &http, None, None).await;
    let health = http.get(format!("{}/health", node.base())).send().await.map(|r| r.status().as_u16());
    node.stop();
    report("fresh", &s, n_routes);
    let panics = node.panics();
    assert_eq!(health.ok(), Some(200), "the node stopped serving /health");
    assert!(s.failures.is_empty(), "{} call(s) did not answer", s.failures.len());
    assert!(s.backstop.is_empty(), "{} call(s) reached a stub", s.backstop.len());
    assert!(panics.is_empty(), "panics logged: {panics:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_route_answers_on_a_claimed_node() {
    let n_routes = routes().len();
    let root = std::env::temp_dir().join(format!("ciris-every-route-claimed-{}", std::process::id()));
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let mut node = Node::boot(root.join("node"), &http).await;
    let base = node.base();
    let home = node.home.clone();
    let code: serde_json::Value = http.get(format!("{base}/v1/federation/node-code")).send().await.unwrap().json().await.unwrap();
    let code = code["code"].as_str().expect("node code").to_owned();
    let status: serde_json::Value = http.get(format!("{base}/v1/setup/status")).send().await.unwrap().json().await.unwrap();
    let pin_file = status["data"]["claim_pin_file"].as_str().expect("claim_pin_file").to_owned();
    let out = Command::new(BIN).args(["identity", "create", "--backend", "software", "--home"]).arg(&home).output().unwrap();
    assert!(out.status.success(), "identity create: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(BIN)
        .args(["claim", "--backend", "software", "--home"])
        .arg(&home)
        .args(["--node-code", &code, "--claim-pin-file", &pin_file, "--target-url", &base])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success() && stdout.contains("claim accepted"), "claim: {stdout} {}", String::from_utf8_lossy(&out.stderr));
    let claimed: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').expect("claim JSON")..]).expect("claim JSON");
    let token = claimed["access_token"].as_str().expect("the claim's session").to_owned();
    let login = {
        let home = home.clone();
        let base = base.clone();
        move || {
            let out = Command::new(BIN).args(["login", "--home"]).arg(&home).args(["--target-url", &base]).output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(err.lines().filter(|l| l.contains("Error")).collect::<Vec<_>>().join(" "));
            }
            let v: serde_json::Value = serde_json::from_str(&stdout[stdout.find('{').ok_or("no login JSON")?..]).map_err(|e| e.to_string())?;
            v["access_token"].as_str().map(str::to_owned).ok_or_else(|| "no access_token".to_owned())
        }
    };
    let s = sweep(&mut node, &http, Some(token), Some(&login)).await;
    // The owner still logs in with the key the home was claimed with, and
    // `login` with no `--backend` finds the home's software backend.
    let last_login = login();
    let health = http.get(format!("{}/health", node.base())).send().await.map(|r| r.status().as_u16());
    node.stop();
    report("claimed", &s, n_routes);
    println!("[claimed] owner login after the sweep: {:?}", last_login.as_ref().map(|_| "ok"));
    assert!(last_login.is_ok(), "the owner cannot log in after the sweep: {last_login:?}");
    let panics = node.panics();
    assert_eq!(health.ok(), Some(200), "the node stopped serving /health");
    assert!(s.failures.is_empty(), "{} call(s) did not answer", s.failures.len());
    assert!(s.backstop.is_empty(), "{} call(s) reached a stub", s.backstop.len());
    assert!(panics.is_empty(), "panics logged: {panics:?}");
    let _ = std::fs::remove_dir_all(&root);
}
