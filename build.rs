//! Names the substrate this build links (0.5.247): the persist, edge and verify
//! versions and commits, read from `Cargo.lock`, so `--version` and the boot
//! log say which pair a node runs without anyone opening the wheel. A build
//! with no lock file (an sdist without one) says "unknown"; it never fails.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const CRATES: [(&str, &str); 3] = [
    ("ciris-persist", "persist"),
    ("ciris-edge", "edge"),
    ("ciris-verify-core", "verify"),
];

fn main() {
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-changed=build.rs");
    let lock = std::fs::read_to_string("Cargo.lock").unwrap_or_default();
    let mut found: Vec<(String, String, String)> = Vec::new();
    for block in lock.split("[[package]]") {
        let field = |k: &str| {
            block.lines().find_map(|l| {
                l.trim()
                    .strip_prefix(k)
                    .and_then(|r| r.trim().strip_prefix('='))
                    .map(|v| v.trim().trim_matches('"').to_owned())
            })
        };
        let (Some(name), Some(version)) = (field("name"), field("version")) else {
            continue;
        };
        let commit = field("source")
            .and_then(|s| s.rsplit_once('#').map(|(_, c)| c.chars().take(8).collect()))
            .unwrap_or_default();
        found.push((name, version, commit));
    }
    let mut line = String::new();
    for (krate, short) in CRATES {
        if !line.is_empty() {
            line.push_str(", ");
        }
        match found.iter().find(|(n, _, _)| n == krate) {
            Some((_, v, c)) if !c.is_empty() => {
                let _ = write!(line, "{short} {v} ({c})");
            }
            Some((_, v, _)) => {
                let _ = write!(line, "{short} {v}");
            }
            None => {
                let _ = write!(line, "{short} unknown");
            }
        }
    }
    println!("cargo:rustc-env=CIRIS_LINKED_SUBSTRATE={line}");
    // CIRISVerify's own version, as linked (the lock's `ciris-verify-core`):
    // `verify_version` of `GET /v1/system/verify-status` (CIRISServer#1091).
    let verify_version = found
        .iter()
        .find(|(n, _, _)| n == "ciris-verify-core")
        .map_or("unknown", |(_, v, _)| v.as_str());
    println!("cargo:rustc-env=CIRIS_VERIFY_VERSION={verify_version}");
    // The target this compile is for (cargo gives every build script
    // `TARGET`): the node's check of its own files names its build by it
    // (`crate::self_manifest::target`, CIRISServer#1091).
    println!(
        "cargo:rustc-env=CIRIS_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned())
    );
    node_routes();
}

/// 0.6 rev 21 (CIRISServer#917): every route path the node mounts itself,
/// read from `src/` the way `tests/every_route_answers.rs` reads it (a
/// `.route("<path>", ...)` literal, or a `.route(CONST, ...)` whose `const` sits
/// in the same file; `#[cfg(test)]` modules left out). `crate::brain_fold`
/// checks a folded brain's proxy prefixes against this list at startup: axum's
/// router lets a static route sit silently beside a catch-all, so a node route
/// under a brain prefix would shadow the brain without any error.
fn node_routes() {
    println!("cargo:rerun-if-changed=src");
    let mut files = Vec::new();
    rs_files(Path::new("src"), &mut files);
    files.sort();
    let mut routes = std::collections::BTreeSet::new();
    for f in files {
        let Ok(src) = std::fs::read_to_string(&f) else { continue };
        // A Windows checkout has CRLF line ends: without this the test-module
        // marker below never matches there, the tests' routes are scraped too,
        // and the brain fold is refused on Windows only (`/v1/agent/echo`,
        // `/v1/agent/ping` from `proxy.rs`'s test; CIRISAgent five-platform
        // run, 0.6.0 prerelease).
        let src = src.replace("\r\n", "\n");
        let src = match src.find("#[cfg(test)]\nmod tests") {
            Some(i) => &src[..i],
            None => &src[..],
        };
        let mut consts = std::collections::BTreeMap::new();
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
        let mut rest = src;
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
                routes.insert(p);
            }
        }
    }
    let mut out = String::from("/// Every route path `src/` mounts (generated by build.rs).\npub const NODE_ROUTES: &[&str] = &[\n");
    for r in &routes {
        let _ = writeln!(out, "    {r:?},");
    }
    out.push_str("];\n");
    let dest = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_else(|_| ".".into())).join("node_routes.rs");
    let _ = std::fs::write(dest, out);
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}
