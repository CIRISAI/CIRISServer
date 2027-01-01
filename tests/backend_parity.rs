//! **Backend parity is not a discipline — it must be a build failure.**
//!
//! persist enforces parity with TRAITS: every capability is a `*Service` trait
//! implemented by `SqliteBackend`, `PostgresBackend` and `MemoryBackend`, so a
//! new method is a compile error in any backend that has not implemented it.
//!
//! A consumer only loses that guarantee by reaching PAST the trait for a
//! concrete backend. `engine.sqlite_backend()` is that reach, and this crate had
//! it in 30 places. What it cost:
//!
//! - **twelve sites in `src/safety/`** — watchlists, named-entity promotion,
//!   moderation duties, age assurance and infohazard flags each returned "no
//!   directory" on a PostgreSQL node. Not degraded. Absent, and silent.
//! - **auth** — killed the process at boot on postgres (CIRISServer#397), loud
//!   only because `bootstrap_if_needed` fails the boot deliberately.
//! - **the capacity scorer** — 21 cadence ticks, 21 failures, zero `capacity:*`
//!   attestations, observed live on the postgres scout node while the node
//!   itself reported healthy.
//!
//! Every one of those was invisible to review, because `sqlite_backend()` reads
//! as a perfectly ordinary accessor at the call site. Only counting them across
//! the tree makes the pattern visible — which is what this test does.
//!
//! ## The rule
//!
//! Never reach for a concrete backend. In order of preference:
//!
//! 1. `engine.federation_directory()` → `Arc<dyn FederationDirectory>` — ~200
//!    methods, every backend, and no `Option` to unwrap.
//! 2. `Engine`'s own dispatch methods (`list_attestations`, …).
//! 3. `Engine`'s doors for hosts (`certificates`, `graph`, `blob`, ...).

use std::path::Path;

/// What names a store in code. Nothing in `src` does: persist 64 has a door of the
/// Engine for each thing that had none, and no store with SQL in it.
const NAMES: &[&str] = &["sqlite_backend()", "postgres_backend()", "BackendDispatch", "EngineMaintenance::", "rusqlite", "conn_handle()"];

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Strip line comments and doc comments — a backend named in prose is not a
/// backend reached for in code, and this file's own module doc would otherwise
/// trip the gate it defines.
fn code_only(src: &str) -> String {
    src.lines()
        .filter(|l| {
            let t = l.trim_start();
            !(t.starts_with("//") || t.starts_with("///") || t.starts_with("//!"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn nothing_reaches_for_a_concrete_backend_outside_the_door() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files);

    let mut offenders: Vec<String> = Vec::new();

    for f in &files {
        let rel = f
            .strip_prefix(&root)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(src) = std::fs::read_to_string(f) else {
            continue;
        };
        let code = code_only(&src);
        for needle in NAMES {
            let n = code.matches(needle).count();
            if n > 0 {
                offenders.push(format!("{rel}: {n}× {needle}"));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "\nA CONCRETE BACKEND IS REACHED FOR OUTSIDE THE DOOR.\n\
         \n\
         {}\n\
         \n\
         `sqlite_backend()` compiles, passes review, and returns None in \
         production on every PostgreSQL node — so the feature above it does not \
         degrade, it DISAPPEARS, silently. Twelve safety checks were exempt on \
         postgres this way, and the capacity scorer failed every cadence for as \
         long as anyone had been watching.\n\
         \n\
         Use a backend-agnostic door instead:\n\
         \n\
           1. engine.federation_directory()  -> Arc<dyn FederationDirectory>\n\
              ~200 methods, every backend, returns no Option to unwrap.\n\
           2. Engine's own dispatch methods (list_attestations, ...).\n\
           3. Engine's doors for hosts (certificates, graph, blob, has_blobs, ...).\n\
         \n\
         If none fits, ask persist for one: no file here is exempt.\n",
        offenders.join("\n")
    );
}
