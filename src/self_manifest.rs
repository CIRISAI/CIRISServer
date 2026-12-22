//! **This node's own files against its build's record** (0.7.7,
//! CIRISServer#1091).
//!
//! The owner, 2026-12-22: a pure server or client install, with no agent,
//! shows the manifest status too; "Kernel and Verify handle the validation,
//! we just show results". So this module decides nothing about a row or a
//! file. Who decides what:
//!
//! - **Whether the build's record stands** is whatever Persist returns:
//!   `ask::file_trees::file_trees_of` for the file-tree row and
//!   `approval_standing` for its approval (from Kernel 0.9.0 the Kernel
//!   decides; until Persist adopts it, Verify's walk inside Persist does).
//!   This module shows the token of what Persist returned (`stands`,
//!   `refused:{token}`, `waiting:{token+token}`) unchanged, and calls no
//!   standing function itself.
//! - **Whether the files on disk match** is Verify's. Verify has no
//!   comparison of an edition 2 `ciris-file-manifest/1` with a folder yet
//!   (planned for 25.3.0 or 26.1.0, with its own result type). Until it
//!   does, [`compare_files`] is the ONE seam and answers
//!   [`FileComparison::NotChecked`]; the server never compares a file
//!   itself. So today a build whose record stands and is approved reads
//!   `not_checkable` (`self_manifest.cannot_compare_yet`), never
//!   `verified`.
//! - **The server** finds the installed folder ([`installed_tree`]), reads
//!   the record, hands the decoded tree and the folder to the seam, and
//!   shows what came back ([`summarize`] reduces it to one word for the app).
//!
//! ## What is checked
//!
//! The project is `ciris-server`, the version this build's
//! (`CARGO_PKG_VERSION`), and the target a compile-time fact ([`target`]):
//! `wheel-{rust target triple}` for the Python wheel (the `python` feature).
//! The triple is cargo's `TARGET` for this compile (`build.rs`). The release
//! reads the same string out of the library it registers ([`TARGET_MARKER`],
//! `tools/release/register_builds.py`), so the two can never disagree. A
//! target is printable ASCII of at most 64 bytes (Verify's
//! `file_manifest::check_target`) and carries no `:`, since it is the
//! `{target}` of a dimension.
//!
//! The tree's root is the folder that CONTAINS the package folders
//! (site-packages once installed): the release lists every top folder of the
//! wheel but `*.dist-info` (pip rewrites `RECORD` and adds files there), so
//! `ciris_server/` and, on Linux, `ciris_server.libs/`.
//!
//! The standalone `ciris-server` binary is left out of 0.7.7: Verify has no
//! comparison of a running module with an edition 2 binary manifest yet
//! (`self_manifest.standalone_binary`). Phones are `not_checkable` too: the
//! stores repackage the app, and no changed bytes are ever called equal
//! (`self_manifest.phone_app`).
//!
//! ## When
//!
//! Once per start (after [`FIRST_DELAY`], never in the way of the start), and
//! when `GET /v1/system/verify-status?refresh=true` asks: one check at a
//! time, at most one started in [`REFRESH_EVERY`]. A read never waits for a
//! check: it shows the last result. A result that waits on rows is tried
//! again by the node itself ([`next_try`]); `waiting` is said only then.
//!
//! ## A row this node does not hold
//!
//! In order: (1) the node's own store; (2) a tree row held without its blob:
//! the blob is pulled by its row through edge's blob plane, as the serve
//! nodes pull (`Blobs::pull`), and judged by Persist's door on arrival; (3)
//! no tree row held: for each pipeline this node can name for the project
//! (the signers of any held tree row of `ciris-server`), a seat is asked for
//! the rows about that key ([`crate::registry_builds::Upstream`], edge's
//! person-rows pull). Everything that arrives goes through Persist's door.
//! No path asks the mesh for a build row by project and version
//! (CIRISServer#1091 names what is missing below the server).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ciris_persist::ask::root::RootError;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::edition2::build_standing::BuildStanding;
use ciris_verify_core::edition2::file_manifest::FileManifest;
use serde_json::json;

use crate::gone::persist::prelude::Engine;

/// The project every release of this server registers under.
pub const PROJECT: &str = "ciris-server";

/// This build's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The target, framed so the release can read it out of the library it
/// registers (`ciris-self-manifest-target=<target>;`). [`target`] reads it
/// from here, so the literal stays in the library.
#[cfg(feature = "python")]
pub const TARGET_MARKER: &str = concat!("ciris-self-manifest-target=wheel-", env!("CIRIS_BUILD_TARGET"), ";");
#[cfg(not(feature = "python"))]
pub const TARGET_MARKER: &str = concat!("ciris-self-manifest-target=binary-", env!("CIRIS_BUILD_TARGET"), ";");

const MARKER_PREFIX: &str = "ciris-self-manifest-target=";

/// This build's target: `wheel-{triple}` (or `binary-{triple}`, which no
/// release registers in 0.7.7).
#[must_use]
pub fn target() -> &'static str {
    // Read through `black_box` so the framed literal is kept whole in the
    // library: the release finds the target there.
    let m: &'static str = std::hint::black_box(TARGET_MARKER);
    m.strip_prefix(MARKER_PREFIX).and_then(|t| t.strip_suffix(';')).unwrap_or(m)
}

/// How long after the start the first check waits: the start is never
/// held by it.
pub const FIRST_DELAY: Duration = Duration::from_secs(30);

/// `?refresh=true` starts at most one check in this long.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// The most failed paths shown (to the owner's session or this device).
pub const MAX_PATHS_SHOWN: usize = 20;

/// One of the five words the app shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The record stands and is approved, and Verify compared the files and
    /// found them equal.
    Verified,
    /// The record stands and is approved, and Verify found files that differ,
    /// are missing or were added. The only bad news.
    Mismatch,
    /// No standing record of this project, version and target is held.
    NotRegistered,
    /// The record, its file list or its approval is not readable yet; the
    /// node tries again by itself.
    Waiting,
    /// Nothing on this install can be compared, or this version cannot
    /// compare yet (the reason says which).
    NotCheckable,
}

impl State {
    /// The wire word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Mismatch => "mismatch",
            Self::NotRegistered => "not_registered",
            Self::Waiting => "waiting",
            Self::NotCheckable => "not_checkable",
        }
    }
}

/// Every reason id the check answers, with its one English sentence (the
/// app shows it; the localization guard reads it here,
/// `tools/check_server_localization.py`). Only `files_differ` is bad news;
/// every other sentence says whether anything is known to be wrong.
pub const REASONS: [(&str, &str); 16] = [
    ("self_manifest.verified", "This version's files match its published record."),
    ("self_manifest.files_differ", "Some of this version's files differ from its published record. Reinstall this version from its official source."),
    ("self_manifest.cannot_compare_yet", "This version is on record as published. It can't compare its own files with that record yet."),
    ("self_manifest.not_registered", "This version has no published record here yet, so its files can't be checked. Nothing is known to be wrong."),
    ("self_manifest.row_refused", "This version's published record isn't accepted, so its files can't be checked. Updating to the latest version is the safest choice."),
    ("self_manifest.approval_refused", "This version's release approval isn't accepted, so its files can't be checked. Updating to the latest version is the safest choice."),
    ("self_manifest.row_waiting", "This version's published record is still arriving. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.blob_not_held", "The list of this version's files is still arriving. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.approval_not_held", "This version's release approval is still arriving. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.approval_waiting", "This version's release approval is still being confirmed. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.store_unavailable", "This device couldn't read its own records just now. It will try again by itself. Nothing is known to be wrong."),
    ("self_manifest.not_checked_yet", "This device hasn't checked its files yet. It will do so by itself shortly. Nothing is known to be wrong."),
    ("self_manifest.no_installed_tree", "This device couldn't find where it is installed, so its files can't be checked. Nothing is known to be wrong."),
    ("self_manifest.phone_app", "On phones the app store repackages the app, so its files can't be compared with the published record. Nothing is known to be wrong."),
    ("self_manifest.standalone_binary", "This kind of install can't be compared with a published record yet. Nothing is known to be wrong."),
    ("self_manifest.comparison_stopped", "This device started to compare its files and couldn't finish. Ask it to check again. Nothing is known to be wrong."),
];

/// The reason ids, in [`REASONS`] order.
#[must_use]
pub fn reason_ids() -> Vec<&'static str> {
    REASONS.iter().map(|(id, _)| *id).collect()
}

// ─── what is checked: the subject and the installed tree ─────────────────────

/// What is checked: project, version, target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// `ciris-server`.
    pub project: String,
    /// The version.
    pub version: String,
    /// `wheel-{triple}`.
    pub target: String,
}

impl Subject {
    /// This build.
    #[must_use]
    pub fn this_build() -> Self {
        Self { project: PROJECT.to_owned(), version: VERSION.to_owned(), target: target().to_owned() }
    }
}

/// The folder the registered paths are relative to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledTree {
    /// The folder holding `ciris_server/` (site-packages).
    pub root: PathBuf,
    /// The file the running code was loaded from.
    pub loaded_from: PathBuf,
}

/// Why nothing can be compared on this install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotCheckable {
    /// A reason id of [`REASONS`].
    pub reason_id: &'static str,
    /// What was found, for the node's log.
    pub detail: String,
}

/// The installed tree around the library at `lib`, a wheel's
/// `ciris_server/_native.*`. Pure: reads nothing.
///
/// # Errors
/// [`NotCheckable`] where `lib` is not inside a `ciris_server` folder.
pub fn tree_of_library(lib: &Path) -> Result<InstalledTree, NotCheckable> {
    let package = lib.parent().filter(|p| p.file_name().is_some_and(|n| n == "ciris_server"));
    match package.and_then(Path::parent) {
        Some(root) if !root.as_os_str().is_empty() => Ok(InstalledTree { root: root.to_path_buf(), loaded_from: lib.to_path_buf() }),
        _ => Err(NotCheckable {
            reason_id: "self_manifest.no_installed_tree",
            detail: format!("the library was loaded from {}, which is not inside a ciris_server folder", lib.display()),
        }),
    }
}

/// Where this running build is installed: the file Verify finds its own code
/// in (`registry::self_module_path`, by the address of a function: in a
/// wheel that is `ciris_server/_native.*`, which links Verify statically).
///
/// # Errors
/// [`NotCheckable`] on a phone, for the standalone binary, or where no
/// installed folder is found.
pub fn installed_tree() -> Result<InstalledTree, NotCheckable> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err(NotCheckable {
            reason_id: "self_manifest.phone_app",
            detail: format!("{}: the store repackages the app; no changed bytes are called equal", std::env::consts::OS),
        });
    }
    if !cfg!(feature = "python") {
        return Err(NotCheckable {
            reason_id: "self_manifest.standalone_binary",
            detail: "the standalone binary: Verify has no comparison of a running module with its record yet".into(),
        });
    }
    match ciris_verify_core::registry::self_module_path() {
        Some(lib) => tree_of_library(&std::fs::canonicalize(&lib).unwrap_or(lib)),
        None => Err(NotCheckable { reason_id: "self_manifest.no_installed_tree", detail: "the loaded library's path could not be read".into() }),
    }
}

// ─── the seam to Verify's comparison of files ────────────────────────────────

/// What a comparison of the files found, in Verify's counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesResult {
    /// Every listed file is present and equal, and nothing was added.
    pub valid: bool,
    /// Files compared.
    pub checked: usize,
    /// Equal.
    pub passed: usize,
    /// Different.
    pub failed: usize,
    /// Listed and not present.
    pub missing: usize,
    /// Present and not listed.
    pub unexpected: usize,
    /// Verify's reason, as it gave it.
    pub reason: String,
    /// The relative paths that did not pass, each with Verify's word.
    pub paths: Vec<(String, String)>,
}

/// What [`compare_files`] answers: the server passes it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileComparison {
    /// Verify compared the files.
    Compared(FilesResult),
    /// Nothing was compared, and why (a stable word).
    NotChecked {
        /// `no_comparison_in_verify` until Verify has the function.
        why: &'static str,
    },
}

/// **THE SEAM** (CIRISServer#1091): Verify's comparison of the installed
/// files under `root` (the folder holding the package folders) with the
/// decoded tree `manifest`. Verify has no such function in 25.2.0 and asked
/// that the server take no checking logic of its own (no older type, no
/// hash of its own): so nothing is compared. When Verify's function lands,
/// this body maps its result into [`FileComparison::Compared`]; nothing else
/// changes.
#[must_use]
pub fn compare_files(manifest: &FileManifest, root: &Path) -> FileComparison {
    let _ = (manifest, root);
    FileComparison::NotChecked { why: "no_comparison_in_verify" }
}

// ─── the record's words, reduced to one for the app ──────────────────────────

/// One row's standing, as Persist returned it ([`BuildStanding::token`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `stands`.
    Stands,
    /// `refused:{token}`.
    Refused(String),
    /// `waiting:{tokens}`.
    Waiting(String),
}

impl Verdict {
    /// The token, read back into its three cases.
    #[must_use]
    pub fn of_token(token: &str) -> Self {
        if token == "stands" {
            Self::Stands
        } else if let Some(r) = token.strip_prefix("refused:") {
            Self::Refused(r.to_owned())
        } else {
            Self::Waiting(token.strip_prefix("waiting:").unwrap_or(token).to_owned())
        }
    }
}

/// **The one word**, from the record's standing (and whether its blob is
/// held here: without it Persist reads the blob as empty, so the standing is
/// not about this build's tree yet), the approval's standing, and what the
/// seam answered. Never `verified` unless the row stands, the approval stands
/// and Verify compared the files and found them equal; never `mismatch`
/// against a record that does not stand.
#[must_use]
pub fn summarize(tree: Option<(&Verdict, bool)>, approval: Option<&Verdict>, files: Option<&FileComparison>) -> (State, &'static str) {
    match tree {
        None => (State::NotRegistered, "self_manifest.not_registered"),
        Some((_, false)) => (State::Waiting, "self_manifest.blob_not_held"),
        Some((Verdict::Refused(_), true)) => (State::NotRegistered, "self_manifest.row_refused"),
        Some((Verdict::Waiting(_), true)) => (State::Waiting, "self_manifest.row_waiting"),
        Some((Verdict::Stands, true)) => match approval {
            None => (State::Waiting, "self_manifest.approval_not_held"),
            Some(Verdict::Refused(_)) => (State::NotRegistered, "self_manifest.approval_refused"),
            Some(Verdict::Waiting(_)) => (State::Waiting, "self_manifest.approval_waiting"),
            Some(Verdict::Stands) => match files {
                None => (State::NotCheckable, "self_manifest.comparison_stopped"),
                Some(FileComparison::NotChecked { .. }) => (State::NotCheckable, "self_manifest.cannot_compare_yet"),
                Some(FileComparison::Compared(f)) if f.valid => (State::Verified, "self_manifest.verified"),
                Some(FileComparison::Compared(_)) => (State::Mismatch, "self_manifest.files_differ"),
            },
        },
    }
}

// ─── the check ──────────────────────────────────────────────────────────────

/// One check's result.
#[derive(Clone, Debug)]
pub struct Report {
    /// What was checked.
    pub subject: Subject,
    /// The one word.
    pub state: State,
    /// Why, as a reason id of [`REASONS`].
    pub reason_id: &'static str,
    /// When the check ended, RFC 3339; `None` before the first.
    pub checked_at: Option<String>,
    /// The tree row read (its id), where one is held.
    pub row_id: Option<String>,
    /// The token of the tree row's standing, as Persist returned it.
    pub standing: Option<String>,
    /// The token of the approval's standing, as Persist returned it.
    pub approval: Option<String>,
    /// What the seam answered; only once both rows stand.
    pub files: Option<FileComparison>,
    /// What was found about the installed tree, for the node's log.
    pub detail: Option<String>,
    /// The pipelines a seat was asked about, when no tree row was held.
    pub asked_about: Vec<String>,
}

impl Report {
    /// The report before any check has run.
    #[must_use]
    pub fn not_yet(subject: Subject) -> Self {
        Self {
            subject,
            state: State::Waiting,
            reason_id: "self_manifest.not_checked_yet",
            checked_at: None,
            row_id: None,
            standing: None,
            approval: None,
            files: None,
            detail: None,
            asked_about: Vec::new(),
        }
    }

    fn compared(&self) -> Option<&FilesResult> {
        match &self.files {
            Some(FileComparison::Compared(f)) => Some(f),
            _ => None,
        }
    }

    /// The `manifest` object of `GET /v1/system/verify-status`, in the shape
    /// settled with the Client. `files` is `null` until Verify compared
    /// anything. `private` (the owner's session or this device) adds
    /// `files_failed`, at most [`MAX_PATHS_SHOWN`] relative paths; everyone
    /// gets `files_failed_count`.
    #[must_use]
    pub fn to_json(&self, private: bool) -> serde_json::Value {
        let compared = self.compared();
        let files = compared.map(|f| {
            json!({
                "checked": f.checked,
                "passed": f.passed,
                "failed": f.failed,
                "missing": f.missing,
                "unexpected": f.unexpected,
                "reason": f.reason,
            })
        });
        let mut v = json!({
            "project": self.subject.project,
            "version": self.subject.version,
            "target": self.subject.target,
            "state": self.state.word(),
            "reason_id": self.reason_id,
            "checked_at": self.checked_at,
            "row_id": self.row_id,
            "standing": self.standing,
            "approval": self.approval,
            "files": files,
            "files_failed_count": compared.map_or(0, |f| f.paths.len()),
        });
        if private {
            let paths: Vec<&str> = compared.map(|f| f.paths.iter().take(MAX_PATHS_SHOWN).map(|(p, _)| p.as_str()).collect()).unwrap_or_default();
            v["files_failed"] = json!(paths);
        }
        v
    }
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// The tree row to read among those held for the subject: a standing one
/// first, then one whose blob is held, then the first by row id (Persist
/// lists them by row id).
fn pick_tree(list: &[ciris_persist::ask::file_trees::TreeEntry]) -> Option<&ciris_persist::ask::file_trees::TreeEntry> {
    list.iter()
        .find(|e| e.standing.stands)
        .or_else(|| list.iter().find(|e| e.blob_held))
        .or_else(|| list.first())
}

/// The approval rows held for `target` that name the tree blob `tree_hash`,
/// with Persist's standing of each; a standing one first.
async fn approval_of(engine: &Engine, target: &str, tree_hash: &[u8; 32]) -> Result<Option<(RowId, BuildStanding)>, String> {
    let dim = format!("agent_files:build:{target}:v1");
    let Some(family) = ciris_persist::federation::edition2::emit::family_of_dimension(&dim) else {
        return Ok(None);
    };
    let dir = engine.federation_directory();
    let ids = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &family).await.map_err(|e| e.to_string())?;
    let mut found: Option<(RowId, BuildStanding)> = None;
    for id in ids {
        // Only this target's approvals; the family holds every agent_files row.
        let voices = dir.edition2_voices(&id).await.unwrap_or_default();
        let is_ours = voices.first().and_then(|st| ciris_persist::ask::rows::decode_statement(st).ok()).is_some_and(|r| {
            r.payload.get_text("dimension").and_then(ciris_verify_core::cde::Value::as_text) == Some(dim.as_str())
        });
        if !is_ours {
            continue;
        }
        match engine.approval_standing(&id).await {
            Ok(a) if a.standing.manifest_hash.as_ref() == Some(tree_hash) => {
                let better = found.as_ref().is_none_or(|(_, s)| !s.stands && a.standing.stands);
                if better {
                    found = Some((a.row, a.standing));
                }
            }
            Ok(_) | Err(RootError::Waiting { .. }) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(found)
}

/// The pipelines this node can name for `project`: the signers of the tree
/// rows of that project it holds, at any version and target.
async fn pipelines_of(engine: &Engine, project: &str) -> Vec<String> {
    let Some(family) = ciris_persist::federation::edition2::emit::family_of_dimension("provenance:file_manifest:any:v1") else {
        return Vec::new();
    };
    let dir = engine.federation_directory();
    let Ok(ids) = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &family).await else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        let voices = dir.edition2_voices(&id).await.unwrap_or_default();
        let Some(row) = voices.first().and_then(|st| ciris_persist::ask::rows::decode_statement(st).ok()) else {
            continue;
        };
        let named = row
            .payload
            .get_text("tree")
            .and_then(|t| t.get_text("project"))
            .and_then(ciris_verify_core::cde::Value::as_text)
            == Some(project);
        if named && !out.contains(&row.iss) {
            out.push(row.iss.clone());
        }
    }
    out
}

/// Pull the blob of the tree row `row` through edge's blob plane, as the
/// serve nodes do (`crate::registry_blobs`); Persist's door judges what
/// arrives. Waits at most 20 s; no mesh, nothing.
async fn pull_tree_blob(row: &RowId) {
    let blobs = match crate::mesh_runtime::current() {
        Some(m) => m.handle().await.as_ref().and_then(|h| h.blobs()),
        None => None,
    };
    let Some(blobs) = blobs else { return };
    match blobs.pull(ciris_edge::store_port::RowId(row.0), None).await {
        Ok(p) => {
            let _ = tokio::time::timeout(Duration::from_secs(20), p.done()).await;
        }
        Err(e) => tracing::debug!(row = %row.hex(), error = %e, "self manifest: the tree blob's pull did not start"),
    }
}

/// **One check** of `tree` against the record of `subject` held by
/// `engine`. Pulls what is not held (see the module docs) and shows the
/// standings Persist returns. The seam runs on a blocking thread (Verify's
/// comparison will hash a library of over 100 MB).
pub async fn check(
    engine: &Engine,
    upstream: &dyn crate::registry_builds::Upstream,
    subject: &Subject,
    tree: Result<&InstalledTree, &NotCheckable>,
) -> Report {
    let mut r = Report::not_yet(subject.clone());
    let finish = |mut r: Report, state: State, reason: &'static str| {
        r.state = state;
        r.reason_id = reason;
        r.checked_at = Some(now_rfc3339());
        r
    };
    let tree = match tree {
        Ok(t) => {
            r.detail = Some(format!("loaded from {}", t.loaded_from.display()));
            t
        }
        Err(nc) => {
            r.detail = Some(nc.detail.clone());
            return finish(r, State::NotCheckable, nc.reason_id);
        }
    };
    let list = match engine.file_trees_of(&subject.project, &subject.version, Some(&subject.target)).await {
        Ok(l) => l,
        Err(RootError::Waiting { .. }) => return finish(r, State::Waiting, "self_manifest.row_waiting"),
        Err(e) => {
            r.detail = Some(format!("read the tree rows: {e}"));
            return finish(r, State::Waiting, "self_manifest.store_unavailable");
        }
    };
    let Some(entry) = pick_tree(&list) else {
        // Nothing held: ask a seat about every pipeline this node can name.
        for p in pipelines_of(engine, &subject.project).await {
            match upstream.rows_about(&p).await {
                Ok(()) => r.asked_about.push(p),
                Err(e) => tracing::debug!(pipeline = %p, error = %e, "self manifest: no seat could be asked"),
            }
        }
        let (s, why) = summarize(None, None, None);
        return finish(r, s, why);
    };
    r.row_id = Some(entry.row.hex());
    let token = entry.standing.token();
    r.standing = Some(token.clone());
    let verdict = Verdict::of_token(&token);
    if !entry.blob_held {
        pull_tree_blob(&entry.row).await;
    }
    let (Some(tree_hash), true, Verdict::Stands) = (entry.standing.manifest_hash, entry.blob_held, &verdict) else {
        let (s, why) = summarize(Some((&verdict, entry.blob_held)), None, None);
        return finish(r, s, why);
    };
    let approval = match approval_of(engine, &subject.target, &tree_hash).await {
        Ok(a) => a,
        Err(e) => {
            r.detail = Some(format!("read the approval rows: {e}"));
            return finish(r, State::Waiting, "self_manifest.store_unavailable");
        }
    };
    let approval_verdict = approval.as_ref().map(|(_, s)| {
        let t = s.token();
        r.approval = Some(t.clone());
        Verdict::of_token(&t)
    });
    let files = match (&approval_verdict, &entry.standing.file_manifest) {
        (Some(Verdict::Stands), Some(m)) => {
            let (m, root) = (m.clone(), tree.root.clone());
            match tokio::task::spawn_blocking(move || compare_files(&m, &root)).await {
                Ok(f) => Some(f),
                Err(e) => {
                    r.detail = Some(format!("the file comparison stopped: {e}"));
                    None
                }
            }
        }
        // Standing and approved with no decoded tree: the seam has nothing
        // to compare; say so rather than "stopped".
        (Some(Verdict::Stands), None) => Some(FileComparison::NotChecked { why: "no_decoded_tree" }),
        _ => None,
    };
    let (s, why) = summarize(Some((&verdict, true)), approval_verdict.as_ref(), files.as_ref());
    r.files = files;
    finish(r, s, why)
}

/// When to check again after `state` (`None`: not until asked). `waiting` is
/// always tried again (the app polls on it); no record held is looked for
/// again hourly (every minute after a seat was asked); a settled answer
/// stands until the next start or `?refresh=true`.
#[must_use]
pub fn next_try(state: State, tries: u32, asked_upstream: bool) -> Option<Duration> {
    match state {
        State::Waiting => Some(Duration::from_secs(60u64.saturating_mul(1u64 << tries.min(5)))),
        State::NotRegistered if asked_upstream => Some(Duration::from_secs(60)),
        State::NotRegistered => Some(Duration::from_secs(3600)),
        State::Verified | State::Mismatch | State::NotCheckable => None,
    }
}

/// The node's check: its subject, where it reads, its last report, and one
/// check at a time.
pub struct SelfCheck {
    engine: Arc<Engine>,
    upstream: Arc<dyn crate::registry_builds::Upstream>,
    subject: Subject,
    tree: Result<InstalledTree, NotCheckable>,
    last: Mutex<Report>,
    last_started: Mutex<Option<Instant>>,
    running: tokio::sync::Mutex<()>,
}

impl SelfCheck {
    /// This build's check on `engine`, asking the seats of the trust root
    /// for rows it lacks.
    #[must_use]
    pub fn for_this_build(engine: Arc<Engine>) -> Arc<Self> {
        let upstream = Arc::new(crate::registry_builds::SeatsUpstream::new(Arc::clone(&engine)));
        Self::with(engine, upstream, Subject::this_build(), installed_tree())
    }

    /// A check with every part named (tests).
    #[must_use]
    pub fn with(
        engine: Arc<Engine>,
        upstream: Arc<dyn crate::registry_builds::Upstream>,
        subject: Subject,
        tree: Result<InstalledTree, NotCheckable>,
    ) -> Arc<Self> {
        let last = Mutex::new(Report::not_yet(subject.clone()));
        Arc::new(Self {
            engine,
            upstream,
            subject,
            tree,
            last,
            last_started: Mutex::new(None),
            running: tokio::sync::Mutex::new(()),
        })
    }

    /// The engine the check reads.
    #[must_use]
    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    /// The last report.
    #[must_use]
    pub fn last(&self) -> Report {
        self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Run one check now and keep its report; `None` when one is running.
    pub async fn run_now(&self) -> Option<Report> {
        let _one = self.running.try_lock().ok()?;
        *self.last_started.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
        let report = check(&self.engine, self.upstream.as_ref(), &self.subject, self.tree.as_ref()).await;
        tracing::info!(
            project = %report.subject.project,
            version = %report.subject.version,
            target = %report.subject.target,
            state = report.state.word(),
            reason_id = report.reason_id,
            standing = report.standing.as_deref().unwrap_or("-"),
            approval = report.approval.as_deref().unwrap_or("-"),
            files = ?report.files,
            row_id = report.row_id.as_deref().unwrap_or("-"),
            detail = report.detail.as_deref().unwrap_or("-"),
            "self manifest: a check of this node's own files ended (CIRISServer#1091)"
        );
        *self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = report.clone();
        Some(report)
    }

    /// `?refresh=true`: start a check in the background unless one is
    /// running or one started less than [`REFRESH_EVERY`] ago. Never waits
    /// for it. `true` when one was started.
    pub fn refresh(self: &Arc<Self>) -> bool {
        let mut started = self.last_started.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if started.is_some_and(|t| t.elapsed() < REFRESH_EVERY) {
            return false;
        }
        // Claimed here, under the lock, so two reads at once start one check.
        *started = Some(Instant::now());
        drop(started);
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let _ = me.run_now().await;
        });
        true
    }
}

/// The loop: the first check after [`FIRST_DELAY`], then as [`next_try`]
/// says. Ends on `shutdown`.
pub fn spawn(check: Arc<SelfCheck>, mut shutdown: tokio::sync::watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("self_manifest", async move {
        let mut wait = Some(FIRST_DELAY);
        let mut tries: u32 = 0;
        loop {
            if *shutdown.borrow() {
                break;
            }
            let sleep = async {
                match wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = sleep => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { break; }
                    continue;
                }
            }
            let Some(report) = check.run_now().await else {
                wait = Some(Duration::from_secs(60));
                continue;
            };
            wait = next_try(report.state, tries, !report.asked_about.is_empty());
            tries = if report.state == State::Waiting { tries.saturating_add(1) } else { 0 };
        }
    })
}

/// The caller's address as the listener recorded it, where it did.
pub(crate) fn peer_of(ext: &axum::http::Extensions) -> Option<std::net::IpAddr> {
    ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|ci| ci.0.ip())
}

/// Is the caller the owner's session or this device (loopback, no proxy)?
pub(crate) async fn private_caller(engine: &Engine, headers: &axum::http::HeaderMap, peer: Option<std::net::IpAddr>) -> bool {
    crate::caller_address::is_own_device(headers, peer) || crate::owner_gate::owner_caller(engine, headers, true).await.is_ok()
}

/// Whether a raw query string asks `refresh=true`. Read by hand: the route
/// answers at once, always, and a query the extractor would refuse must not
/// turn it into a 400.
#[must_use]
pub fn asks_refresh(raw_query: Option<&str>) -> bool {
    raw_query.is_some_and(|q| q.split('&').any(|kv| kv == "refresh=true"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stands() -> Verdict {
        Verdict::Stands
    }

    fn compared(valid: bool) -> FileComparison {
        FileComparison::Compared(FilesResult { valid, ..FilesResult::default() })
    }

    fn not_checked() -> FileComparison {
        FileComparison::NotChecked { why: "no_comparison_in_verify" }
    }

    #[test]
    fn the_target_is_framed_in_the_library_and_read_back_whole() {
        let t = target();
        assert_eq!(TARGET_MARKER, format!("{MARKER_PREFIX}{t};"));
        let kind = if cfg!(feature = "python") { "wheel-" } else { "binary-" };
        assert!(t.starts_with(kind) && t.len() > kind.len(), "{t}");
        // Verify's grammar for a target: printable ASCII, 1..=64 bytes; and
        // no `:`, since it is a dimension's `{target}`.
        assert!((1..=64).contains(&t.len()), "{t}");
        // What the release's reader takes (tools/release/register_builds.py).
        assert!(t.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')), "{t}");
    }

    #[test]
    fn the_tree_of_a_wheel_is_the_folder_holding_its_package() {
        let lib = Path::new("/venv/lib/python3.12/site-packages/ciris_server/_native.abi3.so");
        let t = tree_of_library(lib).expect("a wheel's tree");
        assert_eq!(t.root, Path::new("/venv/lib/python3.12/site-packages"));
        assert_eq!(t.loaded_from, lib);
        let win = Path::new("C:/Python312/Lib/site-packages/ciris_server/_native.pyd");
        assert_eq!(tree_of_library(win).expect("a Windows wheel").root, Path::new("C:/Python312/Lib/site-packages"));
        let e = tree_of_library(Path::new("/data/app/base.apk")).expect_err("not a package folder");
        assert_eq!(e.reason_id, "self_manifest.no_installed_tree");
        assert!(tree_of_library(Path::new("_native.so")).is_err());
    }

    #[test]
    fn the_seam_compares_nothing_until_verify_can() {
        let m = FileManifest {
            project: PROJECT.into(),
            version: "0.7.7".into(),
            target: "wheel-x".into(),
            tool: "t".into(),
            files: Vec::new(),
        };
        assert_eq!(compare_files(&m, Path::new("/nowhere")), not_checked());
    }

    #[test]
    fn standing_tokens_read_back_into_their_three_cases() {
        assert_eq!(Verdict::of_token("stands"), Verdict::Stands);
        assert_eq!(Verdict::of_token("refused:build_withdrawn"), Verdict::Refused("build_withdrawn".into()));
        assert_eq!(Verdict::of_token("waiting:acceptance+grant"), Verdict::Waiting("acceptance+grant".into()));
    }

    // One test per line of `summarize`.

    #[test]
    fn no_tree_row_is_not_registered() {
        assert_eq!(summarize(None, None, None), (State::NotRegistered, "self_manifest.not_registered"));
    }

    #[test]
    fn a_tree_row_without_its_blob_waits_whatever_its_standing() {
        for v in [Verdict::Stands, Verdict::Refused("x".into()), Verdict::Waiting("blob".into())] {
            assert_eq!(summarize(Some((&v, false)), Some(&stands()), Some(&compared(true))), (State::Waiting, "self_manifest.blob_not_held"));
        }
    }

    #[test]
    fn a_refused_tree_row_is_not_registered() {
        let v = Verdict::Refused("build_withdrawn".into());
        assert_eq!(summarize(Some((&v, true)), Some(&stands()), Some(&compared(true))), (State::NotRegistered, "self_manifest.row_refused"));
    }

    #[test]
    fn a_waiting_tree_row_waits() {
        let v = Verdict::Waiting("grant".into());
        assert_eq!(summarize(Some((&v, true)), Some(&stands()), Some(&compared(true))), (State::Waiting, "self_manifest.row_waiting"));
    }

    #[test]
    fn a_standing_tree_without_an_approval_waits() {
        assert_eq!(summarize(Some((&stands(), true)), None, Some(&compared(true))), (State::Waiting, "self_manifest.approval_not_held"));
    }

    #[test]
    fn a_refused_approval_is_not_registered() {
        let a = Verdict::Refused("x".into());
        assert_eq!(summarize(Some((&stands(), true)), Some(&a), Some(&compared(true))), (State::NotRegistered, "self_manifest.approval_refused"));
    }

    #[test]
    fn a_waiting_approval_waits() {
        let a = Verdict::Waiting("cited".into());
        assert_eq!(summarize(Some((&stands(), true)), Some(&a), Some(&compared(true))), (State::Waiting, "self_manifest.approval_waiting"));
    }

    #[test]
    fn both_standing_and_a_comparison_that_stopped_is_not_checkable() {
        assert_eq!(summarize(Some((&stands(), true)), Some(&stands()), None), (State::NotCheckable, "self_manifest.comparison_stopped"));
    }

    #[test]
    fn both_standing_and_nothing_compared_is_not_checkable_never_verified() {
        assert_eq!(
            summarize(Some((&stands(), true)), Some(&stands()), Some(&not_checked())),
            (State::NotCheckable, "self_manifest.cannot_compare_yet")
        );
    }

    #[test]
    fn both_standing_and_equal_files_is_the_only_verified() {
        assert_eq!(summarize(Some((&stands(), true)), Some(&stands()), Some(&compared(true))), (State::Verified, "self_manifest.verified"));
    }

    #[test]
    fn both_standing_and_differing_files_is_a_mismatch() {
        assert_eq!(summarize(Some((&stands(), true)), Some(&stands()), Some(&compared(false))), (State::Mismatch, "self_manifest.files_differ"));
    }

    #[test]
    fn the_answer_has_the_settled_shape_and_paths_only_for_the_owner_or_this_device() {
        let mut r = Report::not_yet(Subject { project: PROJECT.into(), version: "0.7.7".into(), target: "wheel-x".into() });
        r.files = Some(FileComparison::Compared(FilesResult {
            valid: false,
            checked: 30,
            passed: 5,
            failed: 25,
            reason: "modified".into(),
            paths: (0..25).map(|i| (format!("ciris_server/m{i}.py"), "failed".into())).collect(),
            ..FilesResult::default()
        }));
        r.detail = Some("loaded from /home/alice/venv/ciris_server/_native.abi3.so".into());
        let anon = r.to_json(false);
        for k in ["project", "version", "target", "state", "reason_id", "checked_at", "row_id", "standing", "approval", "files", "files_failed_count"] {
            assert!(anon.get(k).is_some(), "{k}: {anon}");
        }
        assert_eq!(anon["files"]["checked"].as_u64(), Some(30));
        assert_eq!(anon["files"]["reason"].as_str(), Some("modified"));
        assert_eq!(anon["files_failed_count"].as_u64(), Some(25));
        assert!(anon.get("files_failed").is_none(), "{anon}");
        assert!(!anon.to_string().contains("m0.py") && !anon.to_string().contains("alice"), "{anon}");
        let own = r.to_json(true);
        assert_eq!(own["files_failed"].as_array().map(Vec::len), Some(MAX_PATHS_SHOWN), "{own}");
        assert_eq!(own["files_failed"][0].as_str(), Some("ciris_server/m0.py"));
        // Nothing compared: `files` is null and the count is 0.
        let mut n = r.clone();
        n.files = Some(not_checked());
        assert!(n.to_json(true)["files"].is_null());
        assert_eq!(n.to_json(false)["files_failed_count"].as_u64(), Some(0));
    }

    #[test]
    fn a_waiting_result_is_tried_again_and_a_settled_one_is_not() {
        assert_eq!(next_try(State::Waiting, 0, false), Some(Duration::from_secs(60)));
        assert_eq!(next_try(State::Waiting, 9, false), Some(Duration::from_secs(60 * 32)));
        assert_eq!(next_try(State::NotRegistered, 0, true), Some(Duration::from_secs(60)));
        assert_eq!(next_try(State::NotRegistered, 0, false), Some(Duration::from_secs(3600)));
        for s in [State::Verified, State::Mismatch, State::NotCheckable] {
            assert_eq!(next_try(s, 0, false), None);
        }
    }

    #[test]
    fn every_waiting_reason_is_one_the_node_tries_again_by_itself() {
        // `waiting` is said only while the node will look again: every
        // reason that summarizes to Waiting gets a next try.
        for why in ["self_manifest.blob_not_held", "self_manifest.row_waiting", "self_manifest.approval_not_held", "self_manifest.approval_waiting"] {
            assert!(reason_ids().contains(&why));
        }
        assert!(next_try(State::Waiting, u32::MAX, false).is_some());
    }

    #[test]
    fn refresh_is_read_only_from_exactly_refresh_true() {
        assert!(asks_refresh(Some("refresh=true")));
        assert!(asks_refresh(Some("x=1&refresh=true")));
        for q in [None, Some(""), Some("refresh=1"), Some("refresh=false"), Some("norefresh=true"), Some("%zz")] {
            assert!(!asks_refresh(q), "{q:?}");
        }
    }

    #[test]
    fn every_reason_id_has_one_sentence_and_every_summary_names_one() {
        let ids = reason_ids();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "a reason id twice");
        assert!(ids.iter().all(|i| i.starts_with("self_manifest.")));
        assert!(REASONS.iter().all(|(_, s)| !s.contains("Verify")), "a person reads these: no internal names");
        let v = [Verdict::Stands, Verdict::Refused("r".into()), Verdict::Waiting("w".into())];
        let f = [None, Some(compared(true)), Some(compared(false)), Some(not_checked())];
        for t in &v {
            for held in [true, false] {
                for a in [None, Some(&v[0]), Some(&v[1]), Some(&v[2])] {
                    for files in &f {
                        let (_, why) = summarize(Some((t, held)), a, files.as_ref());
                        assert!(ids.contains(&why), "{why}");
                    }
                }
            }
        }
        for nc in ["self_manifest.no_installed_tree", "self_manifest.phone_app", "self_manifest.standalone_binary", "self_manifest.store_unavailable", "self_manifest.not_checked_yet"] {
            assert!(ids.contains(&nc), "{nc}");
        }
    }
}
