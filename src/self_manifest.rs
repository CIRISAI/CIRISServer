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
//! - **Whether the files on disk match** is Verify's:
//!   `edition2::file_tree::check_file_tree(&FileManifest, root,
//!   TreeWalk::ListedDirectories)` (Verify 26). [`compare_files`] is the ONE
//!   place that touches its types: it calls it and carries its reading over
//!   unchanged ([`FileTreeReading`]); the server never compares a file
//!   itself. A cached Python file is unlisted (CC 3.1.2.1, Verify counts it
//!   apart), so an ordinary install whose files are all unchanged reads
//!   `files_match_with_caches`, never `verified`; any other unlisted file is
//!   a `mismatch`. Where Verify answers `not_checked:{reason}` the reason
//!   gets its own sentence.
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
//! no tree row held: a seat is asked for the rows about each pipeline this
//! node can name ([`crate::registry_builds::Upstream`], edge's person-rows
//! pull): the shipped [`PIPELINE_HINT`], and the signers of any held tree
//! row of `ciris-server` (so a later key works without a release where rows
//! are already held). After [`LANDING`] the store is read again. Everything
//! that arrives goes through Persist's door. "Nobody could be asked yet" is
//! `waiting`; "a seat was asked and nothing arrived" is `not_registered`.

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

/// **Whom to ask** about this project's build records: the identity of
/// `ciris-server`'s build pipeline (made 2026-12-22 by the owner's word).
///
/// A HINT, never a trust statement. It only names the key a seat is asked
/// about when this node holds no record of its build. Whether any row signed
/// by it counts is decided by the pipeline's grant and the owner's
/// acceptance, as Persist reads them; a row by this key with no grant behind
/// it does not stand, and this node shows it as not standing.
pub const PIPELINE_HINT: &str = "urn:ietf:params:oauth:ckt:sha-256:ggFCZ2gKwZiTpH2VFO2ERpHrlSZQxj8Lk9yc17M6pP4";

/// **Whom to ask, by project**: the pipelines the release knows of, each a
/// HINT and never a trust statement ([`PIPELINE_HINT`]). `ciris-agent`'s is
/// the key CIRISAgent's own release tooling signs with
/// (CIRISAgent `tools/release/register_builds.py`, `PIPELINE_KEY`: "the
/// pipeline key the grant names (December 2026 ceremony)"). Pipelines named by rows this node already holds are
/// asked about beside these ([`check`]), so a new key needs no release.
pub const PIPELINE_HINTS: [(&str, &str); 2] = [
    (PROJECT, PIPELINE_HINT),
    ("ciris-agent", "urn:ietf:params:oauth:ckt:sha-256:fE2ngZUsFNfE2bkmOwhrPZhK11qa2H7He9bqi1qm14Q"),
];

/// The hints for `project` (none for a project the table does not name).
#[must_use]
pub fn hints_for(project: &str) -> Vec<&'static str> {
    PIPELINE_HINTS.iter().filter(|(p, _)| *p == project).map(|(_, k)| *k).collect()
}

/// How long the rows a seat was asked for are given to land before the
/// store is read again (the registry's own wait, `registry_builds`).
pub const LANDING: Duration = Duration::from_secs(20);

/// How long after the start the first check waits: the start is never
/// held by it.
pub const FIRST_DELAY: Duration = Duration::from_secs(30);

/// `?refresh=true` starts at most one check in this long.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// The most failed paths shown (to the owner's session or this device).
pub const MAX_PATHS_SHOWN: usize = 20;

/// One of the six words the app shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The record stands and is approved, and Verify compared the files and
    /// found them equal.
    Verified,
    /// As `Verified`, except that Python's cache files sit beside the listed
    /// files (CC 3.1.2.1 counts them as unlisted). Not a fault.
    FilesMatchWithCaches,
    /// The record stands and is approved, and Verify found files that differ,
    /// are missing, unreadable or were added. The only bad news.
    Mismatch,
    /// No standing record of this project, version and target is held.
    NotRegistered,
    /// Nobody could be asked yet, or the record, its file list or its
    /// approval is not readable yet; the node tries again by itself.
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
            Self::FilesMatchWithCaches => "files_match_with_caches",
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
/// every other sentence says whether anything is known to be wrong, shows a
/// wait as a wait, and a withdrawn or replaced record as what it is. Words:
/// "registered by the project's build pipeline" or "on record as
/// published", never "certified" or "safe".
pub const REASONS: [(&str, &str); 23] = [
    ("self_manifest.verified", "This version's files match the published record."),
    ("self_manifest.files_match_with_caches", "Every published file is unchanged. Python has also made its own working copies on this device ({caches}). They aren't in the published record, so they weren't checked."),
    ("self_manifest.files_differ", "Some of this version's files differ from the published record. Reinstall this version from its official source."),
    ("self_manifest.cannot_compare_yet", "This version is on record as published. It can't compare its own files with that record yet."),
    ("self_manifest.install_folder_unreadable", "This version is on record as published, but this device couldn't read the folder it is installed in, so its files weren't compared. Nothing is known to be wrong."),
    ("self_manifest.files_unreadable", "This version is on record as published, but some of its files couldn't be read, so the comparison couldn't finish. Nothing else is known to be wrong."),
    ("self_manifest.record_unusable", "This version is on record as published, but that record can't be used to compare files. Nothing is known to be wrong with the files."),
    ("self_manifest.not_registered", "No published record of this version was found, so its files can't be checked. Nothing is known to be wrong."),
    ("self_manifest.nobody_asked_yet", "This device hasn't been able to ask for this version's record yet. It will try again by itself. Nothing is known to be wrong."),
    ("self_manifest.record_withdrawn", "This version's published record was withdrawn. Update to the latest version."),
    ("self_manifest.record_superseded", "The published record of this version was replaced, and the new one hasn't arrived here yet. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.row_refused", "This version's record isn't accepted, so its files can't be checked. Updating to the latest version is recommended."),
    ("self_manifest.approval_refused", "The release approval for this version isn't accepted, so its files can't be checked. Updating to the latest version is recommended."),
    ("self_manifest.row_waiting", "This version's record is still arriving. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.blob_not_held", "The list of this version's files is still arriving. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.approval_not_held", "The release approval for this version is still arriving. This device will check again by itself. Nothing is known to be wrong."),
    ("self_manifest.approval_waiting", "The release approval for this version is still being confirmed. This device will check again by itself. Nothing is known to be wrong."),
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

/// Which folders the comparison walks for files the record does not list
/// (Verify's `TreeWalk`, named here so its type stays in [`compare_files`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Walk {
    /// The root is shared with other packages (site-packages): only the
    /// top-level folders the record lists are walked. The default.
    #[default]
    ListedDirectories,
    /// The root holds this tree alone (an app folder): all of it is walked.
    WholeRoot,
}

impl Walk {
    /// `listed_directories` or `whole_root`, as Verify spells them.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        match word {
            "listed_directories" => Some(Self::ListedDirectories),
            "whole_root" => Some(Self::WholeRoot),
            _ => None,
        }
    }
}

/// The folder the registered paths are relative to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledTree {
    /// The folder holding the package folders (site-packages), or an app
    /// folder.
    pub root: PathBuf,
    /// The file the running code was loaded from (the root itself where a
    /// host named the folder).
    pub loaded_from: PathBuf,
    /// Which folders the comparison walks.
    pub walk: Walk,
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
        Some(root) if !root.as_os_str().is_empty() => Ok(InstalledTree { root: root.to_path_buf(), loaded_from: lib.to_path_buf(), walk: Walk::ListedDirectories }),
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

/// Verify's verdict on the folder: `equal`, `not_equal` or
/// `not_checked:{reason}` (Verify's reason token).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeVerdict {
    /// Every listed file matched and nothing unlisted stands, caches included.
    Equal,
    /// Something differs (the counts say what).
    NotEqual,
    /// Nothing refutes and the comparison is not complete; Verify's reason
    /// (`root_not_a_directory`, `manifest_malformed`, `unreadable`,
    /// `occupied_root_not_walked`), or the server's own where Verify was not
    /// called (`no_decoded_tree`).
    NotChecked(String),
}

/// Verify's reading, carried over field for field (its own type stays
/// inside [`compare_files`], since it may still change before release).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTreeReading {
    /// The verdict.
    pub verdict: TreeVerdict,
    /// Verify's token for it, kept for `files.reason`.
    pub token: String,
    /// Entries the record lists.
    pub listed: u64,
    /// Listed files whose length and bytes are the record's.
    pub matched: u64,
    /// Listed files of another length or other bytes.
    pub mismatched: u64,
    /// Listed files with nothing at their path.
    pub missing: u64,
    /// Listed paths that hold a link or another kind of entry.
    pub not_files: u64,
    /// Entries the record does not list, caches apart.
    pub unlisted: u64,
    /// Listed files and walked folders that could not be read.
    pub unreadable: u64,
    /// Unlisted `.pyc` files in `__pycache__` folders, counted apart.
    pub caches: u64,
    /// The paths Verify reported, by class (`mismatched`, `missing`,
    /// `not_file`, `unlisted`, `unreadable`), up to its cap per class.
    pub paths: Vec<(String, &'static str)>,
}

impl FileTreeReading {
    /// A reading with nothing compared, for `reason`.
    #[must_use]
    pub fn not_checked(reason: &str) -> Self {
        Self {
            verdict: TreeVerdict::NotChecked(reason.to_owned()),
            token: format!("not_checked:{reason}"),
            listed: 0,
            matched: 0,
            mismatched: 0,
            missing: 0,
            not_files: 0,
            unlisted: 0,
            unreadable: 0,
            caches: 0,
            paths: Vec::new(),
        }
    }

    /// The count of paths that are not unchanged listed files, caches apart.
    #[must_use]
    pub fn failed_count(&self) -> u64 {
        self.mismatched + self.missing + self.not_files + self.unlisted + self.unreadable
    }
}

/// **THE SEAM** (CIRISServer#1091): Verify's comparison of the installed
/// files under `root` (the folder holding the package folders, shared with
/// other packages) with the decoded tree `manifest`, walking only the
/// folders the tree lists ([`Walk::ListedDirectories`]), or the whole root
/// for an app folder that holds one tree alone ([`Walk::WholeRoot`]). Reads
/// files: call it on a blocking thread.
#[must_use]
pub fn compare_files(manifest: &FileManifest, root: &Path, walk: Walk) -> FileTreeReading {
    use ciris_verify_core::edition2::file_tree as vft;
    let walk = match walk {
        Walk::ListedDirectories => vft::TreeWalk::ListedDirectories,
        Walk::WholeRoot => vft::TreeWalk::WholeRoot,
    };
    let r = vft::check_file_tree(manifest, root, walk);
    let verdict = match (r.verdict, r.not_checked) {
        (vft::TreeVerdict::Equal, _) => TreeVerdict::Equal,
        (vft::TreeVerdict::NotEqual, _) => TreeVerdict::NotEqual,
        (_, Some(why)) => TreeVerdict::NotChecked(why.token().to_owned()),
        (_, None) => TreeVerdict::NotChecked("not_checked".to_owned()),
    };
    let mut paths = Vec::new();
    for (class, found) in [
        ("mismatched", &r.mismatched),
        ("missing", &r.missing),
        ("not_file", &r.not_files),
        ("unlisted", &r.unlisted),
        ("unreadable", &r.unreadable),
    ] {
        paths.extend(found.paths.iter().map(|p| (p.clone(), class)));
    }
    FileTreeReading {
        verdict,
        token: r.token(),
        listed: r.listed,
        matched: r.matched,
        mismatched: r.mismatched.count,
        missing: r.missing.count,
        not_files: r.not_files.count,
        unlisted: r.unlisted.count,
        unreadable: r.unreadable.count,
        caches: r.unlisted_cache_files,
        paths,
    }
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

/// What the node found of the build's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    /// No tree row held. `asked`: a seat was asked about a pipeline and the
    /// rows had their time to land.
    NotHeld {
        /// Whether a seat was asked.
        asked: bool,
    },
    /// A tree row held: its standing as Persist returned it, and whether its
    /// blob is held here (without it Persist reads the blob as empty, so the
    /// standing is not about this build's tree yet).
    Held(&'a Verdict, bool),
}

/// The reason for a refused record or approval: a withdrawn or replaced
/// record is shown as what it is.
///
/// A replaced record WAITS: the new one is on its way and the node looks
/// again by itself, which is what `waiting` tells the app to poll on.
fn refused(token: &str, otherwise: &'static str) -> (State, &'static str) {
    match token {
        "build_manifest_withdrawn" => (State::NotRegistered, "self_manifest.record_withdrawn"),
        "build_manifest_superseded" => (State::Waiting, "self_manifest.record_superseded"),
        _ => (State::NotRegistered, otherwise),
    }
}

/// The reason for Verify's `not_checked:{why}`: a sentence a person can use
/// for each of its reasons, `cannot_compare_yet` for any other.
fn not_checked(why: &str) -> &'static str {
    match why {
        "root_not_a_directory" => "self_manifest.install_folder_unreadable",
        "unreadable" => "self_manifest.files_unreadable",
        // The record cannot be used to check: a malformed list, or one that
        // names a loose file in a folder shared with other packages.
        "manifest_malformed" | "occupied_root_not_walked" => "self_manifest.record_unusable",
        _ => "self_manifest.cannot_compare_yet",
    }
}

/// **The one word**, from the record's standing, the approval's standing,
/// and the seam's reading. Never `verified` unless the row stands, the
/// approval stands and Verify found the files equal; never `mismatch` (nor
/// a match) against a record that does not stand.
#[must_use]
pub fn summarize(record: Record<'_>, approval: Option<&Verdict>, files: Option<&FileTreeReading>) -> (State, &'static str) {
    match record {
        Record::NotHeld { asked: false } => (State::Waiting, "self_manifest.nobody_asked_yet"),
        Record::NotHeld { asked: true } => (State::NotRegistered, "self_manifest.not_registered"),
        Record::Held(_, false) => (State::Waiting, "self_manifest.blob_not_held"),
        Record::Held(Verdict::Refused(t), true) => refused(t, "self_manifest.row_refused"),
        Record::Held(Verdict::Waiting(_), true) => (State::Waiting, "self_manifest.row_waiting"),
        Record::Held(Verdict::Stands, true) => match approval {
            None => (State::Waiting, "self_manifest.approval_not_held"),
            Some(Verdict::Refused(t)) => refused(t, "self_manifest.approval_refused"),
            Some(Verdict::Waiting(_)) => (State::Waiting, "self_manifest.approval_waiting"),
            Some(Verdict::Stands) => match files {
                None => (State::NotCheckable, "self_manifest.comparison_stopped"),
                Some(f) => match &f.verdict {
                    TreeVerdict::NotChecked(why) => (State::NotCheckable, not_checked(why)),
                    TreeVerdict::Equal => (State::Verified, "self_manifest.verified"),
                    TreeVerdict::NotEqual if f.failed_count() == 0 && f.caches > 0 => {
                        (State::FilesMatchWithCaches, "self_manifest.files_match_with_caches")
                    }
                    TreeVerdict::NotEqual => (State::Mismatch, "self_manifest.files_differ"),
                },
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
    pub files: Option<FileTreeReading>,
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

    /// The `manifest` object of `GET /v1/system/verify-status`, in the shape
    /// settled with the Client, plus `files.caches` and the two counts
    /// Verify's reading adds (`not_files`, `unreadable`). `files` is `null`
    /// until Verify was asked; `files.reason` is Verify's token.
    /// `files_failed_count` counts the paths that are not unchanged listed
    /// files, caches apart; `private` (the owner's session or this device)
    /// adds `files_failed`, at most [`MAX_PATHS_SHOWN`] of them.
    #[must_use]
    pub fn to_json(&self, private: bool) -> serde_json::Value {
        let f = self.files.as_ref();
        let files = f.map(|f| {
            json!({
                "checked": f.listed,
                "passed": f.matched,
                "failed": f.mismatched,
                "missing": f.missing,
                "unexpected": f.unlisted,
                "caches": f.caches,
                "not_files": f.not_files,
                "unreadable": f.unreadable,
                "reason": f.token,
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
            "files_failed_count": f.map_or(0, FileTreeReading::failed_count),
        });
        if private {
            let paths: Vec<&str> = f.map(|f| f.paths.iter().take(MAX_PATHS_SHOWN).map(|(p, _)| p.as_str()).collect()).unwrap_or_default();
            v["files_failed"] = json!(paths);
        }
        v
    }
}

impl Report {
    /// The `manifest` object for the host itself (`ciris_server.check_build`):
    /// as the owner's view, with every path Verify reported (up to its own
    /// cap per class) in `files_failed`, and the same paths by class in
    /// `files_failed_by_class`.
    #[must_use]
    pub fn to_json_for_host(&self) -> serde_json::Value {
        let mut v = self.to_json(true);
        if let Some(f) = &self.files {
            v["files_failed"] = json!(f.paths.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>());
            let mut by: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
            for (p, class) in &f.paths {
                let e = by.entry((*class).to_owned()).or_insert_with(|| json!([]));
                if let Some(a) = e.as_array_mut() {
                    a.push(json!(p));
                }
            }
            v["files_failed_by_class"] = serde_json::Value::Object(by);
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

/// Whom a check asks about rows it does not hold, and how long it lets
/// them land.
#[derive(Clone, Copy)]
pub struct Asking<'a> {
    /// The seats (edge's person-rows pull).
    pub upstream: &'a dyn crate::registry_builds::Upstream,
    /// Pipelines to ask about before any is known from held rows
    /// ([`PIPELINE_HINT`] in a release).
    pub hints: &'a [&'a str],
    /// How long the rows get to land ([`LANDING`]).
    pub landing: Duration,
}

/// The tree rows held for `subject`, or why they could not be read.
async fn read_trees(
    engine: &Engine,
    subject: &Subject,
) -> Result<Vec<ciris_persist::ask::file_trees::TreeEntry>, (State, &'static str, Option<String>)> {
    match engine.file_trees_of(&subject.project, &subject.version, Some(&subject.target)).await {
        Ok(l) => Ok(l),
        Err(RootError::Waiting { .. }) => Err((State::Waiting, "self_manifest.row_waiting", None)),
        Err(e) => Err((State::Waiting, "self_manifest.store_unavailable", Some(format!("read the tree rows: {e}")))),
    }
}

/// **One check** of `tree` against the record of `subject` held by
/// `engine`. Asks for what is not held (see the module docs) and shows the
/// standings Persist returns. The seam runs on a blocking thread (Verify's
/// comparison will hash a library of over 100 MB).
pub async fn check(engine: &Engine, ask: Asking<'_>, subject: &Subject, tree: Result<&InstalledTree, &NotCheckable>) -> Report {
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
    let mut list = match read_trees(engine, subject).await {
        Ok(l) => l,
        Err((s, why, detail)) => {
            r.detail = detail.or(r.detail);
            return finish(r, s, why);
        }
    };
    if pick_tree(&list).is_none() {
        // Nothing held: ask a seat about every pipeline this node can name,
        // the shipped hint first (a hint about whom to ask, never trust).
        let mut whom: Vec<String> = ask.hints.iter().map(|h| (*h).to_owned()).collect();
        for p in pipelines_of(engine, &subject.project).await {
            if !whom.contains(&p) {
                whom.push(p);
            }
        }
        for p in whom {
            match ask.upstream.rows_about(&p).await {
                Ok(()) => r.asked_about.push(p),
                Err(e) => tracing::debug!(pipeline = %p, error = %e, "self manifest: no seat could be asked"),
            }
        }
        if !r.asked_about.is_empty() {
            tokio::time::sleep(ask.landing).await;
            list = match read_trees(engine, subject).await {
                Ok(l) => l,
                Err((s, why, detail)) => {
                    r.detail = detail.or(r.detail);
                    return finish(r, s, why);
                }
            };
        }
    }
    let Some(entry) = pick_tree(&list) else {
        let (s, why) = summarize(Record::NotHeld { asked: !r.asked_about.is_empty() }, None, None);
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
        let (s, why) = summarize(Record::Held(&verdict, entry.blob_held), None, None);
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
            let (m, root, walk) = (m.clone(), tree.root.clone(), tree.walk);
            match tokio::task::spawn_blocking(move || compare_files(&m, &root, walk)).await {
                Ok(f) => Some(f),
                Err(e) => {
                    r.detail = Some(format!("the file comparison stopped: {e}"));
                    None
                }
            }
        }
        // Standing and approved with no decoded tree: nothing to compare;
        // say so rather than "stopped".
        (Some(Verdict::Stands), None) => Some(FileTreeReading::not_checked("no_decoded_tree")),
        _ => None,
    };
    let (s, why) = summarize(Record::Held(&verdict, true), approval_verdict.as_ref(), files.as_ref());
    r.files = files;
    finish(r, s, why)
}

/// **Any build's check** (CIRISServer#1091): the tree under `root` against
/// the record of `subject` held by `engine`, by the same code as the node's
/// own ([`check`]), asking a seat about the project's hints
/// ([`hints_for`]) when no record is held. For a host checking its own
/// files (the assistant's `ciris-agent` tree): `ciris_server.check_build`.
pub async fn check_build(
    engine: &Engine,
    upstream: &dyn crate::registry_builds::Upstream,
    subject: &Subject,
    root: &Path,
    walk: Walk,
    landing: Duration,
) -> Report {
    let hints = hints_for(&subject.project);
    let tree = InstalledTree { root: root.to_path_buf(), loaded_from: root.to_path_buf(), walk };
    let ask = Asking { upstream, hints: &hints, landing };
    check(engine, ask, subject, Ok(&tree)).await
}

/// When to check again after `state` (`None`: not until asked). `waiting` is
/// always tried again (the app polls on it); a seat that held no record is
/// asked again hourly; a settled answer stands until the next start or
/// `?refresh=true`.
#[must_use]
pub fn next_try(state: State, tries: u32) -> Option<Duration> {
    match state {
        State::Waiting => Some(Duration::from_secs(60u64.saturating_mul(1u64 << tries.min(5)))),
        State::NotRegistered => Some(Duration::from_secs(3600)),
        State::Verified | State::FilesMatchWithCaches | State::Mismatch | State::NotCheckable => None,
    }
}

/// The node's check: its subject, where it reads, its last report, and one
/// check at a time.
pub struct SelfCheck {
    engine: Arc<Engine>,
    upstream: Arc<dyn crate::registry_builds::Upstream>,
    hints: Vec<&'static str>,
    landing: Duration,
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
        Self::with(engine, upstream, hints_for(PROJECT), LANDING, Subject::this_build(), installed_tree())
    }

    /// A check with every part named (tests).
    #[must_use]
    pub fn with(
        engine: Arc<Engine>,
        upstream: Arc<dyn crate::registry_builds::Upstream>,
        hints: Vec<&'static str>,
        landing: Duration,
        subject: Subject,
        tree: Result<InstalledTree, NotCheckable>,
    ) -> Arc<Self> {
        let last = Mutex::new(Report::not_yet(subject.clone()));
        Arc::new(Self {
            engine,
            upstream,
            hints,
            landing,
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
        let ask = Asking { upstream: self.upstream.as_ref(), hints: &self.hints, landing: self.landing };
        let report = check(&self.engine, ask, &self.subject, self.tree.as_ref()).await;
        // NOT WIRED (CIRISServer#1091, round 5): Verify 26.3.0 passes Level 1
        // from this build's BINARY manifest row (`provenance:build_manifest:
        // {triple}`, registered by `register-builds.yml` beside the file
        // manifest) through a host call, `set_host_build`. When it exists, this
        // is where the node knows its own build: read that row's standing here
        // (`Engine::builds_of(PROJECT, VERSION, Some(triple))`, the triple
        // being `target()` without its `wheel-`), and hand it to Verify.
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
            wait = next_try(report.state, tries);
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

    fn held(v: &Verdict) -> Record<'_> {
        Record::Held(v, true)
    }

    /// A reading in the shape Verify gives: `equal` when nothing differs and
    /// no cache stands. `unlisted` leaves caches apart, as Verify counts them.
    fn reading(mismatched: u64, missing: u64, unreadable: u64, not_files: u64, unlisted: u64, caches: u64) -> FileTreeReading {
        let differs = mismatched + missing + not_files + unlisted + caches > 0;
        FileTreeReading {
            verdict: if differs { TreeVerdict::NotEqual } else { TreeVerdict::Equal },
            token: if differs { "not_equal".into() } else { "equal".into() },
            listed: 10,
            matched: 10u64.saturating_sub(mismatched + missing + unreadable + not_files),
            mismatched,
            missing,
            not_files,
            unlisted,
            unreadable,
            caches,
            paths: Vec::new(),
        }
    }

    fn not_checked() -> FileTreeReading {
        FileTreeReading::not_checked("no_comparison_in_verify")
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
    fn every_pipeline_hint_is_an_identity_reference_named_by_its_project() {
        for (_, hint) in PIPELINE_HINTS {
            let thumb = hint.strip_prefix("urn:ietf:params:oauth:ckt:sha-256:").expect("an identity reference");
            assert_eq!(thumb.len(), 43, "{hint}");
            assert!(thumb.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'), "{hint}");
        }
        assert_eq!(hints_for(PROJECT), vec![PIPELINE_HINT]);
        assert_eq!(hints_for("ciris-agent").len(), 1);
        assert!(hints_for("ciris-lens").is_empty(), "a project the table does not name has no hint");
    }

    #[test]
    fn the_walk_is_named_as_verify_names_it() {
        assert_eq!(Walk::of_word("listed_directories"), Some(Walk::ListedDirectories));
        assert_eq!(Walk::of_word("whole_root"), Some(Walk::WholeRoot));
        assert_eq!(Walk::of_word("everything"), None);
        assert_eq!(Walk::default(), Walk::ListedDirectories);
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
    fn standing_tokens_read_back_into_their_three_cases() {
        assert_eq!(Verdict::of_token("stands"), Verdict::Stands);
        assert_eq!(Verdict::of_token("refused:build_manifest_withdrawn"), Verdict::Refused("build_manifest_withdrawn".into()));
        assert_eq!(Verdict::of_token("waiting:acceptance+grant"), Verdict::Waiting("acceptance+grant".into()));
    }

    // One test per line of `summarize`.

    #[test]
    fn nobody_could_be_asked_yet_waits() {
        assert_eq!(summarize(Record::NotHeld { asked: false }, None, None), (State::Waiting, "self_manifest.nobody_asked_yet"));
    }

    #[test]
    fn a_seat_was_asked_and_held_none_is_not_registered() {
        assert_eq!(summarize(Record::NotHeld { asked: true }, None, None), (State::NotRegistered, "self_manifest.not_registered"));
    }

    #[test]
    fn a_tree_row_without_its_blob_waits_whatever_its_standing() {
        for v in [Verdict::Stands, Verdict::Refused("x".into()), Verdict::Waiting("blob".into())] {
            let f = reading(0, 0, 0, 0, 0, 0);
            assert_eq!(summarize(Record::Held(&v, false), Some(&stands()), Some(&f)), (State::Waiting, "self_manifest.blob_not_held"));
        }
    }

    #[test]
    fn a_refused_tree_row_is_not_registered() {
        let v = Verdict::Refused("build_row_stands_on_nothing".into());
        assert_eq!(summarize(held(&v), Some(&stands()), None), (State::NotRegistered, "self_manifest.row_refused"));
    }

    #[test]
    fn a_withdrawn_record_is_shown_as_withdrawn() {
        let v = Verdict::Refused("build_manifest_withdrawn".into());
        assert_eq!(summarize(held(&v), None, None), (State::NotRegistered, "self_manifest.record_withdrawn"));
        let a = v.clone();
        assert_eq!(summarize(held(&stands()), Some(&a), None), (State::NotRegistered, "self_manifest.record_withdrawn"));
    }

    #[test]
    fn a_superseded_record_is_shown_as_replaced() {
        let v = Verdict::Refused("build_manifest_superseded".into());
        assert_eq!(summarize(held(&v), None, None), (State::Waiting, "self_manifest.record_superseded"));
    }

    #[test]
    fn a_waiting_tree_row_waits() {
        let v = Verdict::Waiting("grant".into());
        assert_eq!(summarize(held(&v), Some(&stands()), None), (State::Waiting, "self_manifest.row_waiting"));
        // A node that does not hold the trust root the row's head names
        // (trust root v2 not yet held) waits on it: a wait, not a fault.
        let v = Verdict::of_token("waiting:bundle");
        assert_eq!(summarize(held(&v), None, None), (State::Waiting, "self_manifest.row_waiting"));
    }

    #[test]
    fn a_standing_tree_without_an_approval_waits() {
        assert_eq!(summarize(held(&stands()), None, None), (State::Waiting, "self_manifest.approval_not_held"));
    }

    #[test]
    fn a_refused_approval_is_not_registered() {
        let a = Verdict::Refused("x".into());
        assert_eq!(summarize(held(&stands()), Some(&a), None), (State::NotRegistered, "self_manifest.approval_refused"));
    }

    #[test]
    fn a_waiting_approval_waits() {
        let a = Verdict::Waiting("cited".into());
        assert_eq!(summarize(held(&stands()), Some(&a), None), (State::Waiting, "self_manifest.approval_waiting"));
    }

    #[test]
    fn both_standing_and_a_comparison_that_stopped_is_not_checkable() {
        assert_eq!(summarize(held(&stands()), Some(&stands()), None), (State::NotCheckable, "self_manifest.comparison_stopped"));
    }

    #[test]
    fn both_standing_and_not_checked_is_not_checkable_never_verified() {
        assert_eq!(summarize(held(&stands()), Some(&stands()), Some(&not_checked())), (State::NotCheckable, "self_manifest.cannot_compare_yet"));
    }

    #[test]
    fn each_of_verifys_not_checked_reasons_has_its_sentence() {
        for (why, id) in [
            ("root_not_a_directory", "self_manifest.install_folder_unreadable"),
            ("unreadable", "self_manifest.files_unreadable"),
            ("manifest_malformed", "self_manifest.record_unusable"),
            ("occupied_root_not_walked", "self_manifest.record_unusable"),
            ("a_reason_of_verify_27", "self_manifest.cannot_compare_yet"),
        ] {
            let f = FileTreeReading::not_checked(why);
            assert_eq!(f.token, format!("not_checked:{why}"));
            assert_eq!(summarize(held(&stands()), Some(&stands()), Some(&f)), (State::NotCheckable, id), "{why}");
        }
    }

    #[test]
    fn both_standing_and_equal_is_verified() {
        assert_eq!(summarize(held(&stands()), Some(&stands()), Some(&reading(0, 0, 0, 0, 0, 0))), (State::Verified, "self_manifest.verified"));
    }

    #[test]
    fn both_standing_and_only_caches_unlisted_is_a_match_with_caches() {
        let f = reading(0, 0, 0, 0, 0, 7);
        assert_eq!(summarize(held(&stands()), Some(&stands()), Some(&f)), (State::FilesMatchWithCaches, "self_manifest.files_match_with_caches"));
    }

    #[test]
    fn both_standing_and_anything_else_not_equal_is_a_mismatch() {
        // A changed file, a missing one, an unreadable one, a listed path that
        // is not a file, or an unlisted file that is not a cache, with or
        // without caches beside it.
        for f in [
            reading(1, 0, 0, 0, 0, 0),
            reading(0, 1, 0, 0, 0, 3),
            reading(0, 0, 1, 1, 0, 0),
            reading(0, 0, 0, 1, 0, 0),
            reading(0, 0, 0, 0, 1, 3),
            reading(0, 0, 0, 0, 1, 0),
        ] {
            assert_eq!(summarize(held(&stands()), Some(&stands()), Some(&f)), (State::Mismatch, "self_manifest.files_differ"), "{f:?}");
        }
    }

    #[test]
    fn a_match_or_a_mismatch_needs_both_rows_standing() {
        let (st, w, n) = (stands(), Verdict::Waiting("x".into()), Verdict::Refused("x".into()));
        for f in [reading(0, 0, 0, 0, 0, 0), reading(0, 0, 0, 0, 0, 2), reading(1, 0, 0, 0, 0, 0)] {
            for (rec, appr) in [(held(&w), Some(&st)), (held(&n), Some(&st)), (held(&st), None), (held(&st), Some(&w)), (held(&st), Some(&n))] {
                let (s, _) = summarize(rec, appr, Some(&f));
                assert!(!matches!(s, State::Verified | State::FilesMatchWithCaches | State::Mismatch), "{s:?}");
            }
        }
    }

    #[test]
    fn the_answer_has_the_settled_shape_and_paths_only_for_the_owner_or_this_device() {
        let mut r = Report::not_yet(Subject { project: PROJECT.into(), version: "0.7.7".into(), target: "wheel-x".into() });
        let mut f = reading(25, 0, 0, 0, 5, 4);
        f.paths = (0..30).map(|i| (format!("ciris_server/m{i}.py"), "mismatched")).collect();
        r.files = Some(f);
        r.detail = Some("loaded from /home/alice/venv/ciris_server/_native.abi3.so".into());
        let anon = r.to_json(false);
        for k in ["project", "version", "target", "state", "reason_id", "checked_at", "row_id", "standing", "approval", "files", "files_failed_count"] {
            assert!(anon.get(k).is_some(), "{k}: {anon}");
        }
        assert_eq!(anon["files"]["checked"].as_u64(), Some(10));
        assert_eq!(anon["files"]["caches"].as_u64(), Some(4));
        assert_eq!(anon["files"]["unexpected"].as_u64(), Some(5), "unlisted files, caches apart");
        assert_eq!(anon["files"]["reason"].as_str(), Some("not_equal"), "Verify's token");
        assert_eq!(anon["files_failed_count"].as_u64(), Some(30), "25 changed and 5 unlisted, caches left out");
        assert!(anon.get("files_failed").is_none(), "{anon}");
        assert!(!anon.to_string().contains("m0.py") && !anon.to_string().contains("alice"), "{anon}");
        let own = r.to_json(true);
        assert_eq!(own["files_failed"].as_array().map(Vec::len), Some(MAX_PATHS_SHOWN), "{own}");
        assert_eq!(own["files_failed"][0].as_str(), Some("ciris_server/m0.py"));
        // Not checked: Verify's token is kept, and the count is 0.
        let mut n = r.clone();
        n.files = Some(FileTreeReading::not_checked("root_not_a_directory"));
        assert_eq!(n.to_json(true)["files"]["reason"].as_str(), Some("not_checked:root_not_a_directory"));
        assert_eq!(n.to_json(false)["files_failed_count"].as_u64(), Some(0));
        // Verify never asked: `files` is null.
        n.files = None;
        assert!(n.to_json(true)["files"].is_null());
    }

    #[test]
    fn a_waiting_result_is_tried_again_and_a_settled_one_is_not() {
        assert_eq!(next_try(State::Waiting, 0), Some(Duration::from_secs(60)));
        assert_eq!(next_try(State::Waiting, 9), Some(Duration::from_secs(60 * 32)));
        assert_eq!(next_try(State::Waiting, u32::MAX), Some(Duration::from_secs(60 * 32)));
        assert_eq!(next_try(State::NotRegistered, 0), Some(Duration::from_secs(3600)));
        for s in [State::Verified, State::FilesMatchWithCaches, State::Mismatch, State::NotCheckable] {
            assert_eq!(next_try(s, 0), None);
        }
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
        for (_, sentence) in REASONS {
            for word in ["Verify", "certified", "safe", "Persist", "Kernel", "reset", "wipe", "Reset", "Wipe"] {
                assert!(!sentence.contains(word), "a person reads these: {sentence}");
            }
        }
        // One id, one sentence, everywhere: each id is paired with English
        // exactly once in this file (where the localization guard reads it).
        let src = include_str!("self_manifest.rs");
        for id in &ids {
            let pairs = src.matches(&format!("(\"{id}\", \"")).count();
            assert_eq!(pairs, 1, "{id} is given a sentence {pairs} times");
        }
        // The one placeholder is the cache count the answer carries.
        let with_caches = REASONS.iter().find(|(id, _)| *id == "self_manifest.files_match_with_caches").unwrap().1;
        assert!(with_caches.contains("{caches}"));
        assert!(REASONS.iter().filter(|(_, s)| s.contains('{')).count() == 1);
        let v = [Verdict::Stands, Verdict::Refused("build_manifest_withdrawn".into()), Verdict::Refused("r".into()), Verdict::Waiting("w".into())];
        let f = [
            None,
            Some(reading(0, 0, 0, 0, 0, 0)),
            Some(reading(0, 0, 0, 0, 0, 2)),
            Some(reading(1, 0, 0, 0, 0, 0)),
            Some(not_checked()),
            Some(FileTreeReading::not_checked("unreadable")),
            Some(FileTreeReading::not_checked("root_not_a_directory")),
            Some(FileTreeReading::not_checked("manifest_malformed")),
        ];
        for t in &v {
            for blob in [true, false] {
                for a in [None, Some(&v[0]), Some(&v[1]), Some(&v[2]), Some(&v[3])] {
                    for files in &f {
                        let (_, why) = summarize(Record::Held(t, blob), a, files.as_ref());
                        assert!(ids.contains(&why), "{why}");
                    }
                }
            }
        }
        for asked in [true, false] {
            assert!(ids.contains(&summarize(Record::NotHeld { asked }, None, None).1));
        }
        for nc in ["self_manifest.no_installed_tree", "self_manifest.phone_app", "self_manifest.standalone_binary", "self_manifest.store_unavailable", "self_manifest.not_checked_yet"] {
            assert!(ids.contains(&nc), "{nc}");
        }
    }
}
