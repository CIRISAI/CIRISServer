//! The registry's old read paths, answered from edition-2 rows (0.7.0).
//!
//! Server 0.7.0 nodes take over the registry hostnames (Eric 2026-12-14).
//! Field CIRISVerify (20.x to 24) still asks the old paths, so a node answers
//! them in the old JSON shapes (Verify `registry.rs` / `function_integrity.rs`
//! at v23.16.1), read from the edition-2 rows the current releases register:
//! `ciris-binary-manifest/1` build rows and `ciris-file-manifest/1` trees.
//! Fresh start: no old registry row is imported (Eric 2026-12-14), so a
//! version that was never registered on the new mesh answers 404.
//!
//! | path | answer |
//! |---|---|
//! | `GET /v1/builds/{version}?project=` | `BuildRecord` from the standing file tree |
//! | `GET /v1/builds/hash/{hash}` | the same, found by the tree blob's digest |
//! | `GET /v1/verify/binary-manifest/{version}?project=` | `{version, binaries{target: "sha256:<hex>"}, generated_at}` |
//! | `GET /v1/verify/function-manifest/{version}/{target}?project=` | `FunctionManifest` |
//! | `GET /v1/verify/function-manifests/{version}?project=` | `{version, targets}` |
//! | `GET /v1/verify/key/{fingerprint}` | `KeyVerificationResponse` (200 `found: false` when not held) |
//! | `GET /v1/revocation/{id}` | `{license_id, revoked: false, …}`: none held on this mesh |
//!
//! Only rows that STAND are answered (Verify's verdict, read by persist), and
//! only when this node holds the blob. A missing build is 404, never an empty
//! 200: Verify reads a 200 that does not decode as a schema fault.
//! `binary_hash` is Verify's `canonical_binary_hash`, which its runtime
//! self-hash computes with the same function, so the old `"sha256:"` form
//! carries it as is.
//!
//! ## A version is shown whole, or not at all
//!
//! `binary-manifest/{version}` answers ONE map of every target, and a
//! pipeline registers a version one target at a time. A client on a platform
//! whose build has not landed yet would get a 200 without its own entry:
//! Verify reads that as `binary_valid: false` and overwrites the good copy it
//! had cached, and the agent reads `binary_ok` going from true to false as
//! tampering and stops itself at its next check. A 404 is harmless: Verify
//! keeps its cached copy. So the three build paths (`binary-manifest`,
//! `function-manifest`, `function-manifests`) answer a `(project, version)`
//! only when two things hold, checked in this order; otherwise 404 for the
//! WHOLE version, as for one never registered.
//!
//! **1. Completeness.** Every target a granted pipeline has named for the
//! version is settled.
//! - A held build row NAMES its target when it is validly signed by a
//!   pipeline whose grant confers the scope for the project, whatever else
//!   keeps the row from standing (no blob yet, superseded, withdrawn, judged
//!   as equivocating with another row of its slot). Read off the entries of
//!   persist's `builds_of`, by Verify's `BuildStanding`:
//!   `manifest_row_verdict == "valid"` (the statement reads Valid under the
//!   key its `iss` names) and `manifest_target` present, and the grant:
//!   `grant_verdict == Some("valid")`, `grant_project_granted == Some(true)`
//!   and `grant_withdrawn != Some(true)`. Where those grant members do not
//!   say yes (the reading stopped before the grant, or says no), the node
//!   asks its own grant reading (`Engine::key_confers` for the row's
//!   pipeline, the build scope and the project) and counts the row unless
//!   that answers a plain No: it fails closed.
//! - A row that is NOT validly signed by a granted pipeline is ignored. An
//!   outsider can make only such rows (the upload routes take no
//!   credentials), so nobody can hide a version with junk.
//! - A target is SETTLED when at least one of its rows stands with its blob
//!   held here. A named target that is not settled hides the version.
//!
//! With rows sent first and blobs last, the rows say what the full set is,
//! and an unfinished upload stays hidden however long it takes. Two rows of
//! one slot with different blobs and no `supersedes` link are equivocation
//! to Verify: neither stands, the target is not settled, and the version
//! stays hidden until the pipeline supersedes them. A stuck 404 is harmless;
//! a version served without that target would stop its agents.
//!
//! **2. The clock.** [`LEGACY_SET_HOLD_DEFAULT`] (one hour) has passed since
//! the last NEW arrival on this node of a build row or a build manifest blob
//! of that version ([`Arrivals`]). An hour, because a wrongly shown partial
//! set stops agents while a 404 costs nothing.
//! - Only a row or a blob this node did not hold counts (the statement
//!   door's `new`, the blob store's `Stored`), and only of a pipeline that is
//!   not plainly ungranted for the project ([`pipeline_not_ungranted`]): the
//!   statement door admits any validly signed row, so an ungranted key's new
//!   rows and blobs must not move the clock either. A repeat does not move the
//!   clock: anyone can re-send a blob (it is in the public release), and
//!   nobody may hide a version for good that way. A resumed run still moves
//!   it: its missing rows and blobs are new.
//! - Not the row's asserted time: a run that registers four of ten targets
//!   and dies would show the four at asserted + N; a republished old build
//!   carries an asserted time its publisher fixes; replication delivers rows
//!   late.
//! - The arrivals are kept in `<data_dir>/registry_arrivals.json` and survive
//!   a restart. When that file is missing or unreadable at start, every
//!   version this node holds counts as arrived at that start (one WARN): a
//!   node never comes back showing a set it had been hiding.
//!
//! **The publisher's rule: every target of a version, or none; a re-run
//! sends the same rows again.** A target added LATER to a version already
//! showing hides the whole version again (its row names a target not yet
//! settled, then the clock restarts) until it is complete and the hold has
//! passed.
//!
//! Known gap, accepted (the Bridge, 2026-12-22): a run that dies while still
//! SENDING ROWS and is never resumed leaves a set that looks complete once
//! the blobs of the rows present are held (uploaded by anyone); it shows
//! after the hold. The publisher's monitor (`validate_republish.py partial`)
//! is the check for that.
//!
//! Rows that reach this node by replication, not through its routes, are not
//! seen by the arrival hooks; their blobs are. A replicated build row has no
//! blob here until the serve node pulls it, so completeness hides its version
//! meanwhile, and the pulled blob is an arrival like an uploaded one
//! (`crate::registry_blobs`, #1074).
//!
//! The rule does not touch the edition-2 read (`GET
//! /v1/builds/{project}/{version}`: a row is listed there at once, with what
//! it lacks) or the file-tree paths (one tree per answer, no set).
//!
//! `CIRIS_LEGACY_SET_HOLD_SECS` overrides the hold, in seconds, read once:
//! for tests, and for an operator who must show a complete set sooner (`0`
//! turns the clock off; completeness still applies). Default 3600.
use std::collections::BTreeMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ciris_persist::Engine;
use ciris_verify_core::edition2::build_manifest::{self, BinaryManifest};
use ciris_verify_core::edition2::file_manifest::{self, FileManifest};
use serde::Deserialize;
use serde_json::json;

/// `?project=` on the old paths. Verify always sends it (v1.11.0+); an older
/// client that leaves it out meant `ciris-agent` (the registry's default).
#[derive(Deserialize, Default)]
pub(crate) struct ProjectQuery {
    project: Option<String>,
    /// The tree asked for by name (`GET /v1/builds/{version}?target=`). Old
    /// clients send none.
    target: Option<String>,
}

impl ProjectQuery {
    fn project(&self) -> &str {
        self.project.as_deref().filter(|p| !p.is_empty()).unwrap_or("ciris-agent")
    }

    fn target(&self) -> Option<&str> {
        self.target.as_deref().filter(|t| !t.is_empty())
    }
    /// What a not-found text adds when no project was named, so a reader
    /// knows which project was looked for (the Agent was misled on
    /// 2026-12-22 by a 404 naming `ciris-agent` it had not asked for).
    fn assumed(&self) -> &'static str {
        if self.project.as_deref().is_some_and(|p| !p.is_empty()) {
            ""
        } else {
            " (no project was named; ciris-agent is assumed)"
        }
    }
}

/// The tree an old client means when it names none: the Python source tree
/// its own file check walks. A project registers one tree per target (the
/// agent: `python-source-tree`, then `ios-mobile-bundle`); "the newest" handed
/// every desktop the iOS tree (CIRISVerify#8, CIRISRegistry#11,
/// CIRISAgent#749: the fault the old registry fixed).
const DEFAULT_TREE_TARGET: &str = "python-source-tree";

/// A digest in the text form every released Verify client compares against:
/// `sha256:<hex>`. The old registry served this form; a client compares the
/// strings, so bare hex reads as a mismatch on every file and function.
fn sha256_text(digest: &[u8]) -> String {
    format!("sha256:{}", hex::encode(digest))
}

fn not_found(what: impl std::fmt::Display) -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found", "detail": what.to_string() }))).into_response()
}

fn unavailable(what: impl std::fmt::Display) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "unavailable", "detail": what.to_string() }))).into_response()
}

fn iso_of_ms(ms: Option<u64>) -> String {
    ms.and_then(|m| i64::try_from(m).ok())
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// How long after the last NEW arrival of a build row or build blob of a
/// version the old build paths wait before showing it (module header).
pub const LEGACY_SET_HOLD_DEFAULT: Duration = Duration::from_secs(3600);

/// The environment override of [`LEGACY_SET_HOLD_DEFAULT`], in seconds.
pub const LEGACY_SET_HOLD_ENV: &str = "CIRIS_LEGACY_SET_HOLD_SECS";

/// The arrivals file, under the node's data directory.
pub const ARRIVALS_FILE: &str = "registry_arrivals.json";

/// An arrival older than this is forgotten: the hold passed long ago.
const ARRIVALS_KEPT_FOR: Duration = Duration::from_secs(30 * 86_400);

fn hold_from(raw: Option<&str>) -> Duration {
    raw.and_then(|s| s.trim().parse::<u64>().ok()).map_or(LEGACY_SET_HOLD_DEFAULT, Duration::from_secs)
}

/// The set hold in force in this process: [`LEGACY_SET_HOLD_ENV`] if it is a
/// whole number of seconds, else the default. Read once.
#[must_use]
pub fn legacy_set_hold() -> Duration {
    static HOLD: OnceLock<Duration> = OnceLock::new();
    *HOLD.get_or_init(|| hold_from(std::env::var(LEGACY_SET_HOLD_ENV).ok().as_deref()))
}

/// Is a version whose last new arrival was at `last_arrival_ms` past the
/// hold at `now_ms`? `None` is a version with no arrival on record: one that
/// arrived longer ago than the record keeps, so yes. An arrival stamped in
/// the future (the clock went back) is not past it.
fn visible_to_old_clients(last_arrival_ms: Option<u64>, now_ms: u64, hold: Duration) -> bool {
    let hold_ms = u64::try_from(hold.as_millis()).unwrap_or(u64::MAX);
    last_arrival_ms.is_none_or(|at| now_ms >= at.saturating_add(hold_ms))
}

/// The clock the arrivals are stamped and read with, POSIX ms.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The wall clock.
#[must_use]
pub fn wall_clock() -> Clock {
    Arc::new(|| u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0))
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct ArrivalRecord {
    /// The file's format.
    #[serde(default)]
    format: u32,
    /// A start at which no record could be read: every version without an
    /// entry of its own counts as arrived then.
    #[serde(default)]
    floor_ms: Option<u64>,
    /// The last new arrival per version.
    #[serde(default)]
    arrivals: Vec<ArrivalEntry>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ArrivalEntry {
    project: String,
    version: String,
    last_arrival_ms: u64,
}

#[derive(Default)]
struct ArrivalState {
    floor_ms: Option<u64>,
    last: BTreeMap<(String, String), u64>,
}

/// **When a build row or a build blob of each version last arrived here**
/// (module header, "the clock"). Owned by the registry's router; kept in
/// [`ARRIVALS_FILE`] so a restart does not forget what it was hiding.
pub struct Arrivals {
    path: Option<PathBuf>,
    clock: Clock,
    hold: Duration,
    state: Mutex<ArrivalState>,
}

impl Arrivals {
    /// Open the record under `data_dir` (`None`: kept in memory only, for a
    /// router with no home, as in tests), stamped with `clock`.
    ///
    /// A record that is missing or does not read fails closed: every version
    /// counts as arrived now.
    #[must_use]
    pub fn open(data_dir: Option<&FsPath>, clock: Clock) -> Arc<Self> {
        Self::open_with_hold(data_dir, clock, legacy_set_hold())
    }

    fn open_with_hold(data_dir: Option<&FsPath>, clock: Clock, hold: Duration) -> Arc<Self> {
        let path = data_dir.map(|d| d.join(ARRIVALS_FILE));
        let now = clock();
        let read = path.as_deref().map(|p| std::fs::read(p).map_err(|e| e.to_string()).and_then(|b| {
            serde_json::from_slice::<ArrivalRecord>(&b).map_err(|e| e.to_string())
        }));
        let mut state = ArrivalState::default();
        let mut write_now = false;
        match read {
            Some(Ok(rec)) => {
                state.floor_ms = rec.floor_ms;
                for e in rec.arrivals {
                    state.last.insert((e.project, e.version), e.last_arrival_ms);
                }
            }
            Some(Err(why)) => {
                tracing::warn!(
                    file = %path.as_deref().map(|p| p.display().to_string()).unwrap_or_default(),
                    why = %why,
                    hold_secs = hold.as_secs(),
                    "builds: no record of when build rows arrived could be read; every version held here counts as arrived at this start, and the old build paths show none of them until the hold has passed"
                );
                state.floor_ms = Some(now);
                write_now = true;
            }
            // No home: nothing was hidden by an earlier run of this router.
            None => {}
        }
        let me = Arc::new(Self { path, clock, hold, state: Mutex::new(state) });
        {
            let mut st = me.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::forget_old(&mut st, now);
            if write_now {
                me.write(&st);
            }
        }
        me
    }

    /// The clock's reading.
    #[must_use]
    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    /// The hold in force.
    #[must_use]
    pub const fn hold(&self) -> Duration {
        self.hold
    }

    fn forget_old(st: &mut ArrivalState, now: u64) {
        let kept = u64::try_from(ARRIVALS_KEPT_FOR.as_millis()).unwrap_or(u64::MAX);
        st.last.retain(|_, at| now.saturating_sub(*at) < kept);
        if st.floor_ms.is_some_and(|f| now.saturating_sub(f) >= kept) {
            st.floor_ms = None;
        }
    }

    /// A NEW build row or build blob of `(project, version)` arrived now.
    pub fn record(&self, project: &str, version: &str) {
        let now = self.now();
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.last.insert((project.to_owned(), version.to_owned()), now);
        Self::forget_old(&mut st, now);
        self.write(&st);
    }

    /// The last new arrival of `(project, version)`: its own, else the start
    /// at which no record could be read, else none on record.
    #[must_use]
    pub fn last_arrival(&self, project: &str, version: &str) -> Option<u64> {
        let st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.last.get(&(project.to_owned(), version.to_owned())).copied().or(st.floor_ms)
    }

    /// Has the hold passed since the last new arrival of `(project, version)`?
    #[must_use]
    pub fn past_the_hold(&self, project: &str, version: &str) -> bool {
        visible_to_old_clients(self.last_arrival(project, version), self.now(), self.hold)
    }

    /// Write the record: a temp file beside it, then a rename over it.
    fn write(&self, st: &ArrivalState) {
        let Some(path) = self.path.as_deref() else { return };
        let rec = ArrivalRecord {
            format: 1,
            floor_ms: st.floor_ms,
            arrivals: st
                .last
                .iter()
                .map(|((project, version), at)| ArrivalEntry { project: project.clone(), version: version.clone(), last_arrival_ms: *at })
                .collect(),
        };
        let tmp = path.with_extension("json.tmp");
        let done = serde_json::to_vec_pretty(&rec)
            .map_err(|e| e.to_string())
            .and_then(|bytes| std::fs::write(&tmp, bytes).map_err(|e| e.to_string()))
            .and_then(|()| std::fs::rename(&tmp, path).map_err(|e| e.to_string()));
        if let Err(why) = done {
            // Kept in memory; a restart then reads no record and fails closed.
            tracing::warn!(file = %path.display(), why = %why, "builds: the record of build arrivals was not written");
        }
    }
}

/// Does a held build row NAME its target (module header, "completeness")?
/// The target, when it is validly signed by a pipeline granted for
/// `project`; `None` for a row to ignore.
async fn names_a_target(engine: &Engine, project: &str, e: &ciris_persist::ask::builds::BuildEntry) -> Option<String> {
    let s = &e.standing;
    if s.manifest_row_verdict != "valid" {
        return None;
    }
    let target = s.manifest_target.clone()?;
    let granted_by_the_reading =
        s.grant_verdict.as_deref() == Some("valid") && s.grant_project_granted == Some(true) && s.grant_withdrawn != Some(true);
    if granted_by_the_reading {
        return Some(target);
    }
    // The reading did not say yes (it stopped before the grant, or the
    // grant it weighed does not confer). Ask the node's own grant reading
    // for the row's pipeline, and count the row unless that is a plain No.
    let pipeline = s.manifest_pipeline.as_deref()?;
    pipeline_not_ungranted(engine, pipeline, project).await.then_some(target)
}

/// Is `pipeline` anything but plainly ungranted for `project`'s builds, by
/// this node's own grant reading? `false` only for a plain No (no grant held
/// here confers the build scope for the project on that key): the keys an
/// outsider can sign with. A Yes, a reading that waits on a row, and a read
/// that failed all answer `true`: it fails closed.
///
/// One predicate for both halves of the rule: which rows NAME a target, and
/// whose new rows and blobs move the clock. An ungranted key's row is
/// admitted by the statement door like any validly signed row, so without
/// this an outsider could restart a version's clock for ever with new junk
/// rows.
pub(crate) async fn pipeline_not_ungranted(engine: &Engine, pipeline: &str, project: &str) -> bool {
    use ciris_persist::ask::accord_root::KeyConfers;
    !matches!(
        engine.key_confers(pipeline, ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE, Some(project)).await,
        Ok(KeyConfers::No(_))
    )
}

/// Is `(project, version)` shown to old clients now: complete, and past the
/// hold (module header)? `Ok(false)` is a 404 for the whole version.
async fn version_shown(engine: &Engine, arrivals: &Arrivals, project: &str, version: &str) -> Result<bool, Response> {
    let list = engine
        .builds_of(project, version, None)
        .await
        .map_err(|e| unavailable(format!("read the build rows: {e:?}")))?;
    // 1. Completeness: every target a granted pipeline named is settled.
    let mut settled: BTreeMap<String, bool> = BTreeMap::new();
    for e in &list {
        if let Some(target) = names_a_target(engine, project, e).await {
            *settled.entry(target).or_insert(false) |= e.standing.stands && e.blob_held;
        }
    }
    if let Some((target, _)) = settled.iter().find(|(_, ok)| !**ok) {
        tracing::debug!(project, version, target = %target, "builds: a version with an unsettled target is not shown to old clients");
        return Ok(false);
    }
    // 2. The clock: the hold since the last new arrival.
    Ok(arrivals.past_the_hold(project, version))
}

/// The standing build rows for `(project, version)`, each with its decoded
/// blob; one per target (the newest standing row wins). The caller has
/// asked [`version_shown`] first.
async fn standing_builds(
    engine: &Engine,
    project: &str,
    version: &str,
    target: Option<&str>,
) -> Result<Vec<(BinaryManifest, ciris_verify_core::edition2::build_standing::BuildStanding)>, Response> {
    let list = engine
        .builds_of(project, version, target)
        .await
        .map_err(|e| unavailable(format!("read the build rows: {e:?}")))?;
    let mut by_target: BTreeMap<String, (BinaryManifest, ciris_verify_core::edition2::build_standing::BuildStanding)> =
        BTreeMap::new();
    for e in list {
        if !e.standing.stands || !e.blob_held {
            continue;
        }
        let Some(h) = e.standing.manifest_hash else { continue };
        let Ok(Some(bytes)) = engine.file_bytes(&h).await else { continue };
        let Ok(m) = build_manifest::decode(&bytes) else { continue };
        let newer = by_target
            .get(&m.target)
            .is_none_or(|(_, s)| s.manifest_asserted_at_ms < e.standing.manifest_asserted_at_ms);
        if newer {
            by_target.insert(m.target.clone(), (m, e.standing));
        }
    }
    Ok(by_target.into_values().collect())
}

/// `GET /v1/verify/binary-manifest/{version}?project=`
pub(crate) async fn binary_manifest(
    engine: Arc<Engine>,
    arrivals: Arc<Arrivals>,
    Path(version): Path<String>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    match version_shown(&engine, &arrivals, q.project(), &version).await {
        Ok(true) => {}
        Ok(false) => return not_found(format!("no standing build of {} {version} on this mesh{}", q.project(), q.assumed())),
        Err(r) => return r,
    }
    let builds = match standing_builds(&engine, q.project(), &version, None).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if builds.is_empty() {
        return not_found(format!("no standing build of {} {version} on this mesh{}", q.project(), q.assumed()));
    }
    let generated_at = iso_of_ms(builds.iter().filter_map(|(_, s)| s.manifest_asserted_at_ms).max());
    let binaries: BTreeMap<String, String> = builds
        .iter()
        .map(|(m, _)| (m.target.clone(), format!("sha256:{}", hex::encode(m.binary_hash))))
        .collect();
    Json(json!({ "version": version, "binaries": binaries, "generated_at": generated_at })).into_response()
}

/// `GET /v1/verify/function-manifest/{version}/{target}?project=`
pub(crate) async fn function_manifest(
    engine: Arc<Engine>,
    arrivals: Arc<Arrivals>,
    Path((version, target)): Path<(String, String)>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    match version_shown(&engine, &arrivals, q.project(), &version).await {
        Ok(true) => {}
        Ok(false) => return not_found(format!("no standing build of {} {version} for {target}{}", q.project(), q.assumed())),
        Err(r) => return r,
    }
    let builds = match standing_builds(&engine, q.project(), &version, Some(&target)).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some((m, s)) = builds.into_iter().find(|(m, _)| m.target == target) else {
        return not_found(format!("no standing build of {} {version} for {target}{}", q.project(), q.assumed()));
    };
    let Some(functions) = m.functions.as_ref() else {
        // A row whose blob carries only the root: there is no table to serve.
        return not_found(format!("the build of {} {version} for {target} carries no function table", q.project()));
    };
    let table: BTreeMap<String, serde_json::Value> = functions
        .iter()
        .map(|f| {
            (
                f.name.clone(),
                json!({ "name": f.name, "offset": f.offset, "size": f.size, "hash": sha256_text(&f.hash) }),
            )
        })
        .collect();
    let manifest_hash = s.manifest_hash.map(hex::encode).unwrap_or_default();
    Json(json!({
        "version": version,
        "target": target,
        "binary_hash": format!("sha256:{}", hex::encode(m.binary_hash)),
        "binary_version": m.version,
        "generated_at": iso_of_ms(s.manifest_asserted_at_ms),
        "functions": table,
        "manifest_hash": manifest_hash,
        // The registry signed this table; on the new mesh the build row is
        // the signed object (pipeline key, voiced and granted). Named here so
        // the old shape parses; its informational check against the old
        // registry key fails, which changes no level.
        "signature": {
            "classical": "",
            "classical_algorithm": "edition2-build-row",
            "pqc": "",
            "pqc_algorithm": "edition2-build-row",
            "key_id": s.manifest_pipeline.clone().unwrap_or_default(),
        },
        "metadata": {},
    }))
    .into_response()
}

/// `GET /v1/verify/function-manifests/{version}?project=`
pub(crate) async fn function_manifest_targets(
    engine: Arc<Engine>,
    arrivals: Arc<Arrivals>,
    Path(version): Path<String>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    match version_shown(&engine, &arrivals, q.project(), &version).await {
        Ok(true) => {}
        Ok(false) => return not_found(format!("no standing build of {} {version} on this mesh{}", q.project(), q.assumed())),
        Err(r) => return r,
    }
    let builds = match standing_builds(&engine, q.project(), &version, None).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if builds.is_empty() {
        return not_found(format!("no standing build of {} {version} on this mesh{}", q.project(), q.assumed()));
    }
    let targets: Vec<String> = builds.into_iter().filter(|(m, _)| m.functions.is_some()).map(|(m, _)| m.target).collect();
    Json(json!({ "version": version, "targets": targets })).into_response()
}

/// The `file_manifest_hash` the OLD registry served, which is what released
/// clients were shipped against: `sha256:` + SHA-256 of the compact JSON
/// `{"files":{…}}`, with the paths sorted, each value `sha256:<hex>`, no
/// spaces and no `version` member. Settled against the old registry's own
/// records for twelve agent versions (2.18.0 to 3.0.13).
///
/// It is NOT Verify's `FileTreeExtras::compute_tree_hash` (that matched none
/// of the twelve). So a client's `verify_tree` reads `registry_match: false`
/// against this node exactly as it always did against the old registry: that
/// flag compares its own tree hash with this member and is informational.
/// Its tampering verdict (`valid`) compares the files one by one and does not
/// read this member.
///
/// The one place the construction lives: change it here and nowhere else.
fn tree_hash_text(files: &BTreeMap<String, String>) -> String {
    use sha2::Digest as _;
    // serde_json writes a BTreeMap in key order, compact, and leaves non-ASCII
    // as UTF-8: the bytes the old registry's Rust producer hashed.
    let bytes = serde_json::to_vec(&json!({ "files": files })).unwrap_or_default();
    sha256_text(&sha2::Sha256::digest(&bytes))
}

fn build_record(tree: &FileManifest, row_hex: &str, manifest_hash: &[u8; 32], asserted_ms: Option<u64>) -> serde_json::Value {
    // Each file as `sha256:<hex>`: a client's `verify_tree` compares the
    // strings, file by file. The tree's hash as the old registry wrote it
    // ([`tree_hash_text`]).
    let files: BTreeMap<String, String> = tree.files.iter().map(|f| (f.path.clone(), sha256_text(&f.sha256))).collect();
    let tree_hash = tree_hash_text(&files);
    let h = hex::encode(manifest_hash);
    json!({
        "build_id": row_hex,
        "version": tree.version,
        "build_hash": h,
        "file_manifest_hash": tree_hash,
        "file_manifest_count": tree.files.len(),
        "file_manifest_json": { "version": tree.version, "files": files },
        "includes_modules": [],
        "source_repo": null,
        "source_commit": null,
        "registered_at": asserted_ms.map_or(0, |m| m / 1000),
        "status": "active",
    })
}

/// The standing tree rows for `(project, version)` with their blobs, newest
/// first.
async fn standing_trees(engine: &Engine, project: &str, version: &str) -> Result<Vec<(FileManifest, String, [u8; 32], Option<u64>)>, Response> {
    let list = engine
        .file_trees_of(project, version, None)
        .await
        .map_err(|e| unavailable(format!("read the file-tree rows: {e:?}")))?;
    let mut out = Vec::new();
    for e in list {
        if !e.standing.stands || !e.blob_held {
            continue;
        }
        let Some(h) = e.standing.manifest_hash else { continue };
        let Ok(Some(bytes)) = engine.file_bytes(&h).await else { continue };
        let Ok(t) = file_manifest::decode(&bytes) else { continue };
        out.push((t, crate::rooms::hex_of(&e.row), h, e.standing.manifest_asserted_at_ms));
    }
    out.sort_by(|a, b| b.3.cmp(&a.3));
    Ok(out)
}

/// `GET /v1/builds/{version}?project=&target=`: the standing tree named by
/// `target`; an old client names none and gets the Python source tree
/// ([`DEFAULT_TREE_TARGET`]), never another target's tree while that one is
/// registered.
pub(crate) async fn build_by_version(
    engine: Arc<Engine>,
    Path(version): Path<String>,
    Query(q): Query<ProjectQuery>,
) -> Response {
    let trees = match standing_trees(&engine, q.project(), &version).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    // The tree named; with none named, the Python source tree; with neither
    // registered, the newest standing one (a project with one tree).
    let wanted = q.target();
    let chosen = match wanted {
        Some(t) => trees.iter().find(|(tree, ..)| tree.target == t),
        None => trees.iter().find(|(tree, ..)| tree.target == DEFAULT_TREE_TARGET).or_else(|| trees.first()),
    };
    match chosen {
        Some((t, row, h, at)) => Json(build_record(t, row, h, *at)).into_response(),
        None => not_found(match wanted {
            Some(t) => format!("no standing build of {} {version} for {t} on this mesh{}", q.project(), q.assumed()),
            None => format!("no standing build of {} {version} on this mesh{}", q.project(), q.assumed()),
        }),
    }
}

/// `GET /v1/builds/hash/{hash}`: the tree whose blob has that digest, if it
/// stands here.
pub(crate) async fn build_by_hash(engine: Arc<Engine>, Path(hash): Path<String>) -> Response {
    let Ok(raw) = hex::decode(hash.trim().trim_start_matches("sha256:")) else {
        return not_found("not a hex digest");
    };
    let Ok(digest) = <[u8; 32]>::try_from(raw.as_slice()) else {
        return not_found("not a 32-byte digest");
    };
    let Ok(Some(bytes)) = engine.file_bytes(&digest).await else {
        return not_found("no tree blob of that digest on this node");
    };
    let Ok(tree) = file_manifest::decode(&bytes) else {
        return not_found("that digest is not a file tree");
    };
    let trees = match standing_trees(&engine, &tree.project, &tree.version).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match trees.iter().find(|(_, _, h, _)| *h == digest) {
        Some((t, row, h, at)) => Json(build_record(t, row, h, *at)).into_response(),
        None => not_found("no standing tree row names that digest"),
    }
}

/// The identity types a key record can carry here; `/v1/verify/key` looks in each.
const KEY_IDENTITY_TYPES: [&str; 4] = ["node", "user", "agent", "steward"];

/// How long the fingerprint index is kept before it is rebuilt.
const KEY_INDEX_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// One entry of the fingerprint index: what `/v1/verify/key` answers.
#[derive(Clone)]
struct IndexedKey {
    key_id: String,
    ed25519_b64: String,
    mldsa_b64: Option<String>,
    valid_from: i64,
    valid_until: Option<i64>,
}

type KeyIndex = (std::time::Instant, Arc<BTreeMap<String, IndexedKey>>);

static KEY_INDEX: std::sync::Mutex<Option<KeyIndex>> = std::sync::Mutex::new(None);

/// The index from lowercase hex SHA-256 of the raw Ed25519 public key (Verify's
/// `compute_ed25519_fingerprint`) to the stored key record, rebuilt at most
/// every [`KEY_INDEX_TTL`].
async fn key_index(engine: &Engine) -> Result<Arc<BTreeMap<String, IndexedKey>>, String> {
    if let Some((at, idx)) = KEY_INDEX.lock().map_err(|e| e.to_string())?.as_ref() {
        if at.elapsed() < KEY_INDEX_TTL {
            return Ok(Arc::clone(idx));
        }
    }
    use base64::Engine as _;
    use sha2::Digest as _;
    let dir = engine.federation_directory();
    let mut map = BTreeMap::new();
    for t in KEY_IDENTITY_TYPES {
        let rows = dir.list_keys_by_identity_type(t).await.map_err(|e| e.to_string())?;
        for r in rows {
            let Ok(pk) = base64::engine::general_purpose::STANDARD.decode(r.pubkey_ed25519_base64.trim()) else {
                continue;
            };
            let fp = hex::encode(sha2::Sha256::digest(&pk));
            map.entry(fp).or_insert(IndexedKey {
                key_id: r.key_id.clone(),
                ed25519_b64: r.pubkey_ed25519_base64.clone(),
                mldsa_b64: r.pubkey_ml_dsa_65_base64.clone(),
                valid_from: r.valid_from.timestamp(),
                valid_until: r.valid_until.map(|t| t.timestamp()),
            });
        }
    }
    let idx = Arc::new(map);
    *KEY_INDEX.lock().map_err(|e| e.to_string())? = Some((std::time::Instant::now(), Arc::clone(&idx)));
    Ok(idx)
}

/// `GET /v1/verify/key/{fingerprint}`: Verify's `KeyVerificationResponse`
/// for a key record this node holds, found by the lowercase hex SHA-256 of
/// its raw Ed25519 public key. Not held: 200 `found: false`, `NOT_FOUND`
/// (status 0). A record past its `valid_until` reads `KEY_REVOKED` (3), so
/// Verify does not take it for signing. Fresh start: the old registry's keys
/// were never imported, so they read not found.
pub(crate) async fn verify_key(engine: Arc<Engine>, Path(fp): Path<String>) -> Response {
    let fp = fp.trim().to_ascii_lowercase();
    if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_fingerprint", "detail": "the fingerprint is the 64-character hex SHA-256 of the Ed25519 public key" }))).into_response();
    }
    let idx = match key_index(&engine).await {
        Ok(i) => i,
        Err(e) => return unavailable(format!("could not read the key records: {e}")),
    };
    Json(key_answer(&fp, idx.get(&fp), chrono::Utc::now().timestamp())).into_response()
}

fn key_answer(fp: &str, k: Option<&IndexedKey>, now: i64) -> serde_json::Value {
    match k {
        None => json!({
            "found": false, "key_id": null, "org_id": null,
            "status": "NOT_FOUND", "status_code": 0,
            "ed25519_fingerprint": fp,
        }),
        Some(k) => {
            let lapsed = k.valid_until.is_some_and(|u| u <= now);
            let mldsa_fp = k.mldsa_b64.as_deref().and_then(|b| {
                use base64::Engine as _;
                use sha2::Digest as _;
                base64::engine::general_purpose::STANDARD.decode(b.trim()).ok().map(|pk| hex::encode(sha2::Sha256::digest(pk)))
            });
            json!({
                "found": true,
                "key_id": k.key_id,
                "org_id": null,
                "status": if lapsed { "KEY_REVOKED" } else { "KEY_ACTIVE" },
                "status_code": if lapsed { 3 } else { 1 },
                "ed25519_fingerprint": fp,
                "ml_dsa_65_fingerprint": mldsa_fp,
                "ed25519_public_key": k.ed25519_b64,
                "ml_dsa_65_public_key": k.mldsa_b64,
                "activated_at": k.valid_from,
                "revoked_at": if lapsed { k.valid_until } else { None },
                "revocation_reason": if lapsed { Some("expired") } else { None },
            })
        }
    }
}

/// `GET /v1/revocation/{id}`: Verify before 21 asks it for its deployment.
/// The new mesh holds no entity revocations (no signer rule for them yet), so
/// the answer is "not revoked", and never an error or a 404: old Verify
/// fails closed on either.
pub(crate) async fn revocation(Path(id): Path<String>) -> Response {
    Json(json!({
        "license_id": id,
        "revoked": false,
        "revoked_at": null,
        "reason": null,
        "checked_at": chrono::Utc::now().timestamp(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_has_the_fields_verify_parses() {
        let tree = FileManifest {
            project: "ciris-agent".into(),
            version: "3.0.10".into(),
            target: "any".into(),
            tool: "t/1".into(),
            files: vec![file_manifest::FileEntry { path: "a.py".into(), size: 1, sha256: [7; 32] }],
        };
        let v = build_record(&tree, "ab", &[1; 32], Some(1_700_000_000_000));
        for k in ["build_id", "version", "build_hash", "file_manifest_hash", "file_manifest_count", "file_manifest_json"] {
            assert!(v.get(k).is_some(), "{k}");
        }
        // Each file in the form a released client compares against (Verify's
        // verify_tree): `sha256:<hex>`.
        let file = format!("sha256:{}", hex::encode([7u8; 32]));
        assert_eq!(v["file_manifest_json"]["files"]["a.py"], file);
        // `file_manifest_hash` as the old registry wrote it: SHA-256 of the
        // compact JSON `{"files":{…}}`. The expected value is the digest of
        // these literal bytes, computed outside this code (sha256sum):
        //   {"files":{"a.py":"sha256:0707…07"}}
        use sha2::Digest as _;
        let literal = format!("{{\"files\":{{\"a.py\":\"sha256:{}\"}}}}", "07".repeat(32));
        assert_eq!(
            v["file_manifest_hash"],
            "sha256:cb1e23f8a99c42f82b58694bafd265624be094711f2f9bdd73812418e48bf2ae"
        );
        assert_eq!(v["file_manifest_hash"], format!("sha256:{}", hex::encode(sha2::Sha256::digest(literal.as_bytes()))));
        // And it is NOT Verify's compute_tree_hash, which the old registry
        // never served: a client's `registry_match` stays false, as before.
        let mut files = BTreeMap::new();
        files.insert("a.py".to_owned(), file);
        assert_ne!(
            v["file_manifest_hash"],
            ciris_verify_core::security::build_manifest::FileTreeExtras::compute_tree_hash(&files)
        );
        assert_eq!(v["registered_at"], 1_700_000_000);
    }

    /// The clock: past the hold from its end on, never before; a version
    /// with no arrival on record is past it; an arrival stamped in the
    /// future is not.
    #[test]
    fn a_version_is_past_the_hold_only_after_it() {
        let hold = Duration::from_secs(3600);
        let at = 1_800_000_000_000u64;
        assert!(!visible_to_old_clients(Some(at), at, hold), "at the arrival");
        assert!(!visible_to_old_clients(Some(at), at + 3_599_999, hold), "one millisecond before the hold ends");
        assert!(visible_to_old_clients(Some(at), at + 3_600_000, hold), "at the hold's end");
        assert!(visible_to_old_clients(Some(at), at + 86_400_000, hold), "a day later");
        assert!(visible_to_old_clients(None, at, hold), "no arrival on record: it arrived long ago");
        assert!(!visible_to_old_clients(Some(at + 60_000), at, hold), "an arrival stamped in the future");
        // The end of time saturates and does not overflow.
        assert!(visible_to_old_clients(Some(u64::MAX), u64::MAX, hold));
        assert!(!visible_to_old_clients(Some(u64::MAX), u64::MAX - 1, hold));
        // The clock turned off (the override at 0): past it at once.
        assert!(visible_to_old_clients(Some(at), at, Duration::ZERO));
        assert!(!visible_to_old_clients(Some(at + 1), at, Duration::ZERO));
        // The override: a whole number of seconds, else the default.
        assert_eq!(hold_from(None), LEGACY_SET_HOLD_DEFAULT);
        assert_eq!(hold_from(Some("0")), Duration::ZERO);
        assert_eq!(hold_from(Some(" 30 ")), Duration::from_secs(30));
        assert_eq!(hold_from(Some("soon")), LEGACY_SET_HOLD_DEFAULT);
        assert_eq!(LEGACY_SET_HOLD_DEFAULT, Duration::from_secs(3600));
    }

    /// The arrivals record: kept across a reopen; fails closed when the file
    /// is missing or does not read; forgets what is older than it keeps.
    #[test]
    fn the_arrivals_record_survives_a_reopen_and_fails_closed_without_its_file() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = std::env::temp_dir().join(format!("ciris-arrivals-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let t = Arc::new(AtomicU64::new(1_800_000_000_000));
        let clock = |t: &Arc<AtomicU64>| -> Clock {
            let t = Arc::clone(t);
            Arc::new(move || t.load(Ordering::SeqCst))
        };
        let hold = Duration::from_secs(3600);
        let file = dir.join(ARRIVALS_FILE);

        // A first start with no file: it fails closed (a floor at the start),
        // and writes the file so the floor is kept.
        let a = Arrivals::open_with_hold(Some(&dir), clock(&t), hold);
        assert_eq!(a.last_arrival("p", "1"), Some(1_800_000_000_000), "no file: every version counts as arrived at the start");
        assert!(!a.past_the_hold("p", "1"));
        assert!(file.exists(), "the floor is written");
        t.fetch_add(3_600_000, Ordering::SeqCst);
        assert!(a.past_the_hold("p", "1"), "the hold after that start");

        // An arrival, then a reopen inside its hold: still inside.
        a.record("p", "2");
        let at = t.load(Ordering::SeqCst);
        t.fetch_add(60_000, Ordering::SeqCst);
        let b = Arrivals::open_with_hold(Some(&dir), clock(&t), hold);
        assert_eq!(b.last_arrival("p", "2"), Some(at), "the arrival is read back");
        assert!(!b.past_the_hold("p", "2"));
        assert!(b.past_the_hold("p", "1"), "the version with no arrival of its own keeps the first start's floor");

        // The file lost: every version counts as arrived at THIS start.
        std::fs::remove_file(&file).unwrap();
        let c = Arrivals::open_with_hold(Some(&dir), clock(&t), hold);
        assert_eq!(c.last_arrival("p", "1"), Some(t.load(Ordering::SeqCst)));
        assert!(!c.past_the_hold("p", "1") && !c.past_the_hold("p", "2"));
        // A file that does not read: the same.
        std::fs::write(&file, b"not json").unwrap();
        let d = Arrivals::open_with_hold(Some(&dir), clock(&t), hold);
        assert!(!d.past_the_hold("p", "1"));
        assert!(serde_json::from_slice::<ArrivalRecord>(&std::fs::read(&file).unwrap()).is_ok(), "rewritten whole");

        // Thirty days on, the entries and the floor are forgotten: long ago.
        d.record("p", "3");
        t.fetch_add(31 * 86_400_000, Ordering::SeqCst);
        let e = Arrivals::open_with_hold(Some(&dir), clock(&t), hold);
        assert_eq!(e.last_arrival("p", "3"), None);
        assert_eq!(e.last_arrival("p", "never-seen"), None);
        assert!(e.past_the_hold("p", "3"));

        // No home: in memory, nothing hidden by an earlier run.
        let m = Arrivals::open_with_hold(None, clock(&t), hold);
        assert_eq!(m.last_arrival("p", "1"), None);
        m.record("p", "1");
        assert!(!m.past_the_hold("p", "1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_answer_reads_as_verify_parses_it() {
        let fp = "ab".repeat(32);
        let none = key_answer(&fp, None, 100);
        assert_eq!(none["found"], false);
        assert_eq!(none["status"], "NOT_FOUND");
        let k = IndexedKey { key_id: "k".into(), ed25519_b64: "AAAA".into(), mldsa_b64: None, valid_from: 1, valid_until: Some(200) };
        let live = key_answer(&fp, Some(&k), 100);
        assert_eq!((live["found"].as_bool(), live["status_code"].as_i64()), (Some(true), Some(1)));
        let lapsed = key_answer(&fp, Some(&k), 300);
        assert_eq!((lapsed["status"].as_str(), lapsed["status_code"].as_i64()), (Some("KEY_REVOKED"), Some(3)));
    }

    #[test]
    fn a_missing_project_reads_as_the_agent() {
        assert_eq!(ProjectQuery::default().project(), "ciris-agent");
        // A not-found text says the project was assumed, and only then.
        assert_eq!(ProjectQuery::default().assumed(), " (no project was named; ciris-agent is assumed)");
        let named = ProjectQuery { project: Some("ciris-agent".into()), target: None };
        assert_eq!(named.assumed(), "");
    }
}
