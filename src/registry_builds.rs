//! **The build registry, served by every node** (0.7.0; CIRISServer#867).
//!
//! A build pipeline registers three kinds of row with a node, and anyone reads
//! them back with Verify's verdict (CC 3.1.2.1):
//!
//! - a **build manifest** row (`provenance:build_manifest:{target}`) with its
//!   manifest blob;
//! - a **file-tree manifest** row (`provenance:file_manifest:{target}`) with
//!   its tree blob;
//! - an **approval** of a file tree (`agent_files:build:{target}`).
//!
//! The wire is the one `ciris-build-sign register-edition2` speaks since
//! CIRISVerify v23.16.1 (CIRISVerify#384; its
//! `src/ciris-build-tool/src/edition2/routes.rs` is the other half):
//!
//! 1. `POST /v1/builds/draft` `{kind, project, version, target,
//!    manifest_hash, manifest_size, pipeline_key_id, cites}` → persist's
//!    `Draft::to_json` (`{protected, payload, sig_structure}`, hex). The node
//!    supplies what a pipeline cannot know: the bundle in force (`refs.head`)
//!    and the owner's acceptance of the pipeline's grant
//!    (`refs.also.stands_on`). 202 `{lacks}` while a row the answer needs is
//!    not held; 403 `{refusal}` where no grant held here confers the scope.
//!    The node signs nothing, and the tool signs only a draft that is
//!    byte-identical to the row it builds itself.
//! 2. `POST /v1/builds` `{statement}` (hex `COSE_Sign1`) → 201 `{row_id}`.
//!    The statement goes through persist's statement door; only the three
//!    families above are taken here.
//! 3. `PUT /v1/builds/{row_id}/manifest` (raw bytes) → the blob, kept only
//!    when Verify reads it as the one the row names.
//! 4. `GET /v1/builds/{project}/{version}?target=…` → `{rows: [{row_id, kind,
//!    stands, blob_held, lacks?, refusal?}]}`: every row HELD HERE about that
//!    project and version. A name is a search over held rows; it starts no
//!    fetch from another node.
//!
//! Every refusal body carries `refusal` (the token the tool prints) beside
//! the server's `error` and `reason_id`.
//!
//! ## Limits
//!
//! Every request costs its requester one permit. An unknown address has 300
//! reads a minute and 50,000 a day, and 60 of anything else a minute and
//! 2,000 a day; this device's own loopback callers have 600 a minute (edge's
//! `rate_limit::RateLimiter`, at most 4,096 addresses tracked). Until 0.7.10
//! reads had the smaller numbers too (settled with edge and CC, 2026-12-13).
//! The public nodes' logs of 2026-12-26 say what a read limit must hold: one
//! assistant that is always on asks about 900 times a day, and a household, a
//! school or a company is one address.
//! Behind this node's own proxy the address is the one the proxy wrote
//! ([`crate::caller_address`]), and no caller through it is loopback. A
//! denial is `429` with the CONSTANT `Retry-After: 60`, the same for every
//! requester and every window; no remaining-count or reset header is sent, so
//! a limited party learns nothing of the limiter's state.
//!
//! ## A pipeline this node holds nothing about
//!
//! A node that is not a seat holds a pipeline's grant, owner binding and
//! acceptance only once it has asked for them (edge 47.4.2: a seat offers a
//! non-seat only what it requires or asks for). So a draft for a pipeline
//! with no grant held here asks a seat for the rows about that key
//! ([`Upstream::rows_about`], edge's person-rows pull) and answers 202; the
//! tool asks again and the grant is judged once the rows have landed. One
//! pull per pipeline at a time, at most [`MAX_PULLS`] on the node, none
//! started for a non-loopback requester while the host reports load, and a
//! pipeline a seat had nothing about is remembered for [`MISS_TTL`] and
//! refused locally.
//!
//! The routes are mounted on every node (CIRISServer#1046; the owner,
//! 2026-12-13: every node serves builds). Who may register is the row's
//! signature and the pipeline's grant, never a deployment setting.
//!
//! A build or file-tree row registered on any node reaches the serve nodes
//! as an ordinary row, and each serve node pulls the blob it lacks
//! ([`crate::registry_blobs`], CIRISServer#1074).
//!
//! Not in this slice: a row asked for by id that is not held (edge has no
//! by-row-id request yet).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ciris_persist::ask::accord_root::KeyConfers;
use ciris_persist::ask::blobs::{BlobPlaneError, PutOutcome, TreePutOutcome};
use ciris_persist::ask::produce::{self as pr, Pen};
use ciris_persist::ask::root::RootError;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::edition2::build_standing::BuildStanding;
use ciris_verify_core::edition2::Digest32;
use serde::Deserialize;
use serde_json::json;

use crate::gone::persist::prelude::Engine;

/// The largest blob the upload takes: a file-tree manifest's cap, plus room
/// for nothing else (a build manifest is far smaller).
const MAX_BLOB_BYTES: usize = ciris_persist::ask::file_trees::FILE_MANIFEST_MAX_BYTES;

/// The largest blob the store keeps (inline, until chunked blobs exist):
/// a larger one is refused at the route by name (CIRISServer#1074).
pub const MAX_STORED_BLOB_BYTES: usize = ciris_persist::federation::blobs::DEFAULT_INLINE_BYTES_CAP;

/// The three kinds, by the word the wire uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `provenance:build_manifest:{target}`.
    Build,
    /// `provenance:file_manifest:{target}`.
    Tree,
    /// `agent_files:build:{target}`.
    Approval,
}

impl Kind {
    /// The wire word.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Build => "build_manifest",
            Self::Tree => "file_manifest",
            Self::Approval => "build_approval",
        }
    }

    /// The kind a wire word names.
    #[must_use]
    pub fn of_token(s: &str) -> Option<Self> {
        match s {
            "build_manifest" => Some(Self::Build),
            "file_manifest" => Some(Self::Tree),
            "build_approval" => Some(Self::Approval),
            _ => None,
        }
    }

    /// The kind a row of `dimension` is, where it is one of the three. The
    /// dimension, not the family id: an approval's family is the wider
    /// `agent_files:.kind:.platform_or_target`, and only its `build` kind is
    /// taken here.
    #[must_use]
    pub fn of_dimension(dimension: &str) -> Option<Self> {
        let named = |prefix: &str| {
            dimension
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_suffix(":v1"))
                .is_some_and(|target| !target.is_empty())
        };
        if named("provenance:build_manifest:") {
            Some(Self::Build)
        } else if named("provenance:file_manifest:") {
            Some(Self::Tree)
        } else if named("agent_files:build:") {
            Some(Self::Approval)
        } else {
            None
        }
    }

    /// The scope a pipeline's grant must confer to sign a row of this kind.
    #[must_use]
    pub const fn scope(self) -> &'static str {
        match self {
            Self::Build => ciris_persist::ask::builds::BUILD_MANIFEST_SCOPE,
            Self::Tree => ciris_persist::ask::file_trees::FILE_MANIFEST_SCOPE,
            Self::Approval => ciris_persist::ask::file_trees::AGENT_FILES_BUILD_SCOPE,
        }
    }
}

/// The most upstream pulls in flight on this node at once.
pub const MAX_PULLS: usize = 8;
/// How long a pipeline a seat had nothing about is refused locally.
pub const MISS_TTL: Duration = Duration::from_secs(300);
/// The most pipelines remembered (in flight or missed).
const MAX_REMEMBERED: usize = 1024;
/// What every limiter denial tells the requester to wait: a constant.
pub const RETRY_AFTER_SECS: u64 = 60;

/// Where a node asks for the rows it does not hold about a key.
#[async_trait::async_trait]
pub trait Upstream: Send + Sync {
    /// Ask a seat for every row it holds about `key`. The rows arrive
    /// through the ordinary replication door; `Ok` says a seat was asked.
    async fn rows_about(&self, key: &str) -> Result<(), String>;
}

/// The mesh: the seats of the genesis in force, asked in order until one
/// takes the request.
pub struct SeatsUpstream {
    engine: Arc<Engine>,
}

impl SeatsUpstream {
    /// The seats of the genesis in force for `engine`'s node (also used by
    /// the node's check of its own files, `crate::self_manifest`).
    #[must_use]
    pub fn new(engine: Arc<Engine>) -> Self {
        Self { engine }
    }
}

#[async_trait::async_trait]
impl Upstream for SeatsUpstream {
    async fn rows_about(&self, key: &str) -> Result<(), String> {
        let Some(mesh) = crate::mesh_runtime::current() else {
            return Err("this node's mesh is not running".into());
        };
        let own = crate::node_key::this_node_id(&self.engine).await.map_err(|e| e.to_string())?;
        let seats: Vec<String> = self
            .engine
            .seats_in_force_for_node()
            .await
            .map_err(|e| format!("read the seats: {e}"))?
            .into_iter()
            .map(|s| s.identity_ref)
            .filter(|s| *s != own)
            .collect();
        if seats.is_empty() {
            return Err("the genesis in force names no other seat".into());
        }
        let mut last = String::new();
        for seat in seats {
            match mesh.fetch_person(&seat, key).await {
                Ok(_) => return Ok(()),
                Err(e) => last = format!("{seat}: {e:#}"),
            }
        }
        Err(last)
    }
}

/// One pipeline's place in the pull book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pull {
    /// A pull is running since then.
    InFlight(Instant),
    /// A seat was asked and the rows it sent have had this long to land.
    Asked(Instant),
    /// No seat could be asked, or one was and nothing conferred: refused
    /// locally until the entry ages out.
    Missed(Instant),
}

/// What the draft does about a pipeline no grant is held for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullDecision {
    /// Start a pull and answer "waiting".
    Start,
    /// A pull is running, or its rows are still landing: answer "waiting".
    Wait,
    /// Nothing more to ask: refuse.
    Refuse,
}

/// How long after a seat was asked the rows are given to land before the
/// answer is "not granted".
const LANDING: Duration = Duration::from_secs(20);

#[derive(Default)]
struct PullBook {
    by_key: HashMap<String, Pull>,
}

impl PullBook {
    /// Decide for `key` at `now`. `may_start` is false for a requester the
    /// node will not start an upstream pull for (load).
    fn decide(&mut self, key: &str, now: Instant, may_start: bool) -> PullDecision {
        self.by_key.retain(|_, p| match p {
            Pull::Missed(at) => now.duration_since(*at) < MISS_TTL,
            _ => true,
        });
        match self.by_key.get(key).copied() {
            Some(Pull::InFlight(_)) => PullDecision::Wait,
            Some(Pull::Asked(at)) if now.duration_since(at) < LANDING => PullDecision::Wait,
            Some(Pull::Asked(_)) => {
                // The rows had their time and nothing confers: a miss.
                self.by_key.insert(key.to_owned(), Pull::Missed(now));
                PullDecision::Refuse
            }
            Some(Pull::Missed(_)) => PullDecision::Refuse,
            None => {
                let in_flight = self.by_key.values().filter(|p| matches!(p, Pull::InFlight(_))).count();
                if !may_start || in_flight >= MAX_PULLS || self.by_key.len() >= MAX_REMEMBERED {
                    return PullDecision::Refuse;
                }
                self.by_key.insert(key.to_owned(), Pull::InFlight(now));
                PullDecision::Start
            }
        }
    }

    fn finished(&mut self, key: &str, now: Instant, asked: bool) {
        self.by_key.insert(key.to_owned(), if asked { Pull::Asked(now) } else { Pull::Missed(now) });
    }

    /// The pipeline's grant was found: it is no longer the book's business.
    fn forget(&mut self, key: &str) {
        self.by_key.remove(key);
    }
}

/// The most addresses remembered at once.
const MAX_ADDRESSES: usize = 4096;

/// Who asks, and for what: each has its own allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asks {
    /// This device's own caller, whatever it asks.
    Own,
    /// Another address, reading.
    Read,
    /// Another address, anything else: a draft, a row, a blob.
    Write,
}

/// The allowances of the module header.
///
/// Each window rolls: it begins with a request and is over when its time is.
/// Edge's base quota is not that. It refills only once a key has been QUIET
/// for the whole window, which suits a log throttle, and here it shut out an
/// address that asked every ten minutes: after 2,000 requests in all, for a
/// whole day. So the base quota refuses nobody, and its short window is only
/// how long an idle address is kept when the table is full.
struct Limits {
    own: ciris_edge::rate_limit::RateLimiter<String>,
    reads: ciris_edge::rate_limit::RateLimiter<String>,
    writes: ciris_edge::rate_limit::RateLimiter<String>,
}

impl Limits {
    fn new() -> Self {
        use ciris_edge::rate_limit::{Policy, Quota, RateLimiter};
        let rolling = |windows| RateLimiter::new(Policy::quota(u32::MAX, 60, MAX_ADDRESSES).with_long_windows(windows));
        Self {
            own: rolling([Some(Quota::new(600, 60)), None]),
            reads: rolling([Some(Quota::new(300, 60)), Some(Quota::new(50_000, 86_400))]),
            writes: rolling([Some(Quota::new(60, 60)), Some(Quota::new(2000, 86_400))]),
        }
    }

    /// One permit for `key`.
    fn allow(&mut self, key: &String, asks: Asks, now_secs: u64) -> bool {
        let limiter = match asks {
            Asks::Own => &mut self.own,
            Asks::Read => &mut self.reads,
            Asks::Write => &mut self.writes,
        };
        limiter.check_from(key, Some(key.as_str()), now_secs).is_allowed()
    }
}

#[derive(Clone)]
struct BuildsState {
    engine: Arc<Engine>,
    upstream: Arc<dyn Upstream>,
    pulls: Arc<Mutex<PullBook>>,
    limits: Arc<Mutex<Limits>>,
    /// When a build row or build blob of each version last arrived here: the
    /// old build paths show a version only once it is complete and the hold
    /// has passed since ([`crate::registry_legacy::Arrivals`]).
    arrivals: Arc<crate::registry_legacy::Arrivals>,
}

/// Who is asking, for the limiter: the caller's address
/// ([`crate::caller_address`], which reads through this node's own proxy), or
/// `unknown` where the listener did not record a peer; and whether it is this
/// device itself.
fn requester(headers: &axum::http::HeaderMap, ext: &axum::http::Extensions) -> (String, bool) {
    let peer = ext.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0.ip());
    let key = match peer {
        Some(_) => crate::caller_address::caller_address(headers, peer).to_string(),
        None => "unknown".to_owned(),
    };
    (key, crate::caller_address::is_own_device(headers, peer))
}

/// The limiter, in front of every registry route.
async fn limit(State(st): State<BuildsState>, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let (key, own) = requester(req.headers(), req.extensions());
    let asks = match *req.method() {
        _ if own => Asks::Own,
        axum::http::Method::GET | axum::http::Method::HEAD => Asks::Read,
        _ => Asks::Write,
    };
    let now_secs = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let allowed = st.limits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).allow(&key, asks, now_secs);
    if !allowed {
        let mut resp = refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "builds.rate_limited",
            "rate_limited",
            "too many requests to the build registry from this address; wait and ask again",
        );
        // A constant, never derived from the limiter's state.
        resp.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECS));
        return resp;
    }
    next.run(req).await
}

/// A refusal: the server's shape plus `refusal`, the token the tool prints.
fn refuse(code: StatusCode, reason_id: &'static str, refusal: impl Into<String>, error: impl Into<String>) -> Response {
    let refusal = refusal.into();
    let error = error.into();
    tracing::info!(status = code.as_u16(), reason_id, refusal = %refusal, "builds: refused");
    (code, Json(json!({ "error": error, "reason_id": reason_id, "refusal": refusal }))).into_response()
}

/// 202: the answer waits on rows this node does not hold yet.
fn waiting(lacks: Vec<String>) -> Response {
    (StatusCode::ACCEPTED, Json(json!({ "waiting": true, "lacks": lacks }))).into_response()
}

fn hex32(field: &'static str, s: &str) -> Result<Digest32, Response> {
    let bytes = hex::decode(s.trim()).ok().filter(|b| b.len() == 32);
    match bytes.and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()) {
        Some(d) if s.trim().bytes().all(|c| !c.is_ascii_uppercase()) => Ok(d),
        _ => Err(refuse(
            StatusCode::BAD_REQUEST,
            "builds.malformed_body",
            "malformed_body",
            format!("{field} must be 64 lowercase hex digits"),
        )),
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn root_error(what: &str, e: &RootError) -> Response {
    match e {
        RootError::Waiting { lacks, not_presentable } => {
            // Persist 63.1: held rows that can't be presented yet are waited
            // on like rows not held (as persist's own callers do), with the
            // reason each does not present logged.
            for (id, why) in not_presentable {
                tracing::info!(row = %id.hex(), reason = %why, "{what}: a held row is not presentable yet; waiting on it");
            }
            waiting(lacks.iter().chain(not_presentable.iter().map(|(id, _)| id)).map(RowId::hex).collect())
        }
        other => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "builds.store_unavailable",
            "store_unavailable",
            format!("{what}: {other}"),
        ),
    }
}

// ─── 1. the draft ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct DraftBody {
    kind: String,
    project: String,
    version: String,
    target: String,
    manifest_hash: String,
    manifest_size: u64,
    pipeline_key_id: String,
    #[serde(default)]
    cites: Vec<String>,
}

async fn draft(
    State(st): State<BuildsState>,
    headers: axum::http::HeaderMap,
    ext: axum::http::Extensions,
    body: Bytes,
) -> Response {
    let (_, own_caller) = requester(&headers, &ext);
    let req: DraftBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(StatusCode::BAD_REQUEST, "builds.malformed_body", "malformed_body", format!("the draft request: {e}"))
        }
    };
    let Some(kind) = Kind::of_token(&req.kind) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "builds.kind_unknown",
            "kind_unknown",
            format!("kind {:?}; one of build_manifest, file_manifest, build_approval", req.kind),
        );
    };
    if req.project.is_empty() || req.version.is_empty() || req.target.is_empty() {
        return refuse(StatusCode::BAD_REQUEST, "builds.malformed_body", "malformed_body", "project, version and target are required");
    }
    let Some(pen) = Pen::from_identity_ref(&req.pipeline_key_id) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "builds.malformed_body",
            "malformed_body",
            "pipeline_key_id is not an identity reference",
        );
    };
    let manifest_hash = match hex32("manifest_hash", &req.manifest_hash) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let mut cites: Vec<Digest32> = Vec::with_capacity(req.cites.len());
    for c in &req.cites {
        match hex32("cites", c) {
            Ok(d) => cites.push(d),
            Err(r) => return r,
        }
    }

    // Does a root grant held here confer this kind's scope on the pipeline,
    // for this project, and did the pipeline's owner accept it? The answer
    // carries the acceptance row the draft stands on.
    let acceptance = match st.engine.key_confers(&pen.iss, kind.scope(), Some(&req.project)).await {
        Ok(KeyConfers::Yes(_, acceptance)) => {
            st.pulls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).forget(&pen.iss);
            acceptance
        }
        Ok(KeyConfers::No(grants)) => {
            // Nothing is held about this pipeline: a node that is not a seat
            // holds a pipeline's rows only once it has asked. Ask a seat,
            // once, and answer "waiting"; the grant is judged when the rows
            // have landed.
            if grants.is_empty() {
                if let Some(waiting_for) = pull_pipeline(&st, &pen.iss, own_caller) {
                    return waiting(vec![waiting_for.to_owned()]);
                }
            }
            let why = if grants.is_empty() {
                "no grant about this pipeline is held on this node, and a seat was asked or could not be".to_owned()
            } else {
                grants
                    .iter()
                    .map(|(row, why)| format!("{}: {why:?}", row.hex()))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            return refuse(
                StatusCode::FORBIDDEN,
                "builds.pipeline_not_granted",
                "pipeline_not_granted",
                format!("no grant held here confers {} for project {:?} on {}: {why}", kind.scope(), req.project, pen.iss),
            );
        }
        Ok(KeyConfers::Waiting { lacks }) => return waiting(lacks.iter().map(RowId::hex).collect()),
        Err(e) => return root_error("read the pipeline's grant", &e),
    };
    // The bundle in force FOR THIS NODE (its reader's acknowledgements, as
    // persist 63.1 reads a manifest's `head`): the head the row names.
    let head = match bundle_in_force_for_node(&st.engine).await {
        Ok(Some(h)) => h,
        Ok(None) => return waiting(vec!["bundle".to_owned()]),
        Err(e) => return root_error("read the bundle in force for this node", &e),
    };
    let asserted_at_ms = now_ms();
    let drafted = match kind {
        Kind::Build => pr::build_manifest(
            &pen,
            &pr::BuildManifest {
                target: &req.target,
                project: &req.project,
                version: &req.version,
                manifest_hash: &manifest_hash,
                manifest_size: req.manifest_size,
                head: &head,
                stands_on: Some(&acceptance.0),
                supersedes: None,
                cites: &cites,
                asserted_at_ms,
            },
        ),
        Kind::Tree => pr::file_manifest(
            &pen,
            &pr::FileManifest {
                target: &req.target,
                project: &req.project,
                version: &req.version,
                manifest_hash: &manifest_hash,
                manifest_size: req.manifest_size,
                head: &head,
                stands_on: Some(&acceptance.0),
                cites: &cites,
                supersedes: None,
                asserted_at_ms,
            },
        ),
        Kind::Approval => {
            let [build_row] = cites.as_slice() else {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "builds.malformed_body",
                    "malformed_body",
                    "an approval cites exactly one row: the manifest row of the build the agent runs on",
                );
            };
            pr::build_approval(
                &pen,
                &pr::BuildApproval {
                    target: &req.target,
                    tree_hash: &manifest_hash,
                    head: &head,
                    stands_on: &acceptance.0,
                    build_row,
                    asserted_at_ms,
                },
            )
        }
    };
    match drafted {
        Ok(d) => (StatusCode::OK, Json(d.to_json())).into_response(),
        Err(e) => refuse(StatusCode::BAD_REQUEST, "builds.draft_refused", "draft_refused", e.to_string()),
    }
}

/// Decide and, where it is time, start the pull of `pipeline`'s rows from a
/// seat. `Some(what)` when the draft should answer "waiting" on it.
fn pull_pipeline(st: &BuildsState, pipeline: &str, own_caller: bool) -> Option<&'static str> {
    // Under load, only this device's own callers start an upstream pull.
    let may_start = own_caller || crate::edge_hooks::current() == crate::edge_hooks::LoadPressure::Normal;
    let decision = st
        .pulls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .decide(pipeline, Instant::now(), may_start);
    match decision {
        PullDecision::Refuse => None,
        PullDecision::Wait => Some("pipeline_rows"),
        PullDecision::Start => {
            let (upstream, pulls, key) = (Arc::clone(&st.upstream), Arc::clone(&st.pulls), pipeline.to_owned());
            tokio::spawn(async move {
                let asked = match upstream.rows_about(&key).await {
                    Ok(()) => {
                        tracing::info!(pipeline = %key, "builds: asked a seat for the rows about a pipeline");
                        true
                    }
                    Err(e) => {
                        tracing::info!(pipeline = %key, error = %e, "builds: no seat could be asked about a pipeline");
                        false
                    }
                };
                pulls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).finished(&key, Instant::now(), asked);
            });
            Some("pipeline_rows")
        }
    }
}

// ─── 2. the statement ───────────────────────────────────────────────────────

#[derive(Deserialize)]
struct StatementBody {
    statement: String,
}

async fn register(State(st): State<BuildsState>, body: Bytes) -> Response {
    let req: StatementBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(StatusCode::BAD_REQUEST, "builds.malformed_body", "malformed_body", format!("the statement request: {e}"))
        }
    };
    let Ok(statement) = hex::decode(req.statement.trim()) else {
        return refuse(StatusCode::BAD_REQUEST, "builds.malformed_body", "malformed_body", "statement must be hex");
    };
    let row = match ciris_persist::ask::rows::decode_statement(&statement) {
        Ok(r) => r,
        Err(why) => {
            return refuse(StatusCode::BAD_REQUEST, "builds.not_a_statement", "not_a_statement", format!("the statement does not decode: {why}"))
        }
    };
    let Some(kind) = kind_of(&row) else {
        return refuse(
            StatusCode::FORBIDDEN,
            "builds.not_a_build_row",
            "not_a_build_row",
            format!("a row of family {:?} is not a build manifest, a file-tree manifest or an approval", row.family),
        );
    };
    let outcome = match st.engine.put_edition2_statement(&statement, None).await {
        Ok(o) => o,
        Err(e) => {
            return refuse(StatusCode::FORBIDDEN, "builds.statement_refused", e.kind().to_string(), format!("the statement door refused the row: {e}"))
        }
    };
    // A build row this node did not hold is an arrival for its version: the
    // old build paths wait the hold after it (crate::registry_legacy). A
    // repeat of a row already held is not one, by the door's own word.
    if kind == Kind::Build && statement_was_new(&outcome) {
        let member = |k: &str| {
            row.payload
                .get_text("build")
                .and_then(|b| b.get_text(k))
                .and_then(ciris_verify_core::cde::Value::as_text)
        };
        match (member("project"), member("version")) {
            // Only a pipeline that is not plainly ungranted moves the clock:
            // the door admits any validly signed row.
            (Some(project), Some(version)) => {
                if crate::registry_legacy::pipeline_not_ungranted(&st.engine, &row.iss, project).await {
                    st.arrivals.record(project, version);
                }
            }
            _ => tracing::warn!(row = %row.row_id.hex(), "builds: a new build row names no project and version; no arrival was recorded for it"),
        }
    }
    crate::mesh_runtime::wake_store().await;
    tracing::info!(row = %row.row_id.hex(), kind = kind.token(), pipeline = %row.iss, "builds: a row was registered");
    (
        StatusCode::CREATED,
        Json(json!({ "row_id": row.row_id.hex(), "kind": kind.token() })),
    )
        .into_response()
}

// ─── 3. the blob ────────────────────────────────────────────────────────────

/// The kind of the held row `row`, read off its held statement.
async fn held_kind(engine: &Engine, row: &RowId) -> Result<Option<Kind>, Response> {
    let voices = engine.federation_directory().edition2_voices(row).await.map_err(|e| {
        refuse(StatusCode::SERVICE_UNAVAILABLE, "builds.store_unavailable", "store_unavailable", format!("read the row: {e}"))
    })?;
    let Some(statement) = voices.first() else {
        return Ok(None);
    };
    Ok(ciris_persist::ask::rows::decode_statement(statement).ok().and_then(|r| kind_of(&r)))
}

/// Did the statement door keep a statement it did not hold? Its own word
/// (`new`), for every outcome that carries one.
fn statement_was_new(outcome: &ciris_persist::federation::edition2::ingest::StatementOutcome) -> bool {
    use ciris_persist::federation::edition2::ingest::StatementOutcome as O;
    matches!(
        outcome,
        O::KeyPlane { new: true, .. } | O::Voice { new: true, .. } | O::Row { new: true, .. } | O::Pending { new: true, .. }
    )
}

/// The signer (`iss`) of the held row `row`, read off its held statement.
pub(crate) async fn held_iss(engine: &Engine, row: &RowId) -> Option<String> {
    let voices = engine.federation_directory().edition2_voices(row).await.ok()?;
    let statement = voices.first()?;
    ciris_persist::ask::rows::decode_statement(statement).ok().map(|r| r.iss)
}

/// The kind of a decoded row, by its payload's `dimension`.
fn kind_of(row: &ciris_persist::federation::edition2::door::AdmittedRow) -> Option<Kind> {
    row.payload
        .get_text("dimension")
        .and_then(ciris_verify_core::cde::Value::as_text)
        .and_then(Kind::of_dimension)
}

/// Persist's token where the bytes offered are for a row this node holds as
/// withdrawn (63.4.0).
pub(crate) const ROW_WITHDRAWN: &str = "row_withdrawn";

fn blob_plane_error(e: &BlobPlaneError) -> Response {
    match e {
        BlobPlaneError::Waiting { lacks } => waiting(lacks.iter().map(RowId::hex).collect()),
        // The pipeline withdrew the row: its bytes are not kept, now or on a
        // second try (Persist 63.4.0's byte doors). Final, so not a 503.
        BlobPlaneError::Directory(ciris_persist::federation::Error::PurgeRefused { token, .. }) if *token == ROW_WITHDRAWN => refuse(
            StatusCode::GONE,
            "builds.row_withdrawn",
            ROW_WITHDRAWN,
            "this row was withdrawn by its pipeline; this node keeps no blob for it",
        ),
        other => refuse(StatusCode::SERVICE_UNAVAILABLE, "builds.store_unavailable", "store_unavailable", other.to_string()),
    }
}

async fn put_manifest(State(st): State<BuildsState>, Path((row_hex, leaf)): Path<(String, String)>, body: Bytes) -> Response {
    if leaf != "manifest" {
        return refuse(StatusCode::NOT_FOUND, "builds.no_such_route", "no_such_route", "PUT /v1/builds/{row_id}/manifest");
    }
    let row = match hex32("row_id", &row_hex) {
        Ok(d) => RowId(d),
        Err(r) => return r,
    };
    if body.is_empty() {
        return refuse(StatusCode::BAD_REQUEST, "builds.malformed_body", "malformed_body", "the blob is empty");
    }
    // The store keeps a blob inline only up to its cap (1 MiB until chunked
    // blobs exist), while the route takes a tree up to 8 MiB: refuse here by
    // name, not with the store's failure (CIRISServer#1074).
    if body.len() > MAX_STORED_BLOB_BYTES {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "builds.blob_too_large",
            "blob_too_large",
            format!("the blob is {} bytes; this node keeps a manifest blob of at most {MAX_STORED_BLOB_BYTES} bytes", body.len()),
        );
    }
    if !crate::disk_watch::room_for(body.len() as u64) {
        return refuse(StatusCode::INSUFFICIENT_STORAGE, "builds.disk_full", "disk_full", "this node's disk has no room for the blob");
    }
    let kind = match held_kind(&st.engine, &row).await {
        Ok(Some(k)) => k,
        Ok(None) => {
            return refuse(StatusCode::NOT_FOUND, "builds.no_row", "no_row", "no build, file-tree or approval row is held under that id; post the statement first")
        }
        Err(r) => return r,
    };
    let held = |address: [u8; 32], already: bool| {
        (
            StatusCode::OK,
            Json(json!({ "row_id": row.hex(), "manifest_hash": hex::encode(address), "held": true, "already_held": already })),
        )
            .into_response()
    };
    match kind {
        Kind::Build => match st.engine.put_build_manifest_bytes(&row, &body).await {
            Ok(PutOutcome::Stored(a)) => {
                // A blob this node did not hold is an arrival for its
                // version (a blob already held is not: anyone can re-send
                // one). The blob was just checked against its row, so it
                // decodes and names the row's project and version.
                match ciris_verify_core::edition2::build_manifest::decode(&body) {
                    Ok(m) => {
                        // As for a row: only for a pipeline not plainly
                        // ungranted (the row's signer).
                        let granted = match held_iss(&st.engine, &row).await {
                            Some(iss) => crate::registry_legacy::pipeline_not_ungranted(&st.engine, &iss, &m.project).await,
                            None => true,
                        };
                        if granted {
                            st.arrivals.record(&m.project, &m.version);
                        }
                    }
                    Err(e) => tracing::warn!(row = %row.hex(), error = ?e, "builds: a kept build blob does not decode; no arrival was recorded for it"),
                }
                held(a, false)
            }
            Ok(PutOutcome::AlreadyHeld(a)) => held(a, true),
            Ok(PutOutcome::NotTheAddress) => refuse(
                StatusCode::FORBIDDEN,
                "builds.manifest_hash_mismatch",
                "manifest_hash_mismatch",
                "the bytes do not hash to the manifest_hash the row names",
            ),
            Ok(PutOutcome::NoFileRow) => refuse(StatusCode::NOT_FOUND, "builds.no_row", "no_row", "the row is not a held build manifest row"),
            Ok(PutOutcome::ChunkedNotServed) => refuse(StatusCode::FORBIDDEN, "builds.chunked_not_served", "chunked_not_served", "a chunked blob is not kept here"),
            Err(e) => blob_plane_error(&e),
        },
        Kind::Tree => match st.engine.put_file_tree_bytes(&row, &body).await {
            Ok(TreePutOutcome::Stored(a)) => held(a, false),
            Ok(TreePutOutcome::AlreadyHeld(a)) => held(a, true),
            Ok(TreePutOutcome::NoTreeRow) => refuse(StatusCode::NOT_FOUND, "builds.no_row", "no_row", "the row is not a held file-tree row Verify reads as valid"),
            Ok(TreePutOutcome::Refused(token)) => {
                refuse(StatusCode::FORBIDDEN, "builds.tree_blob_refused", token, "Verify's check of the tree blob against its row refused it")
            }
            Err(e) => blob_plane_error(&e),
        },
        // An approval names the tree blob by digest and keeps none of its own:
        // the blob is put with the tree row. The upload is answered by
        // whether that blob is held.
        //
        // Persist promises no order between an approval and the file-tree
        // row it cites (both travel as separate rows at federation), so a
        // node may hold the approval before the tree row, and longer before
        // the tree blob. That is a wait, never a refusal (CIRISServer#1074):
        // 202 with what it lacks. Only Verify's own refusal of the approval
        // is answered as one.
        Kind::Approval => match st.engine.approval_standing(&row).await {
            Ok(a) => {
                let waits: Vec<&str> = a.standing.waiting.iter().map(|w| w.token()).collect();
                match approval_put(a.blob_held, a.standing.refusal.as_ref().map(|r| r.token()), &waits) {
                    ApprovalPut::Held => held(a.standing.manifest_hash.unwrap_or_default(), true),
                    ApprovalPut::Refused(token) => refuse(
                        StatusCode::FORBIDDEN,
                        "builds.approval_refused",
                        token,
                        "Verify refused this approval; it does not stand on this node",
                    ),
                    ApprovalPut::Waiting(lacks) => waiting(lacks),
                }
            }
            Err(e) => root_error("read the approval", &e),
        },
    }
}

// ─── 4. the read-back ───────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ReadBackQuery {
    target: Option<String>,
}

/// One row of the read-back: Verify's verdict in the words the tool reads.
fn row_json(kind: Kind, row: &RowId, s: &BuildStanding, blob_held: bool) -> serde_json::Value {
    let mut v = json!({
        "row_id": row.hex(),
        "kind": kind.token(),
        "stands": s.stands,
        "blob_held": blob_held,
        "project": s.manifest_project,
        "version": s.manifest_version,
        "target": s.manifest_target,
        "pipeline": s.manifest_pipeline,
        "manifest_hash": s.manifest_hash.map(hex::encode),
    });
    if let Some(r) = &s.refusal {
        v["refusal"] = json!(r.token());
    } else if !s.stands {
        v["lacks"] = json!(lacks_of(s, blob_held));
        v["waiting"] = json!(true);
    }
    v
}

/// What a row that is not refused and does not stand waits on, in the
/// tokens the tool prints. Never empty, so a reader never takes "not yet"
/// for "never": `blob` where the blob is not held, `standing` where Verify
/// names nothing.
fn lacks_of(s: &BuildStanding, blob_held: bool) -> Vec<String> {
    let waits: Vec<&str> = s.waiting.iter().map(|w| w.token()).collect();
    lacks_from(&waits, blob_held)
}

/// [`lacks_of`] over Verify's wait tokens.
fn lacks_from(waits: &[&str], blob_held: bool) -> Vec<String> {
    let mut lacks: Vec<String> = waits.iter().map(|w| (*w).to_owned()).collect();
    if !blob_held && !lacks.iter().any(|l| l == "blob") {
        lacks.push("blob".to_owned());
    }
    if lacks.is_empty() {
        lacks.push("standing".to_owned());
    }
    lacks
}

/// What `PUT /v1/builds/{row}/manifest` answers for an approval row, which
/// keeps no blob of its own (CIRISServer#1074).
#[derive(Debug, PartialEq, Eq)]
enum ApprovalPut {
    /// The tree blob it names is held here: 200, `already_held`.
    Held,
    /// Verify refuses the approval: 403 with Verify's token.
    Refused(String),
    /// Its file-tree row or tree blob has not arrived (Persist promises no
    /// order between the two rows): 202 with what it lacks, never a refusal.
    Waiting(Vec<String>),
}

fn approval_put(blob_held: bool, refusal: Option<String>, waits: &[&str]) -> ApprovalPut {
    match (blob_held, refusal) {
        (true, _) => ApprovalPut::Held,
        (false, Some(token)) => ApprovalPut::Refused(token),
        (false, None) => ApprovalPut::Waiting(lacks_from(waits, false)),
    }
}

async fn read_back(
    State(st): State<BuildsState>,
    Path((project, version)): Path<(String, String)>,
    Query(q): Query<ReadBackQuery>,
) -> Response {
    let target = q.target.as_deref().filter(|t| !t.is_empty());
    let mut rows: Vec<serde_json::Value> = Vec::new();
    let mut tree_hashes: Vec<Digest32> = Vec::new();
    match st.engine.builds_of(&project, &version, target).await {
        Ok(list) => rows.extend(list.iter().map(|e| row_json(Kind::Build, &e.row, &e.standing, e.blob_held))),
        Err(e) => return root_error("read the build rows", &e),
    }
    match st.engine.file_trees_of(&project, &version, target).await {
        Ok(list) => {
            for e in &list {
                if let Some(h) = e.standing.manifest_hash {
                    tree_hashes.push(h);
                }
                rows.push(row_json(Kind::Tree, &e.row, &e.standing, e.blob_held));
            }
        }
        Err(e) => return root_error("read the file-tree rows", &e),
    }
    // Approvals carry no project or version: they are found by the tree blob
    // they name, among the approval rows held for the target.
    if let (Some(target), false) = (target, tree_hashes.is_empty()) {
        match approvals_of(&st.engine, target, &tree_hashes).await {
            Ok(list) => rows.extend(list),
            Err(r) => return r,
        }
    }
    (StatusCode::OK, Json(json!({ "project": project, "version": version, "target": target, "rows": rows }))).into_response()
}

/// The approval rows held for `target` that name one of `tree_hashes`.
async fn approvals_of(engine: &Engine, target: &str, tree_hashes: &[Digest32]) -> Result<Vec<serde_json::Value>, Response> {
    let dim = format!("agent_files:build:{target}:v1");
    let Some(family) = ciris_persist::federation::edition2::emit::family_of_dimension(&dim) else {
        return Ok(Vec::new());
    };
    let dir = engine.federation_directory();
    let ids = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &family).await.map_err(|e| {
        refuse(StatusCode::SERVICE_UNAVAILABLE, "builds.store_unavailable", "store_unavailable", format!("read the approval rows: {e}"))
    })?;
    let mut out = Vec::new();
    for id in ids {
        // The family holds every `agent_files:*` row; only this target's
        // approvals are read.
        match held_dimension(engine, &id).await? {
            Some(d) if d == dim => {}
            _ => continue,
        }
        match engine.approval_standing(&id).await {
            Ok(a) => {
                if a.standing.manifest_hash.is_some_and(|h| tree_hashes.contains(&h)) {
                    out.push(row_json(Kind::Approval, &a.row, &a.standing, a.blob_held));
                }
            }
            // A row of the family not held as a row (or waiting on one): not
            // an approval this read can name yet.
            Err(RootError::Waiting { .. }) => {}
            Err(e) => return Err(root_error("read an approval", &e)),
        }
    }
    Ok(out)
}

/// The `dimension` of the held row `row`, where it is held and decodes.
async fn held_dimension(engine: &Engine, row: &RowId) -> Result<Option<String>, Response> {
    let voices = engine.federation_directory().edition2_voices(row).await.map_err(|e| {
        refuse(StatusCode::SERVICE_UNAVAILABLE, "builds.store_unavailable", "store_unavailable", format!("read the row: {e}"))
    })?;
    Ok(voices.first().and_then(|st| {
        ciris_persist::ask::rows::decode_statement(st).ok().and_then(|r| {
            r.payload
                .get_text("dimension")
                .and_then(ciris_verify_core::cde::Value::as_text)
                .map(str::to_owned)
        })
    }))
}

/// The build registry's routes. Public: a row's signature and the pipeline's
/// grant are the authority, not the caller. With no home: the record of
/// build arrivals is kept in memory only.
pub fn router(engine: Arc<Engine>) -> Router {
    let upstream = Arc::new(SeatsUpstream { engine: Arc::clone(&engine) });
    router_with(engine, upstream)
}

/// [`router`] on a node's home, over the node's one record of build
/// arrivals (`crate::registry_legacy::Arrivals`, opened under the node's
/// data dir): the same record the serve node's blob catch-up stamps when a
/// pulled build blob lands ([`crate::registry_blobs`], CIRISServer#1074).
pub fn router_in(engine: Arc<Engine>, arrivals: Arc<crate::registry_legacy::Arrivals>) -> Router {
    let upstream = Arc::new(SeatsUpstream { engine: Arc::clone(&engine) });
    router_on(engine, upstream, arrivals)
}

/// [`router`] with the upstream named by the caller (tests).
pub fn router_with(engine: Arc<Engine>, upstream: Arc<dyn Upstream>) -> Router {
    router_with_parts(engine, upstream, None, crate::registry_legacy::wall_clock())
}

/// [`router`] with every part named: the upstream, where the record of
/// build arrivals is kept (`None`: in memory), and the clock it is stamped
/// and read with (a test moves time with it).
pub fn router_with_parts(
    engine: Arc<Engine>,
    upstream: Arc<dyn Upstream>,
    kept: Option<crate::own_facts::kept::Kept>,
    clock: crate::registry_legacy::Clock,
) -> Router {
    router_on(engine, upstream, crate::registry_legacy::Arrivals::open(kept, clock))
}

/// The routes over a given record of build arrivals.
fn router_on(engine: Arc<Engine>, upstream: Arc<dyn Upstream>, arrivals: Arc<crate::registry_legacy::Arrivals>) -> Router {
    let state = BuildsState {
        engine,
        upstream,
        pulls: Arc::new(Mutex::new(PullBook::default())),
        limits: Arc::new(Mutex::new(Limits::new())),
        arrivals,
    };
    // The registry's old read paths, answered from the same rows
    // (crate::registry_legacy), behind the same limiter.
    let legacy = {
        use crate::registry_legacy as l;
        let e = |st: &BuildsState| Arc::clone(&st.engine);
        let (e1, e2, e3, e4, e5, e6) = (e(&state), e(&state), e(&state), e(&state), e(&state), e(&state));
        let (a3, a4, a5) = (Arc::clone(&state.arrivals), Arc::clone(&state.arrivals), Arc::clone(&state.arrivals));
        Router::new()
            .route("/v1/builds/{version}", get(move |p, q| l::build_by_version(e1, p, q)))
            .route("/v1/builds/hash/{hash}", get(move |p| l::build_by_hash(e2, p)))
            .route("/v1/verify/binary-manifest/{version}", get(move |p, q| l::binary_manifest(e3, a3, p, q)))
            .route("/v1/verify/function-manifest/{version}/{target}", get(move |p, q| l::function_manifest(e4, a4, p, q)))
            .route("/v1/verify/function-manifests/{version}", get(move |p, q| l::function_manifest_targets(e5, a5, p, q)))
            .route("/v1/verify/key/{fingerprint}", get(move |p| l::verify_key(e6, p)))
            .route("/v1/revocation/{id}", get(l::revocation))
    };
    Router::new()
        .route("/v1/builds/draft", post(draft))
        .route("/v1/builds", post(register))
        .route("/v1/builds/{a}/{b}", get(read_back).put(put_manifest))
        .layer(DefaultBodyLimit::max(MAX_BLOB_BYTES + 4096))
        .with_state(state.clone())
        .merge(legacy)
        .layer(axum::middleware::from_fn_with_state(state, limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_kinds_round_trip_their_wire_words() {
        for k in [Kind::Build, Kind::Tree, Kind::Approval] {
            assert_eq!(Kind::of_token(k.token()), Some(k));
        }
        assert_eq!(Kind::of_token("build"), None);
    }

    #[test]
    fn a_dimension_names_its_kind_and_no_other_dimension_does() {
        assert_eq!(Kind::of_dimension("provenance:build_manifest:x86_64-unknown-linux-gnu:v1"), Some(Kind::Build));
        assert_eq!(Kind::of_dimension("provenance:file_manifest:python-source-tree:v1"), Some(Kind::Tree));
        assert_eq!(Kind::of_dimension("agent_files:build:python-source-tree:v1"), Some(Kind::Approval));
        // Another kind of the approval's family is not a build approval.
        assert_eq!(Kind::of_dimension("agent_files:runtime:python-source-tree:v1"), None);
        // A family id is not a dimension, and a dimension needs its target.
        assert_eq!(Kind::of_dimension("agent_files:.kind:.platform_or_target"), None);
        assert_eq!(Kind::of_dimension("provenance:build_manifest::v1"), None);
        assert_eq!(Kind::of_dimension("trust:accepts:v1"), None);
        assert_eq!(Kind::of_dimension("key:record"), None);
    }

    #[test]
    fn a_pipeline_nothing_is_held_about_is_pulled_once_then_waited_on_then_missed() {
        let mut book = PullBook::default();
        let t0 = Instant::now();
        assert_eq!(book.decide("p", t0, true), PullDecision::Start);
        // While the pull runs, and while its rows land, the answer is "wait".
        assert_eq!(book.decide("p", t0 + Duration::from_secs(1), true), PullDecision::Wait);
        book.finished("p", t0 + Duration::from_secs(2), true);
        assert_eq!(book.decide("p", t0 + Duration::from_secs(5), true), PullDecision::Wait);
        // The rows had their time and nothing confers: refused, and not pulled again.
        let late = t0 + Duration::from_secs(2) + LANDING;
        assert_eq!(book.decide("p", late, true), PullDecision::Refuse);
        assert_eq!(book.decide("p", late + Duration::from_secs(60), true), PullDecision::Refuse);
        // The miss ages out and the pipeline may be asked about again.
        assert_eq!(book.decide("p", late + MISS_TTL, true), PullDecision::Start);
    }

    #[test]
    fn a_seat_that_could_not_be_asked_is_a_miss_at_once() {
        let mut book = PullBook::default();
        let t0 = Instant::now();
        assert_eq!(book.decide("p", t0, true), PullDecision::Start);
        book.finished("p", t0, false);
        assert_eq!(book.decide("p", t0 + Duration::from_secs(1), true), PullDecision::Refuse);
    }

    #[test]
    fn pulls_are_capped_on_the_node_and_not_started_under_load() {
        let mut book = PullBook::default();
        let t0 = Instant::now();
        for i in 0..MAX_PULLS {
            assert_eq!(book.decide(&format!("p{i}"), t0, true), PullDecision::Start);
        }
        // The ninth distinct pipeline starts nothing and is not remembered.
        assert_eq!(book.decide("one-more", t0, true), PullDecision::Refuse);
        book.finished("p0", t0, true);
        assert_eq!(book.decide("one-more", t0, true), PullDecision::Start);
        // A requester the node will not pull for starts nothing.
        assert_eq!(PullBook::default().decide("p", t0, false), PullDecision::Refuse);
    }

    #[test]
    fn a_minute_holds_sixty_uploads_three_hundred_reads_and_six_hundred_of_this_device() {
        let mut l = Limits::new();
        let stranger = "203.0.113.7".to_owned();
        let me = "127.0.0.1".to_owned();
        let now = 1_000_000;
        assert_eq!((0..61).filter(|_| l.allow(&stranger, Asks::Write, now)).count(), 60);
        // Reading is not charged for the uploads, nor the other way round.
        assert_eq!((0..301).filter(|_| l.allow(&stranger, Asks::Read, now)).count(), 300);
        assert_eq!((0..601).filter(|_| l.allow(&me, Asks::Own, now)).count(), 600);
        // Another unknown address is not charged for the first one.
        assert!(l.allow(&"198.51.100.9".to_owned(), Asks::Read, now));
        assert!(l.allow(&"198.51.100.9".to_owned(), Asks::Write, now));
    }

    /// How many of one address's requests are refused, one every `every`
    /// seconds for `for_secs`.
    fn refused(asks: Asks, every: u64, for_secs: u64) -> usize {
        let mut l = Limits::new();
        let who = "203.0.113.7".to_owned();
        (0..for_secs / every).filter(|i| !l.allow(&who, asks, 1_000_000 + i * every)).count()
    }

    #[test]
    fn who_asks_now_and_then_is_never_shut_out() {
        for asks in [Asks::Read, Asks::Write] {
            // Every ten minutes for thirty days: 4,320 requests, 144 a day.
            assert_eq!(refused(asks, 600, 30 * 86_400), 0);
            // Every ten seconds for an hour: six a minute.
            assert_eq!(refused(asks, 10, 3600), 0);
            // An assistant's first minutes, as the public nodes' logs of
            // 2026-12-26 show them: 68 requests in about 150 seconds. The
            // last eight were refused to every address that did it.
            assert_eq!(refused(asks, 2, 136), 0);
        }
        // Forty assistants that are always on, behind one address: 36,000
        // reads a day (one asks about 900 times). A read every two seconds is
        // more than that, for a week.
        assert_eq!(refused(Asks::Read, 2, 7 * 86_400), 0);
    }

    #[test]
    fn a_days_allowance_is_new_the_next_day() {
        let day = |l: &mut Limits, asks, every: u64, d: u64| {
            let who = "203.0.113.7".to_owned();
            (0..86_400 / every).filter(|i| l.allow(&who, asks, 1_000_000 + d * 86_400 + i * every)).count()
        };
        // An upload every thirty seconds is 2,880 a day, a read every second
        // 86,400.
        let mut l = Limits::new();
        assert_eq!([0, 1, 2].map(|d| day(&mut l, Asks::Write, 30, d)), [2000; 3]);
        assert_eq!([0, 1, 2].map(|d| day(&mut l, Asks::Read, 1, d)), [50_000; 3]);
    }

    #[test]
    fn many_addresses_in_one_day_shut_out_no_new_one() {
        let mut l = Limits::new();
        // Ten thousand addresses, one request each, spread over a day.
        let refused = (0..10_000_u64).filter(|i| !l.allow(&format!("a{i}"), Asks::Read, 1_000_000 + i * 8)).count();
        assert_eq!(refused, 0);
    }

    #[test]
    fn an_approval_whose_tree_has_not_arrived_waits_and_only_verify_refuses_it() {
        // The tree blob is held: the approval's upload is answered as held.
        assert_eq!(approval_put(true, None, &[]), ApprovalPut::Held);
        // Neither the cited file-tree row nor its blob has arrived (Persist
        // promises no order): a wait naming what it lacks, never a refusal.
        assert_eq!(approval_put(false, None, &["cited"]), ApprovalPut::Waiting(vec!["cited".into(), "blob".into()]));
        assert_eq!(approval_put(false, None, &["blob"]), ApprovalPut::Waiting(vec!["blob".into()]));
        assert_eq!(approval_put(false, None, &[]), ApprovalPut::Waiting(vec!["blob".into()]));
        // Verify's own refusal is the only refusal.
        assert_eq!(
            approval_put(false, Some("approval_statement_invalid:x".into()), &[]),
            ApprovalPut::Refused("approval_statement_invalid:x".into())
        );
    }

    #[test]
    fn a_row_that_waits_always_says_on_what() {
        assert_eq!(lacks_from(&[], true), vec!["standing".to_owned()]);
        assert_eq!(lacks_from(&[], false), vec!["blob".to_owned()]);
        assert_eq!(lacks_from(&["grant", "blob"], false), vec!["grant".to_owned(), "blob".to_owned()]);
    }

    #[test]
    fn a_digest_is_64_lowercase_hex_digits() {
        assert!(hex32("x", &"ab".repeat(32)).is_ok());
        assert!(hex32("x", &"AB".repeat(32)).is_err());
        assert!(hex32("x", "abcd").is_err());
        assert!(hex32("x", &"zz".repeat(32)).is_err());
    }
}

/// The bundle in force for this node's reader (`ask::root::in_force` with
/// `Engine::node_root_reader`), its object id; `None` where none or several
/// heads are in force. What a manifest or a pipeline grant this node drafts
/// names as its `head` (persist 63.1).
///
/// # Errors
/// The root lane's read.
pub async fn bundle_in_force_for_node(engine: &Engine) -> Result<Option<[u8; 32]>, ciris_persist::ask::root::RootError> {
    let reader = engine.node_root_reader().await?;
    let dir = engine.federation_directory();
    let r = ciris_persist::ask::root::in_force(dir.as_ref(), reader.as_ref(), None).await?;
    Ok(r.bundle.map(|b| b.0))
}
