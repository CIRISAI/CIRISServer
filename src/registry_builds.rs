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
//! Not in this slice: read-through to a seat for a row asked by id, the tree
//! blob fetch and cache budget (persist 62.11), and the per-requester limits
//! (edge's `rate_limit`). Until those land this is a registry for rows put
//! on this node.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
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

#[derive(Clone)]
struct BuildsState {
    engine: Arc<Engine>,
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
        RootError::Waiting { lacks } => waiting(lacks.iter().map(RowId::hex).collect()),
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

async fn draft(State(st): State<BuildsState>, body: Bytes) -> Response {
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
        Ok(KeyConfers::Yes(_, acceptance)) => acceptance,
        Ok(KeyConfers::No(grants)) => {
            let why = if grants.is_empty() {
                "no grant about this pipeline is held on this node".to_owned()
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
    // The bundle in force: the head the row names.
    let head = match st.engine.genesis_in_force().await {
        Ok(g) => match g.head {
            Some(h) => h.object_id,
            None => return waiting(vec!["bundle".to_owned()]),
        },
        Err(e) => {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "builds.store_unavailable", "store_unavailable", format!("read the genesis in force: {e}"))
        }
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
    if let Err(e) = st.engine.put_edition2_statement(&statement, None).await {
        return refuse(StatusCode::FORBIDDEN, "builds.statement_refused", e.kind().to_string(), format!("the statement door refused the row: {e}"));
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

/// The kind of a decoded row, by its payload's `dimension`.
fn kind_of(row: &ciris_persist::federation::edition2::door::AdmittedRow) -> Option<Kind> {
    row.payload
        .get_text("dimension")
        .and_then(ciris_verify_core::cde::Value::as_text)
        .and_then(Kind::of_dimension)
}

fn blob_plane_error(e: &BlobPlaneError) -> Response {
    match e {
        BlobPlaneError::Waiting { lacks } => waiting(lacks.iter().map(RowId::hex).collect()),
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
            Ok(PutOutcome::Stored(a)) => held(a, false),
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
        Kind::Approval => match st.engine.approval_standing(&row).await {
            Ok(a) if a.blob_held => {
                let address = a.standing.manifest_hash.unwrap_or_default();
                held(address, true)
            }
            Ok(_) => refuse(
                StatusCode::CONFLICT,
                "builds.tree_blob_not_held",
                "tree_blob_not_held",
                "the tree blob this approval names is not held here; register the file-tree row and put its blob first",
            ),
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
        // Nothing refused and it does not stand: it waits. Always state what
        // on, so a reader never takes "not yet" for "never".
        let mut lacks: Vec<String> = s.waiting.iter().map(|w| w.token().to_owned()).collect();
        if !blob_held && !lacks.iter().any(|l| l == "blob") {
            lacks.push("blob".to_owned());
        }
        if lacks.is_empty() {
            lacks.push("standing".to_owned());
        }
        v["lacks"] = json!(lacks);
        v["waiting"] = json!(true);
    }
    v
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
/// grant are the authority, not the caller.
pub fn router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/builds/draft", post(draft))
        .route("/v1/builds", post(register))
        .route("/v1/builds/{a}/{b}", get(read_back).put(put_manifest))
        .layer(DefaultBodyLimit::max(MAX_BLOB_BYTES + 4096))
        .with_state(BuildsState { engine })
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
    fn a_digest_is_64_lowercase_hex_digits() {
        assert!(hex32("x", &"ab".repeat(32)).is_ok());
        assert!(hex32("x", &"AB".repeat(32)).is_err());
        assert!(hex32("x", "abcd").is_err());
        assert!(hex32("x", &"zz".repeat(32)).is_err());
    }
}
