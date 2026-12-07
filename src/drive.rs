//! 0.6 rev 17 (CIRISServer#897/#898): what is left of the 0.5 drive module.
//!
//! The 0.5 drive (one door for self/family/community files over edge's
//! `ScopeRoom` and persist's group content store) used APIs edge 47 and
//! persist 62 do not have; every handler was a rev1 stub. Its routes moved to
//! `crate::communities` over the 0.6 rooms (`/v1/drive`, `/v1/notes`,
//! `/v1/files*`: a file is a `file:v1` row in one of the person's rooms). What
//! stays here is the public render policy (`GET /v1/media/policy`) and the
//! size constants `media_gate` reports.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};

/// **The largest file this node reads WHOLE: persist's chunk-DAG whole-read
/// cap (64 MiB).**
///
/// Since 0.5.218 this bounds only the paths that must hold a file in memory:
/// the JSON read `GET /v1/files/{id}` (it base64s the bytes into one JSON
/// value), the JSON upload form (it arrives as one base64 string), a
/// multipart upload that declares no `size` (the node cannot declare a length
/// to the seal it does not know, so it collects the part — up to this — and
/// declares what it collected), and the plaintext digest on `/meta`. Every
/// other path streams: a multipart upload WITH `size` seals through edge's
/// `files::publish_stream` chunk by chunk ([`STREAMED_FILE_CEILING`]), `?raw=1`
/// serves a file above this through `FileRow::chunks()` and any `Range`
/// through `FileRow::open_range` windows, and `move` above it re-seals from
/// the source's chunk walk.
///
/// Before 0.5.218 this was one number for both directions ON PURPOSE — an
/// upload above it would seal but could not be read back whole, so the node
/// refused to accept what it could not give back the same way. Edge v36.1.0
/// (CIRISEdge#737 / #744) removed the reason: there is now a way back for
/// every size the way in accepts.
pub const WHOLE_READ_CAP: usize =
    crate::gone::persist::federation::chunk_dag_cascade::DAG_WHOLE_READ_CAP_BYTES as usize;

/// The request-body ceiling for the JSON upload form: the cap, as base64 (the
/// JSON form inflates by 4/3), plus 1 MiB for the form's other members. The
/// JSON form cannot stream — its bytes are one string value, and serde needs
/// the value whole — so it keeps the whole-read cap. Enforced by the upload
/// handlers themselves (they read the raw body so the multipart form can
/// stream), and applied to `POST /v1/files` and `PUT /v1/files/{id}` ONLY —
/// every other route keeps axum's 2 MB default, which is the right size for
/// JSON.
pub const UPLOAD_BODY_LIMIT: usize = WHOLE_READ_CAP.div_ceil(3) * 4 + 1024 * 1024;

/// **The largest single file this node takes through the streamed upload:
/// edge's stated single-file ceiling, ~2.5 GiB.**
///
/// Edge v36.0.0's release notes (#744): "one file maxes out near 2.5 GiB
/// because persist stores the sealed manifest inline under its 1 MiB cap
/// (CIRISPersist#954, persist v52)". Edge exports no constant for it — the
/// limit is an emergent property of the manifest's size, not a check anyone
/// makes — so this node states it, at edge's number, and refuses above it by
/// name (`drive.too_large`, 413) before a byte is sealed, rather than
/// streaming 2.6 GiB to a manifest persist then refuses as a 500. A file
/// within a few MiB BELOW it may still meet persist's manifest cap and answer
/// `drive.publish_failed`; edge measured 2 GiB end to end. Raise it when this
/// node adopts persist v52 (edge v37).
pub const STREAMED_FILE_CEILING: u64 = 2560 * 1024 * 1024;

/// The request-body ceiling for the streamed (multipart) upload:
/// [`STREAMED_FILE_CEILING`] plus 1 MiB for the form's fields and framing.
/// Checked against `Content-Length` before the body is read and counted as it
/// is read, since a chunked request declares no length.
pub const STREAMED_UPLOAD_BODY_LIMIT: u64 = STREAMED_FILE_CEILING + 1024 * 1024;

/// The most rows one `GET /v1/drive` page returns. A bigger `limit` is clamped,
/// not refused: a client asking for "everything" gets a page and a `resume`.
/// `GET /v1/media/policy` — public: a node's render policy is what its
/// clients need BEFORE they hold a session, and it discloses nothing (#643).
async fn media_policy() -> Response {
    (StatusCode::OK, Json(crate::media_gate::policy())).into_response()
}

/// The render policy route.
pub fn router() -> Router {
    Router::new().route("/v1/media/policy", axum::routing::get(media_policy))
}
