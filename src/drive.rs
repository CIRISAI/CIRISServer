//! **Files at every cohort, and the drive that lists them** — one door for
//! self, family and community (CIRISServer#622 / #615, edge v29.5.0
//! `FSD/CONTENT_TRANSFER.md` §6.7–§6.9), and since 0.5.216 the whole CRUD
//! surface over them (`FSD/ROSTER_AND_DRIVE_CRUD.md` §5).
//!
//! # One door, three cohorts
//!
//! A file is bytes sealed at a room's tier plus a row citing them. Which room
//! decides everything else — the seal's group, the row's cohort target, who the
//! row crosses to — and edge's [`ScopeRoom`] answers all of those from one
//! value, so nothing here spells a group id or picks an audience by hand. That
//! is deliberate: the alternative is three near-copies of one rule, which is
//! how the cohorts drift apart.
//!
//! # What the drive shows that a file listing does not
//!
//! `row held, bytes absent` is a FIRST-CLASS state, not an error. A self file
//! written on the laptop is a row on the phone long before its bytes are
//! pulled, and the honest answer for the phone's drive is "on another device" —
//! distinct from "this key does not open it", which is a grant problem with a
//! different remedy. `UnopenedReason::NotFetched` and `NotGranted` are separate
//! variants for exactly that reason, and this surface keeps them separate.
//!
//! # Changing a file is a new claim; deleting one is a `withdraws`
//!
//! Nothing here edits a row. Replace, rename and move each PUBLISH a new row and
//! then WITHDRAW the old one (edge's `withdraws_attestation`, the CC 2.4.1
//! composer); delete is the withdrawal alone. Persist then refuses every read of
//! bytes whose every binding row is withdrawn (CC 2.3 at the bytes plane,
//! `BlobError::Withdrawn`), and the local copy is evicted (`Engine::evict_blob`)
//! once nothing live binds it. A rename binds the SAME bytes under the new row,
//! so its bytes stay live and are never evicted.
//!
//! # Who may change a file
//!
//! The row's author, and "author" is read off the row: `files::publish` signs
//! every file row with THIS NODE's key (`Signers::node`), and a `withdraws` is
//! admitted for rule 1 — the target's own attester. So this node can retract
//! exactly the rows it wrote; a file its owner wrote on another device is
//! withdrawn from that device. See `require_author`.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::gone::edge::files::{self, FileStreamWrite};
use crate::gone::edge::scope_room::ScopeRoom;
use crate::gone::persist::federation::{Attestation, BlobError};
use crate::gone::persist::prelude::Engine;

/// What a note IS on the wire: a text file in the self room. One constant, so
/// the writer and the reader cannot disagree about which files are notes.
const NOTE_MEDIA_TYPE: &str = "text/plain; charset=utf-8";

mod multipart;
mod streaming;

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
pub const MAX_PAGE: usize = 500;

/// The envelope member a rename row carries, naming the row it replaces.
///
/// A signed member, not a CEG `supersedes`: edge's file door offers no
/// supersedes input, and persist's only supersedes builder
/// (`crossing::build_widening`) changes `cohort_scope` and nothing else. The
/// old row is WITHDRAWN, which is what retires it; this member is the lineage a
/// client renders ("renamed from …"). `FSD/ROSTER_AND_DRIVE_CRUD.md` §5 records
/// the gap.
pub const FIELD_REPLACES: &str = "replaces_attestation_id";

/// The cohort a write names. Spelled as a closed set at the door so an
/// unknown token is a 400 with a list, not a silently-wrong audience.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cohort {
    /// This identity's own devices.
    #[serde(rename = "self")]
    SelfCollective,
    /// A family the owner belongs to (`family_id` required).
    Family,
    /// A community room (`room_id` required).
    Community,
}

impl Cohort {
    fn parse(token: Option<&str>) -> Result<Self, String> {
        match token {
            None | Some("self") => Ok(Self::SelfCollective),
            Some("family") => Ok(Self::Family),
            Some("community") => Ok(Self::Community),
            Some(other) => Err(format!(
                "unknown cohort {other:?} — use self | family | community"
            )),
        }
    }
}

/// The JSON upload form. `multipart/form-data` carries the same members as
/// form fields, with the bytes in a part named `file`.
#[derive(Debug, Deserialize)]
pub struct FileWriteRequest {
    #[serde(default)]
    pub cohort: Option<Cohort>,
    /// The family or community id. Omitted for `self` — the room IS the owner.
    #[serde(default)]
    pub room_id: Option<String>,
    /// Base64 bytes, up to [`WHOLE_READ_CAP`] decoded. Edge seals anything
    /// above its 1 MiB envelope bound as a chunk DAG (CIRISEdge#633); for a
    /// large file use `multipart/form-data` with a `size` field, which skips
    /// the 4/3 inflation AND streams (up to [`STREAMED_FILE_CEILING`]).
    pub bytes_base64: String,
    #[serde(default)]
    pub media_type: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FileWriteResponse {
    pub attestation_id: String,
    /// Whether the room has a derived destination. `crossed: true` with
    /// `addressed: false` means the ROW reached the audience and the BYTES
    /// cannot be fetched — two different facts, reported separately.
    pub addressed: bool,
    pub cohort: String,
    pub room: String,
    pub tier: String,
    /// **False means the file reached nobody.** It is local-tier, and persist's
    /// E5 invariant keeps local-tier rows out of every federation stream — so
    /// it is invisible to other devices AND to this drive. Reported, never
    /// implied by a 200.
    pub crossed: bool,
    /// Occurrences that could not be granted. Non-empty is partial
    /// readability: those keys will read `not_granted`.
    pub excluded: Vec<String>,
    pub granted: usize,
    /// The row this write retired, for `PUT` / `move` / `rename`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
    /// Every row id withdrawn by this call (the listed row and the prior rows
    /// its widening superseded). Empty for a plain upload.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub withdrawn: Vec<String>,
}

/// The PLAINTEXT digest of an opened file, as lowercase hex SHA-256
/// (CIRISServer#641; CC 5.3.2.5 "verify the full SHA-256 before handing bytes
/// to any renderer"). This node opened the seal, so it can state the digest of
/// what it hands over; the edge pointer's `content_sha256` is the AT-REST hash
/// (the sealed blob or the chunk manifest) and never matches decrypted bytes.
/// A digest SIGNED into the row itself needs edge's file row to carry it
/// (CIRISEdge#638).
fn plaintext_digest(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// RFC 9530 `Repr-Digest` for a whole representation.
fn repr_digest(bytes: &[u8]) -> Option<HeaderValue> {
    use sha2::{Digest as _, Sha256};
    HeaderValue::from_str(&format!(
        "sha-256=:{}:",
        base64_encode(&Sha256::digest(bytes))
    ))
    .ok()
}

/// The byte-state tokens, one word per fact, shared by every drive surface
/// (`GET /v1/drive` `bytes`, `GET /v1/notes` `state`, the `drive.*` refusal
/// ids). CIRISServer#644: a second surface picked a second word (`open`) for
/// `here`, and a client correctly read the unknown word as "not here". A new
/// surface adds to THIS list, never its own.
pub const BYTE_STATE_HERE: &str = "here";
pub const BYTE_STATES: &[&str] = &[
    BYTE_STATE_HERE,
    "not_fetched",
    "not_granted",
    // persist v53 (#969): the bytes are here but this device's per-epoch key
    // has not arrived yet. A state to wait through, never a denial.
    "awaiting_key",
    "withdrawn",
    "evicted",
    "seal_mismatch",
    "unopened",
    // CC 4.5.3: a room moderator took the bytes down (a tombstone persist
    // honours at every read door). Not the viewer's to reveal.
    "taken_down",
];

#[derive(Debug, Serialize)]
pub struct DriveEntry {
    /// The cohort this row was listed from (`self` | `family` | `community`).
    pub cohort: String,
    /// The room id to pass back to `GET /v1/files/{id}`.
    pub room_id: String,
    pub attestation_id: String,
    pub author_key_id: String,
    pub asserted_at: String,
    pub filename: Option<String>,
    pub media_type: Option<String>,
    /// How the name and type were read (CIRISEdge#698): `clear`, `opened`
    /// (the sealed descriptor opened here) or `sealed` (held, not opened on
    /// this device — `filename`/`media_type` are then unknown, not absent).
    pub description: String,
    /// `here` when the bytes open on this node, else the reason they do not:
    /// `not_fetched`, `not_granted`, `evicted`, `withdrawn`, or a substrate
    /// fault's kind.
    pub bytes: String,
    /// The plain-words version of `bytes`, for a client that renders state.
    pub detail: String,
    /// The plaintext size, when this node can tell it without opening the
    /// bytes (`None` while they are not here or not granted).
    pub size: Option<u64>,
    /// `true` only on a row a `withdraws` retired — listed at all only under
    /// `include_withdrawn=true`.
    pub withdrawn: bool,
    /// The row this one replaced (rename lineage), when it carries one.
    pub replaces: Option<String>,
    /// The row's CEG envelope (CSD-006 / CIRISServer#616): who it is about,
    /// who signed it, who can see it, what it is.
    pub envelope: serde_json::Value,
    /// Where it is, compactly (`FSD/FILE_CUSTODY.md`): the person's device
    /// count and how many of those devices this node holds a delivery receipt
    /// from — `received_on: null` only when the receipt log could not be read
    /// (unknowable, not zero; an inline file is receipted like any other since
    /// edge v38.0.0 / persist v52, CIRISPersist#953). CHEAP BY CONSTRUCTION:
    /// the roster is read once per page, and a row costs one receipt-list
    /// query — no manifest, no custody door.
    /// `null` on a withdrawn row, or when the roster could not be read.
    /// `GET /v1/files/{id}/custody` is the full answer.
    pub custody: Option<crate::file_custody::CompactCustody>,
}


#[derive(Debug, Deserialize)]
pub struct DriveQuery {
    #[serde(default)]
    pub cohort: Option<String>,
    #[serde(default)]
    pub room_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// The `resume` a previous page returned.
    #[serde(default)]
    pub after: Option<String>,
    /// List withdrawn rows too (marked `withdrawn: true`). Off by default: a
    /// withdrawn file is gone from the person's drive.
    #[serde(default)]
    pub include_withdrawn: Option<String>,
}

/// The query every per-file route takes: which room the id lives in.
#[derive(Debug, Deserialize)]
pub struct FileQuery {
    #[serde(default)]
    pub cohort: Option<String>,
    #[serde(default)]
    pub room_id: Option<String>,
    /// `raw=1` answers the BYTES (with `Content-Type`, `Content-Disposition`
    /// and `Range`) instead of the JSON form.
    #[serde(default)]
    pub raw: Option<String>,
}

fn default_limit() -> usize {
    100
}

fn truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1") | Some("true") | Some("yes"))
}

#[derive(Clone)]
pub struct DriveState {
    pub engine: Arc<Engine>,
    pub node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    pub user_seed_dir: std::path::PathBuf,
    /// The scope-address plane, so a write can SAY when the room it is sealing
    /// into has no derived destination. See `addressed_or_warn`.
    pub scope_lifecycle: Option<Arc<crate::gone::edge::scope_lifecycle::ScopeLifecycle>>,
}

/// `{error, reason_id, detail}` — the refusal shape every route here answers
/// (`FSD/ROSTER_AND_DRIVE_CRUD.md` §1 rule 6). `reason_id` IS the localization
/// id; `error` carries the same value for clients written before 0.5.216.
/// [`refuse`] with extra top-level fields (e.g. `declared` / `sniffed` on a
/// format mismatch) — named so the localization guard sees the id it emits.
fn refuse_with(
    code: StatusCode,
    error: &str,
    detail: String,
    extra: serde_json::Value,
) -> Response {
    let mut body = serde_json::json!({ "error": error, "reason_id": error, "detail": detail });
    if let (Some(b), Some(x)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in x {
            b.insert(k.clone(), v.clone());
        }
    }
    (code, Json(body)).into_response()
}

fn refuse(code: StatusCode, error: &str, detail: String) -> Response {
    (
        code,
        Json(serde_json::json!({ "error": error, "reason_id": error, "detail": detail })),
    )
        .into_response()
}

// ─── The session gate, per plane ────────────────────────────────────────────

fn drive_no_session() -> Response {
    refuse(
        StatusCode::FORBIDDEN,
        "drive.owner_session_required",
        "Sign in as this node's owner to use your files.".into(),
    )
}

fn notes_no_session() -> Response {
    refuse(
        StatusCode::FORBIDDEN,
        "notes.owner_session_required",
        "Sign in as this node's owner to use your notes.".into(),
    )
}

/// The owner, for a route that WRITES a file row. A delegated session is named
/// as such (`drive.delegate_may_not_author`) rather than folded into "no
/// session": the delegate IS signed in, and the remedy is the owner acting,
/// not signing in again.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn drive_author(
    st: &DriveState,
    headers: &HeaderMap,
) -> Result<crate::drive_auth::DriveOwner, Response> {
    match crate::drive_auth::owner_checked(st, headers).await {
        Ok(o) => Ok(o),
        Err(crate::drive_auth::OwnerRefusal::Delegated) => Err(refuse(
            StatusCode::FORBIDDEN,
            "drive.delegate_may_not_author",
            "a delegate may not write, change or withdraw a file: the row is signed into the \
             graph as the owner's own act, and a delegation that ends cannot un-sign it"
                .into(),
        )),
        Err(crate::drive_auth::OwnerRefusal::NoOwnerSession) => Err(drive_no_session()),
    }
}

/// [`drive_author`] for the notes plane.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn notes_author(
    st: &DriveState,
    headers: &HeaderMap,
) -> Result<crate::drive_auth::DriveOwner, Response> {
    match crate::drive_auth::owner_checked(st, headers).await {
        Ok(o) => Ok(o),
        Err(crate::drive_auth::OwnerRefusal::Delegated) => Err(refuse(
            StatusCode::FORBIDDEN,
            "notes.delegate_may_not_author",
            "a delegate may not write, change or withdraw a note: it is signed into the graph \
             as the owner's own words, and a delegation that ends cannot un-sign them"
                .into(),
        )),
        Err(crate::drive_auth::OwnerRefusal::NoOwnerSession) => Err(notes_no_session()),
    }
}

/// Resolve the room a request names, refusing a missing id by name rather than
/// defaulting to something the caller did not ask for.
#[allow(clippy::result_large_err)] // the Err IS an axum Response; boxing it would
                                   // only move the allocation and make every call site unwrap a Box to return it.
fn room_for(cohort: Cohort, room_id: Option<&str>, owner: &str) -> Result<ScopeRoom, Response> {
    todo!("0.6 rev1: room_for used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

/// The room a per-file route's query names, membership-checked. Named, not
/// defaulted: a `_ => Community` arm once sent a typo'd cohort looking in a
/// community room and reported `not_in_room` — a refusal about the ROW for a
/// mistake in the QUESTION.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn room_from_query(
    st: &DriveState,
    owner: &str,
    q: &FileQuery,
) -> Result<(Cohort, ScopeRoom), Response> {
    let cohort = Cohort::parse(q.cohort.as_deref())
        .map_err(|e| refuse(StatusCode::BAD_REQUEST, "drive.unknown_cohort", e))?;
    let room = room_for(cohort, q.room_id.as_deref(), owner)?;
    require_cohort_member(st, owner, cohort, &room).await?;
    Ok((cohort, room))
}

/// **The id a caller can actually read the file back by.**
///
/// A crossing that WIDENS is two rows: the authored one (`self`, local tier —
/// the producer's own copy) and the `supersedes` row placed at the wider
/// audience, which has a NEW id. Edge says so in as many words on
/// `Shared::Placed`: "After a widening this is the NEW `supersedes` row's id,
/// not the one passed in."
///
/// Returning `published.row.attestation_id` therefore handed the caller an id
/// that names a row nobody else has. Measured on the chat ladder: `POST
/// /v1/files {cohort:"community"}` answered `file-f9d37acb…` while the row that
/// crossed was `e0d4dcdc-…`; reading back by the answered id was
/// `404 drive.not_in_room` on the recipient's node AND on the author's own,
/// because `file-f9d37acb…` is only the `self`-scoped copy. A client that
/// stores what the write returns could never open its own file.
///
/// `self` writes were unaffected — nothing widens — which is exactly why the
/// self-file ladder was green over this same code. One cohort exercised the
/// widening and the other did not.
fn readable_id(published: &files::PublishedFile) -> &str {
    todo!("0.6 rev1: readable_id used a substrate API that is gone ([E0609] no field shared on type &PublishedFile: unknown field)")
}

/// [`readable_id`] for any crossing: the placed row's id, or — when the
/// crossing parked awaiting its actor — the authored row, the only row there
/// is. `crossed: false` already tells the caller it reached nobody.
fn placed_or<'a>(
    shared: &'a crate::gone::edge::replication::attestation_bind::Shared,
    authored: &'a str,
) -> &'a str {
    todo!("0.6 rev1: placed_or used a substrate API that is gone ([E0223] ambiguous associated type)")
}

/// **Does this owner belong to the cohort they named?** (Codex, CIRISServer#628)
///
/// `self` needs no check — the room IS the owner, and `room_for` derived it
/// from their own key rather than from anything they sent.
///
/// `family` / `community` do, and this was missing. A `room_id` is a
/// caller-supplied string, `files::in_room` (before edge v30) took no caller
/// identity and could not enforce membership itself, and a node that relays for a mesh holds
/// rows for cohorts its owner is not in. Without this, an authenticated owner
/// could name ANY locally-known room and read back filenames, authors,
/// timestamps and byte-availability from it — the metadata, even where the
/// bytes stay sealed. Owning the machine is not membership in the cohort;
/// that is the whole contextual-integrity line, and persist's §4.3 predicate
/// is where it is drawn for chat already (`contacts_chat::require_member`).
///
/// Applied to every family/community door: the write, the listing, the direct
/// read, and every change route — including a `move`'s TARGET.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn require_cohort_member(
    st: &DriveState,
    owner: &str,
    cohort: Cohort,
    room: &ScopeRoom,
) -> Result<(), Response> {
    todo!("0.6 rev1: require_cohort_member used a substrate API that is gone ([E0599] no method named content_group_id found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom)")
}

/// **Is this room actually addressable?** (Codex, CIRISServer#628)
///
/// A file can cross — the ROW is placed, `crossed: true` — while its BYTES
/// have nowhere to be fetched from, because no derived destination for the
/// room is installed in the scope-address table. The chat flow installs one
/// when it keys a room, which is exactly what masked this: the harness chats
/// first. A community reached without that flow, or reached after a restart,
/// seals a file whose bytes no recipient can pull.
///
/// This reports rather than repairs, and the distinction is deliberate.
/// INSTALLING a room needs its live MLS group, which lives in the chat
/// module's registry; reaching across for it here would put two owners on the
/// scope plane. What this does do is refuse to let the response say "crossed"
/// and mean "reachable" — `addressed` is its own field, and a `false` is
/// WARNed with the room named. The repair belongs with whoever owns the
/// group registry; tracked on CIRISServer#622.
fn addressed_or_warn(st: &DriveState, room: &ScopeRoom, cohort: Cohort) -> bool {
    todo!("0.6 rev1: addressed_or_warn used a substrate API that is gone ([E0599] no method named table found for reference &Arc<ScopeLifecycle> in the current scope: method not found in &Arc<ScopeLifecycle>)")
}

/// Every room this identity can reach: their own devices, plus each family and
/// community persist's admission places them in.
///
/// Read off `CallerAdmission` rather than enumerated here, so the drive can
/// never list a cohort the caller is not admitted to — the same predicate
/// `require_cohort_member` applies to a NAMED room, applied to the unnamed
/// case by construction instead of by a second check that could drift.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn everything_reachable(
    st: &DriveState,
    owner: &str,
) -> Result<Vec<(Cohort, ScopeRoom)>, Response> {
    todo!("0.6 rev1: everything_reachable used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

fn store(engine: &Arc<Engine>) -> crate::gone::edge::group_content::PersistGroupContentStore {
    todo!("0.6 rev1: store used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistGroupContentStore in the current scope: associated function or )")
}

/// What a file IS — its name and media type — as this read can say
/// (CIRISEdge#698). Since edge v33 an encrypted-tier row carries them only
/// inside `sealed_descriptor`, so `FileRow.filename`/`media_type` read `None`
/// on every sealed row and must never be used as the answer.
struct Described {
    filename: Option<String>,
    media_type: Option<String>,
    /// `clear` (a plaintext-tier or pre-#698 row), `opened` (the sealed
    /// descriptor opened for this viewer) or `sealed` (held, not opened here).
    how: &'static str,
}

/// The ONE door to a file's name and type (CIRISEdge#698). Every drive path
/// that shows, keeps or tests a name goes through here.
///
/// Edge's `FileRow::describe` (v33.0.0, CIRISEdge#702): a sealed row opens ONLY
/// its descriptor, under the row's AAD — persist v51 refuses a pointer copied
/// onto another row at that door — and returns no bytes. It still reads the
/// blob to authenticate it, so a file whose bytes are not here lists `sealed`.
async fn describe(st: &DriveState, file: &files::FileRow, viewer: &str) -> Described {
    todo!("0.6 rev1: describe used a substrate API that is gone ([E0599] no method named describe found for reference &FileRow in the current scope: method not found in &FileRow)")
}

/// [`describe`] as this node's content occurrence, for a path that has not
/// resolved the viewer. No viewer key ⇒ the row's clear members only.
async fn describe_here(st: &DriveState, file: &files::FileRow) -> Described {
    todo!("0.6 rev1: describe_here used a substrate API that is gone ([E0609] no field filename on type &FileRow: unknown field)")
}

/// **The key every file is opened AS** — the one this node's content-KEM
/// occurrence was provisioned under. See
/// [`crate::backend::content_occurrence_key_id`]: on an actor/node split that
/// is the WIRE node key, not `engine.local_derived_key_id()`, and opening as
/// the latter asked for a grant nothing was ever wrapped to.
async fn viewer_key(st: &DriveState) -> Result<String, String> {
    crate::backend::content_occurrence_key_id(&st.engine).await
}

/// Make sure the OWNER is a content-KEM target on this node before a write.
///
/// A self/family write resolves its recipients from the owner's active
/// occurrences that carry content-KEM keys. A freshly claimed node has none —
/// only its own singleton — so `files::publish` refuses the write as
/// `ReadableByNobody`: correct, and useless to the person who just asked to
/// save a file. The self-room drive provisions this on its cadence, but a
/// FIRST write must not have to wait for a background tick; the chat route has
/// ensured the same thing inline since 0.5.207 for exactly this reason.
///
/// Idempotent. A failure is logged and not fatal: the publish below will refuse
/// by name, which is a better error than this one could invent.
async fn ensure_owner_is_a_kem_target(st: &DriveState, owner_key_id: &str) {
    match crate::backend::provision_engine_occurrence(&st.engine, owner_key_id).await {
        Ok((occurrence, how)) if how != "already_current" => tracing::info!(
            owner = %owner_key_id, %occurrence, how,
            "drive: provisioned this node as a content-KEM occurrence of its owner so the \
             write below has somebody to be wrapped to"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(
            owner = %owner_key_id, error = %e,
            "drive: could not provision this node as a content-KEM occurrence of its owner — \
             a self or family write will refuse as readable-by-nobody"
        ),
    }
}

// ─── Upload bodies: JSON or multipart ──────────────────────────────────────

/// Where an upload's bytes are once its form has been read.
enum UploadBytes {
    /// In hand: the JSON form, or a multipart file whose uploader declared no
    /// `size` (collected up to [`WHOLE_READ_CAP`]).
    Whole(Vec<u8>),
    /// **Not yet read**: the multipart reader, positioned at the file part's
    /// first byte, and the length its uploader declared. The seal reads the
    /// rest straight off the request body.
    Streamed {
        body: Box<multipart::Multipart>,
        declared: u64,
    },
}

/// One upload, whichever form carried it.
struct Upload {
    cohort: Option<String>,
    room_id: Option<String>,
    bytes: UploadBytes,
    media_type: Option<String>,
    filename: Option<String>,
}

/// `drive.too_large` — the one sentence for "bigger than this node takes
/// whole" (the JSON form, or a multipart file without `size`).
fn too_large(size: u64) -> Response {
    refuse(
        StatusCode::PAYLOAD_TOO_LARGE,
        "drive.too_large",
        format!(
            "{size} bytes exceeds this node's {WHOLE_READ_CAP}-byte cap for an upload it must \
             hold whole — send it as multipart/form-data with a `size` field before the `file` \
             part, which streams up to {STREAMED_FILE_CEILING} bytes"
        ),
    )
}

/// `drive.too_large` for the streamed form — above edge's single-file ceiling.
fn too_large_streamed(size: u64) -> Response {
    refuse(
        StatusCode::PAYLOAD_TOO_LARGE,
        "drive.too_large",
        format!(
            "{size} bytes exceeds this node's {STREAMED_FILE_CEILING}-byte single-file ceiling — \
             edge's, set by persist's inline manifest cap until persist v52"
        ),
    )
}

/// A multipart reader's typed failure → its refusal. Each has its own
/// remedy: send less, reorder the form, or resend.
fn multipart_refusal(f: &multipart::Failure) -> Response {
    use multipart::Failure as F;
    match f {
        F::TooLarge { .. } => refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "drive.too_large",
            format!(
                "{f} — {STREAMED_FILE_CEILING} bytes of file plus 1 MiB of form is the most this \
                 node reads"
            ),
        ),
        F::FieldAfterFile => refuse(
            StatusCode::BAD_REQUEST,
            "drive.field_after_file",
            format!(
                "{f}. Put `cohort`, `room_id`, `media_type`, `filename` and `size` BEFORE the \
                 `file` part (with FormData: append the file last). Nothing was written."
            ),
        ),
        F::Truncated | F::Malformed(_) | F::Transport(_) => bad_body(f.to_string()),
    }
}

/// Read a JSON body whole, refusing past `limit` by name.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn collect_bounded(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<Vec<u8>, Response> {
    use futures_util::StreamExt as _;
    if let Some(n) = content_length(headers).filter(|n| *n > limit as u64) {
        return Err(too_large(n));
    }
    let mut out = Vec::new();
    let mut frames = body.into_data_stream();
    while let Some(frame) = frames.next().await {
        let frame = frame.map_err(|e| bad_body(format!("read the request body: {e}")))?;
        if out.len() + frame.len() > limit {
            return Err(too_large((out.len() + frame.len()) as u64));
        }
        out.extend_from_slice(&frame);
    }
    Ok(out)
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

/// Read an upload's FORM: `application/json` ([`FileWriteRequest`], whole) or
/// `multipart/form-data` (streamed — the file part is left unread for the
/// seal).
///
/// # The multipart form, 0.5.218
///
/// Fields `cohort`, `room_id`, `media_type`, `filename` and **`size`**, then
/// the bytes in a part named `file` (whose own filename and `Content-Type`
/// are used when the fields are absent). **Every field precedes the file**:
/// the file's bytes go to the seal as they arrive, so anything after them
/// would arrive after the decisions it names — refused by name,
/// `drive.field_after_file`, with nothing written.
///
/// **`size` is the declared length** — the file part's exact byte count, as
/// a decimal form field before the file. Edge's `files::publish_stream`
/// chooses the seal's shape (inline or chunk DAG) from the declared length
/// before it reads a byte, and refuses a body of any other length by name
/// (`FileError::DeclaredLengthMismatch` → `drive.declared_length_mismatch`,
/// nothing sealed, no row). A form FIELD, not the part's own
/// `Content-Length` header, because the field is what a client can set:
/// browsers' `FormData` writes no per-part `Content-Length` and gives
/// script no way to add one, while `form.append("size", file.size)` before
/// `form.append("file", file)` is one line on every platform. With `size`,
/// the file streams up to [`STREAMED_FILE_CEILING`]; without it, the node
/// collects the part up to [`WHOLE_READ_CAP`] (the pre-0.5.218 behaviour,
/// so a client that has never heard of `size` keeps working for the files it
/// could always send) and refuses above that naming `size` as the remedy.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn parse_upload(headers: &HeaderMap, body: Body) -> Result<Upload, Response> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    if !ct
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        let body = collect_bounded(headers, body, UPLOAD_BODY_LIMIT).await?;
        let req: FileWriteRequest = serde_json::from_slice(&body)
            .map_err(|e| bad_body(format!("not a file-write JSON body: {e}")))?;
        let bytes = base64_decode(&req.bytes_base64)
            .map_err(|e| refuse(StatusCode::BAD_REQUEST, "drive.bad_base64", e))?;
        if bytes.len() > WHOLE_READ_CAP {
            return Err(too_large(bytes.len() as u64));
        }
        return Ok(Upload {
            cohort: req.cohort.map(|c| {
                match c {
                    Cohort::SelfCollective => "self",
                    Cohort::Family => "family",
                    Cohort::Community => "community",
                }
                .to_owned()
            }),
            room_id: req.room_id,
            bytes: UploadBytes::Whole(bytes),
            media_type: req.media_type,
            filename: req.filename,
        });
    }

    if let Some(n) = content_length(headers).filter(|n| *n > STREAMED_UPLOAD_BODY_LIMIT) {
        return Err(too_large_streamed(n));
    }
    let boundary = multipart::boundary(ct)
        .ok_or_else(|| bad_body("multipart/form-data without a `boundary` parameter".to_owned()))?;
    let frames: multipart::ByteStream = {
        use futures_util::StreamExt as _;
        Box::pin(
            body.into_data_stream()
                .map(|r| r.map_err(|e| e.to_string())),
        )
    };
    let mut mp = Box::new(multipart::Multipart::new(
        frames,
        &boundary,
        STREAMED_UPLOAD_BODY_LIMIT,
    ));
    let (mut cohort, mut room_id, mut media_type, mut filename, mut size) =
        (None, None, None, None, None);
    let file_head = loop {
        let head = match mp.next_part().await {
            Ok(Some(h)) => h,
            Ok(None) => {
                return Err(bad_body(
                    "multipart/form-data upload has no part named `file`".to_owned(),
                ))
            }
            Err(f) => return Err(multipart_refusal(&f)),
        };
        if matches!(head.name.as_str(), "file" | "bytes") {
            break head;
        }
        let value = match mp.read_part(multipart::FIELD_CAP).await {
            Ok(v) => v,
            Err(multipart::ReadPartError::AboveCap) => {
                return Err(bad_body(format!(
                    "form field `{}` is longer than {} bytes — only the `file` part carries bytes",
                    head.name,
                    multipart::FIELD_CAP
                )))
            }
            Err(multipart::ReadPartError::Failed(f)) => return Err(multipart_refusal(&f)),
        };
        let text = String::from_utf8(value).ok();
        match head.name.as_str() {
            "cohort" => cohort = text,
            "room_id" => room_id = text,
            // Explicit fields win over the part's own headers.
            "media_type" => media_type = text,
            "filename" => filename = text,
            "size" => size = text,
            _ => {}
        }
    };
    if filename.is_none() {
        filename = file_head.filename.clone();
    }
    if media_type.is_none() {
        media_type = file_head.content_type.clone();
    }
    let bytes = match size {
        Some(raw) => {
            let declared: u64 = raw.trim().parse().map_err(|_| {
                bad_body(format!(
                    "`size` must be the file part's byte count as a decimal integer, not {raw:?}"
                ))
            })?;
            if declared > STREAMED_FILE_CEILING {
                return Err(too_large_streamed(declared));
            }
            UploadBytes::Streamed { body: mp, declared }
        }
        None => {
            let bytes = match mp.read_part(WHOLE_READ_CAP).await {
                Ok(b) => b,
                Err(multipart::ReadPartError::AboveCap) => {
                    return Err(too_large(WHOLE_READ_CAP as u64 + 1))
                }
                Err(multipart::ReadPartError::Failed(f)) => return Err(multipart_refusal(&f)),
            };
            // The same rule as the streamed form, so a client learns ONE
            // shape: the file is the last part.
            match mp.next_part().await {
                Ok(None) => {}
                Ok(Some(_)) => return Err(multipart_refusal(&multipart::Failure::FieldAfterFile)),
                Err(f) => return Err(multipart_refusal(&f)),
            }
            UploadBytes::Whole(bytes)
        }
    };
    Ok(Upload {
        cohort,
        room_id,
        bytes,
        media_type,
        filename,
    })
}

fn bad_body(detail: String) -> Response {
    refuse(StatusCode::BAD_REQUEST, "drive.bad_body", detail)
}

// ─── Publishing, finding, and withdrawing rows ─────────────────────────────

/// Which plane a shared helper is speaking for — the ids differ, the act does not.
#[derive(Clone, Copy)]
enum Plane {
    Drive,
    Notes,
}

/// The owner's pen, or the refusal naming why this node cannot wield it.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn author_capsule(
    st: &DriveState,
    headers: &HeaderMap,
    owner_key_id: &str,
    plane: Plane,
) -> Result<crate::owner_signer_capsule::OwnerSignerCapsule, Response> {
    crate::owner_signer_capsule::acquire(
        &st.engine,
        bearer(headers),
        owner_key_id,
        st.user_seed_dir.clone(),
    )
    .await
    .map_err(|e| match plane {
        Plane::Drive => refuse(
            StatusCode::FORBIDDEN,
            "drive.author_signer_unavailable",
            format!(
                "a file is authored by the person, and this node cannot wield that identity: {e}"
            ),
        ),
        Plane::Notes => refuse(
            StatusCode::FORBIDDEN,
            "notes.author_signer_unavailable",
            format!("a note is authored by the person: {e}"),
        ),
    })
}

/// What the write gate lets through: the normalised essence and the cleaned
/// display name.
struct Gated {
    media_type: String,
    filename: Option<String>,
}

/// THE WRITE GATE (CIRISServer#642, CC 3.3.13 / CC 5.3.2.6): the node is the
/// first consumer of these bytes, and every peer inherits what this row says
/// they are. The declared type must be an RFC 6838 essence the leading bytes
/// agree with, and the name is display-only (RFC 6266 §4.3) — no path, no
/// control or bidi characters. Every write door comes through here.
///
/// `head` is the file's LEADING bytes — the whole file, or (on a streamed
/// upload or a streamed `move`) the first [`crate::media_gate::FORMAT_HEAD_BYTES`]
/// peeked without consuming them. The gate never reads past that window, so
/// the verdict is the same either way; the streamed path is not a weaker gate.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
fn write_gate(media_type: &str, head: &[u8], filename: Option<&str>) -> Result<Gated, Response> {
    let essence = match crate::media_gate::check_format(media_type, head) {
        Ok(e) => e,
        Err(crate::media_gate::TypeRefusal::BadEssence(d)) => {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "drive.bad_media_type",
                format!("{d:?} is not an RFC 6838 media type (type/subtype)"),
            ))
        }
        Err(crate::media_gate::TypeRefusal::Mismatch { declared, sniffed }) => {
            return Err(refuse_with(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "drive.format_mismatch",
                format!(
                    "declared {declared}, but the bytes are {sniffed} — a file must be what it \
                     says it is (CC 5.3.2.6)"
                ),
                serde_json::json!({ "declared": declared, "sniffed": sniffed }),
            ))
        }
    };
    let clean_name = match filename {
        None => None,
        Some(raw) => match crate::media_gate::sanitize_filename(raw) {
            Some((n, _)) => Some(n),
            None => {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    "drive.bad_filename",
                    "nothing displayable is left of that filename once path components and \
                     control / bidi characters are removed (RFC 6266 §4.3)"
                        .into(),
                ))
            }
        },
    };
    Ok(Gated {
        media_type: essence,
        filename: clean_name,
    })
}



/// `name` with the extension of `media_type`, when canonicalising changed the
/// type (a WebP photo becomes a JPEG; an opaque PNG does too).
fn named_for(name: Option<&str>, media_type: &str) -> Option<String> {
    let ext = match media_type {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        _ => return name.map(str::to_owned),
    };
    name.map(|n| {
        let stem = match n.rsplit_once('.') {
            Some((stem, old)) if !stem.is_empty() => {
                let same = old.eq_ignore_ascii_case(ext)
                    || (ext == "jpg" && old.eq_ignore_ascii_case("jpeg"));
                if same {
                    return n.to_owned();
                }
                stem
            }
            _ => n,
        };
        format!("{stem}.{ext}")
    })
}

/// A new file row in `room` from bytes in hand: [`write_gate`], then
/// [`publish_gated`] over the slice.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
#[allow(clippy::too_many_arguments)]
async fn publish_into(
    st: &DriveState,
    headers: &HeaderMap,
    owner_key_id: &str,
    cohort: Cohort,
    room: &ScopeRoom,
    bytes: &[u8],
    media_type: &str,
    filename: Option<&str>,
    plane: Plane,
) -> Result<(files::PublishedFile, bool), Response> {
    let gated = write_gate(media_type, bytes, filename)?;
    publish_gated(
        st,
        headers,
        owner_key_id,
        cohort,
        room,
        &gated,
        bytes.len() as u64,
        bytes,
        plane,
    )
    .await
}

/// A new file row in `room`: seal, author, cross — edge's one door
/// (`files::publish_stream`; `files::publish` is edge's wrapper over it for a
/// slice, CIRISEdge#744), with this server's reporting around it. The bytes
/// come from `reader`, exactly `declared_len` of them; the gate has already
/// run on their head.
///
/// A reader that yields any other count is edge's
/// `FileError::DeclaredLengthMismatch` (`drive.declared_length_mismatch`) and
/// a reader that fails is `FileError::Read`; neither leaves a manifest or a
/// row, and edge evicts the chunks it had sealed (§6.7.4). A caller whose
/// reader keeps a typed cause (the multipart body, a chunk walk) answers
/// THAT cause when this fails — edge carries a reader's error only as prose.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
#[allow(clippy::too_many_arguments)]
async fn publish_gated<R>(
    st: &DriveState,
    headers: &HeaderMap,
    owner_key_id: &str,
    cohort: Cohort,
    room: &ScopeRoom,
    gated: &Gated,
    declared_len: u64,
    reader: R,
    plane: Plane,
) -> Result<(files::PublishedFile, bool), Response>
where
    R: tokio::io::AsyncRead + Unpin + Send,
{
    todo!("0.6 rev1: publish_gated used a substrate API that is gone ([E0425] cannot find function publish_stream in module files: not found in files)")
}

/// An upload's bytes → a new row: whole bytes through [`publish_into`], a
/// streamed file part through the gate on its PEEKED head and then
/// [`publish_gated`] straight off the request body.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
#[allow(clippy::too_many_arguments)]
async fn publish_upload(
    st: &DriveState,
    headers: &HeaderMap,
    owner_key_id: &str,
    cohort: Cohort,
    room: &ScopeRoom,
    bytes: UploadBytes,
    media_type: &str,
    filename: Option<&str>,
) -> Result<(files::PublishedFile, bool), Response> {
    match bytes {
        UploadBytes::Whole(b) => {
            publish_into(
                st,
                headers,
                owner_key_id,
                cohort,
                room,
                &b,
                media_type,
                filename,
                Plane::Drive,
            )
            .await
        }
        UploadBytes::Streamed { mut body, declared } => {
            // PEEK, THEN CHAIN: the gate reads the first 64 KiB where they
            // sit in the multipart reader's own buffer; they are not consumed,
            // so the seal below reads the file from its first byte.
            let gated = match body.peek(crate::media_gate::FORMAT_HEAD_BYTES).await {
                Ok(head) => write_gate(media_type, head, filename)?,
                Err(f) => return Err(multipart_refusal(&f)),
            };
            // An image for a shared room is canonicalised whole, so collect it
            // (it is at most its type's published byte cap) and take the
            // in-hand path.
            let out = publish_gated(
                st,
                headers,
                owner_key_id,
                cohort,
                room,
                &gated,
                declared,
                &mut *body,
                Plane::Drive,
            )
            .await;
            match (out, body.failure()) {
                // The body's own cause beats edge's `Read` prose.
                (Err(_), Some(f)) => Err(multipart_refusal(f)),
                (out, _) => out,
            }
        }
    }
}

fn write_response(
    published: &files::PublishedFile,
    addressed: bool,
    room: &ScopeRoom,
    replaces: Option<String>,
    withdrawn: Vec<String>,
) -> FileWriteResponse {
    todo!("0.6 rev1: write_response used a substrate API that is gone ([E0599] no method named row_scope_token found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom)")
}

/// One file row as a route found it: edge's reading of it, and the row itself.
struct Found {
    file: files::FileRow,
    row: Attestation,
    /// The `withdraws` that retired it, if one did.
    withdrawn_by: Option<String>,
}

/// Find `attestation_id` among `room`'s file rows, as `owner` sees them.
///
/// Through edge's GATED reader (`files::in_room`, persist's §4.3 predicate in
/// the same query), walking `resume` until the row or the end of the room — so
/// a valid id past the first page is found, not reported missing (Codex,
/// CIRISServer#628). Withdrawn rows are FOUND (persist's `list_attestations`
/// does not apply the lifecycle axis), and reported as such by the caller.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn find_file(
    st: &DriveState,
    owner: &str,
    room: &ScopeRoom,
    attestation_id: &str,
    plane: Plane,
) -> Result<Found, Response> {
    todo!("0.6 rev1: find_file used a substrate API that is gone ([E0277] ScopeRoom doesn't implement std::fmt::Display: ScopeRoom cannot be formatted with the default formatter)")
}

/// Edge's lifecycle for one row of `room`, as its `All` listing names it
/// (`IncludeWithdrawn` would leave out superseded and recanted rows). `None` when the caller's listing does not carry the row at all.
async fn lifecycle_in_room(
    st: &DriveState,
    caller: &str,
    room: &ScopeRoom,
    attestation_id: &str,
) -> Result<Option<files::FileLifecycle>, String> {
    todo!("0.6 rev1: lifecycle_in_room used a substrate API that is gone ([E0425] cannot find function in_room_with in module files: not found in files)")
}

/// The RETIRED file rows of `room` this caller may see (CIRISEdge#693, edge
/// v33): edge's own listing at `IncludeWithdrawn`, which names each row's
/// lifecycle by persist's hide rule. A `Withdrawn` row is kept only when a
/// `withdraws` really retired it (persist re-derives its authority).
async fn withdrawn_in_room(
    st: &DriveState,
    room: &ScopeRoom,
    caller: &str,
) -> Result<Vec<files::FileRow>, String> {
    todo!("0.6 rev1: withdrawn_in_room used a substrate API that is gone ([E0425] cannot find function in_room_with in module files: not found in files)")
}

/// The composer that retired `row` without a `withdraws` — the `supersedes`
/// or `recants` from its own attester that edge's lifecycle named
/// (`FileLifecycle::Superseded` / `Recanted`). Its id, for the 410's detail.
async fn retired_by(st: &DriveState, row: &Attestation) -> Option<String> {
    use crate::gone::persist::federation::types::attestation_type::{RECANTS, SUPERSEDES};
    st.engine
        .federation_directory()
        .list_attestations_referencing(&row.attestation_id)
        .await
        .ok()?
        .into_iter()
        .find(|c| {
            (c.attestation_type == SUPERSEDES || c.attestation_type == RECANTS)
                && c.attesting_key_id == row.attesting_key_id
        })
        .map(|c| c.attestation_id)
}

/// **Has a `withdraws` retired this row?** The id of the one that did.
///
/// Re-derives each retraction's authority NOW with persist's own
/// `check_withdraws_admission_as_admitted`, never trusting the stored rule —
/// at the delegation depth the row was ADMITTED under (persist v50, #690):
/// the write-form check now uses CC 4.1.1's 5-hop default, and re-deriving a
/// row admitted through a longer chain with it would bring a withdrawn file
/// back to life, the retroactive change persist ruled out. The same
/// discipline `blob_tombstone::binding_state` applies at the bytes plane, one
/// row instead of every row binding a sha. (Persist's per-row fold,
/// `retiring_composer`, is private; this is its withdraws arm, and the only
/// predicate it contains is persist's.) A `withdraws` whose authority does not
/// re-derive retires nothing — replication must not become a remote delete.
async fn withdrawn_by(st: &DriveState, attestation_id: &str) -> Result<Option<String>, String> {
    use crate::gone::persist::federation::types::attestation_type::WITHDRAWS;
    let dir = st.engine.federation_directory();
    let refs = dir
        .list_attestations_referencing(attestation_id)
        .await
        .map_err(|e| format!("composers naming {attestation_id}: {e:#}"))?;
    for g in refs {
        if g.attestation_type != WITHDRAWS {
            continue;
        }
        match crate::gone::persist::federation::admission::check_withdraws_admission_as_admitted(&*dir, &g)
            .await
        {
            Ok(Some(_)) => return Ok(Some(g.attestation_id)),
            Ok(None) | Err(crate::gone::persist::federation::Error::WithdrawsNotAdmitted { .. }) => {}
            Err(e) => return Err(format!("re-derive {}: {e:#}", g.attestation_id)),
        }
    }
    Ok(None)
}

/// **Only the author changes a file.** See the module docs: the author is the
/// row's attester, and this node can sign a rule-1 `withdraws` for exactly the
/// rows its own key attested.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
fn require_author(st: &DriveState, owner_key_id: &str, row: &Attestation) -> Result<(), Response> {
    todo!("0.6 rev1: require_author used a substrate API that is gone ([E0609] no field key_id on type Arc<edge::identity::LocalSigner>: unknown field)")
}

/// The pointer's at-rest sha, as bytes.
fn sha_of(file: &files::FileRow) -> Option<[u8; 32]> {
    todo!("0.6 rev1: sha_of used a substrate API that is gone ([E0609] no field pointer on type &FileRow: unknown field)")
}

/// What `withdraw_rows` did.
struct Withdrawal {
    withdrawn: Vec<String>,
    evicted: bool,
}

/// **Withdraw a file row, and the rows its widening superseded.**
///
/// A cohort file is two rows (see [`readable_id`]): the authored `self` row
/// and the `supersedes` placed at the room. Persist refuses a read of bytes
/// only when EVERY row binding them is retired (`blob_tombstone`), so the
/// listed row alone is not enough — the chain it supersedes, back to the
/// authored row, is withdrawn with it. Each by edge's own producer
/// (`withdraws_attestation`, persist's envelope builder, bound-hybrid signed)
/// with this node's key: rule 1, the attester's own retraction.
///
/// Then, if nothing live binds the bytes any more, the local copy goes
/// (`Engine::evict_blob`, which first retracts this node's `holds_bytes`
/// claims). A rename's bytes stay bound by the new row, so they are kept.
async fn withdraw_rows(
    st: &DriveState,
    headers: &HeaderMap,
    owner_key_id: &str,
    plane: Plane,
    listed: &Attestation,
    file: &files::FileRow,
    reason: &str,
) -> Result<Withdrawal, String> {
    todo!("0.6 rev1: withdraw_rows used a substrate API that is gone ([E0609] no field key_id on type Arc<edge::identity::LocalSigner>: unknown field)")
}

fn withdraw_failed(detail: String) -> Response {
    refuse(
        StatusCode::INTERNAL_SERVER_ERROR,
        "drive.withdraw_failed",
        detail,
    )
}

// ─── Byte state: typed, never parsed out of a Debug string ─────────────────

/// Where a row's bytes stand on this node.
enum ByteState {
    /// Authorized, not withdrawn, held. `size` is the PLAINTEXT length.
    Here { size: Option<u64> },
    /// Not openable here, and why — a state token and its plain words.
    Absent { state: &'static str, detail: String },
}

/// The plain words for a state token. One sentence per state, so the drive,
/// the metadata route and the refusals say the same thing.
fn state_detail(state: &str) -> &'static str {
    match state {
        "not_fetched" => "on another device — the row is here, its bytes have not been pulled yet",
        "not_granted" => "this device's key does not open it — it holds no grant for these bytes",
        "awaiting_key" => "the bytes are here, but this device's key for them has not arrived yet — it follows on its own; ask again shortly",
        "withdrawn" => "withdrawn by its author — the bytes are no longer served anywhere",
        "evicted" => "these bytes were swept from this node and cannot be read here again",
        "seal_mismatch" => "the bytes did not open under this row — the row and the bytes disagree",
        _ => "the bytes could not be opened on this node",
    }
}

/// A typed persist refusal → the drive's state token. Every arm is a VARIANT,
/// never a message: a reword upstream cannot move a file between states.
fn blob_state(e: &BlobError) -> ByteState {
    let state = match e {
        BlobError::NotHeld { .. } => "not_fetched",
        BlobError::NotGranted { .. } | BlobError::NotPartyTo { .. } => "not_granted",
        BlobError::ChunkKeyNotYetGranted { .. } => "awaiting_key",
        BlobError::Withdrawn { .. } => "withdrawn",
        BlobError::Evicted { .. } => "evicted",
        BlobError::SealDidNotOpen { .. } => "seal_mismatch",
        BlobError::Purged { .. } => "taken_down",
        _ => "substrate",
    };
    ByteState::Absent {
        state,
        detail: if state == "substrate" {
            format!("{}: {e}", state_detail(state))
        } else {
            state_detail(state).to_owned()
        },
    }
}

/// Edge's typed reason → the same tokens, through `UnopenedReason::kind()` (the
/// arm's stable label), never its `Debug` rendering. Edge maps persist's
/// `Withdrawn` into `substrate` (CIRISEdge `group_content/persist_store.rs`
/// `map_err`'s catch-all), which is why every read here checks the ROW's
/// withdrawal BEFORE it opens anything.
fn unopened(reason: &crate::gone::edge::chat::UnopenedReason) -> ByteState {
    todo!("0.6 rev1: unopened used a substrate API that is gone ([E0599] no method named kind found for reference &UnopenedReason in the current scope: method not found in &UnopenedReason)")
}

/// The associated data the bytes were sealed under, rebuilt from the ROW with
/// edge's own `aad_for_open` — `None` at the plaintext tier, which persist
/// refuses AAD against (the same rule `PersistGroupContentStore::open` applies).
fn aad_for(file: &files::FileRow) -> Option<Vec<u8>> {
    todo!("0.6 rev1: aad_for used a substrate API that is gone ([E0609] no field pointer on type &FileRow: unknown field)")
}

/// **Byte state WITHOUT opening the bytes.**
///
/// The drive used to `open` — decrypt in full — every listed file to report
/// "here". Persist offers no public "may this viewer read, without reading"
/// door (its `authorize_viewer_by_tier` is `pub(crate)`), so this asks the one
/// public door that runs that predicate and then stops before the body: a
/// RANGE read starting past any possible end. Persist's range door authorizes
/// by tier, refuses a withdrawn sha, and then answers `RangeNotSatisfiable`
/// naming the PLAINTEXT size — from the row's columns for an inline blob (no
/// decryption at all) and from the manifest for a chunk DAG (one small open,
/// never a chunk). So one call yields presence, grant, withdrawal AND size.
async fn probe(st: &DriveState, file: &files::FileRow, viewer: &str) -> ByteState {
    todo!("0.6 rev1: probe used a substrate API that is gone ([E0609] no field pointer on type &FileRow: unknown field)")
}

/// The refusal for a byte state — status and id chosen TOGETHER, both literal
/// (the localization guard reads ids from an emitter's argument position; an
/// id assembled from the token would be invisible to it).
fn refuse_state(state: &str, detail: String) -> Response {
    match state {
        // NOT an error status for `not_fetched`: the row is legitimately here
        // and the bytes legitimately are not. 409 says "ask again".
        "not_fetched" => refuse(StatusCode::CONFLICT, "drive.not_fetched", detail),
        "not_granted" => refuse(StatusCode::FORBIDDEN, "drive.not_granted", detail),
        // Like `not_fetched`: legitimately not yet. 409 says "ask again".
        "awaiting_key" => refuse(StatusCode::CONFLICT, "drive.awaiting_key", detail),
        "withdrawn" => refuse(StatusCode::GONE, "drive.withdrawn", detail),
        "evicted" => refuse(StatusCode::GONE, "drive.evicted", detail),
        "seal_mismatch" => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "drive.seal_mismatch",
            detail,
        ),
        _ => refuse(StatusCode::INTERNAL_SERVER_ERROR, "drive.unopened", detail),
    }
}

fn row_withdrawn_refusal(withdraws_id: &str) -> Response {
    refuse_state(
        "withdrawn",
        format!("{} ({withdraws_id})", state_detail("withdrawn")),
    )
}

fn too_large_for_whole_read(size: u64) -> Response {
    refuse(
        StatusCode::PAYLOAD_TOO_LARGE,
        "drive.too_large_for_whole_read",
        format!(
            "this file is {size} bytes, above the {WHOLE_READ_CAP}-byte whole-read cap, and \
             this read answers it as one JSON value — read it with `?raw=1`, which streams it \
             (and serves any HTTP `Range`)"
        ),
    )
}

/// What a whole read found: the bytes, or — past every state check — a file
/// too big to hold, which a STREAMING caller serves instead of refusing.
enum WholeRead {
    Bytes(Vec<u8>, Option<u64>),
    /// Above [`WHOLE_READ_CAP`]: the file's size. The row is live and the
    /// bytes are here and open for this viewer (the probe said so); only the
    /// holding is refused.
    AboveCap(u64),
}

/// The whole plaintext, after the state and size checks a whole read owes.
/// A file above the cap is `drive.too_large_for_whole_read` — the caller
/// that can stream asks [`read_whole`] instead.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn open_whole(
    st: &DriveState,
    found: &Found,
    viewer: &str,
) -> Result<(Vec<u8>, Option<u64>), Response> {
    match read_whole(st, found, viewer).await? {
        WholeRead::Bytes(b, size) => Ok((b, size)),
        WholeRead::AboveCap(n) => Err(too_large_for_whole_read(n)),
    }
}

/// [`open_whole`] without the last refusal: above the cap it answers
/// [`WholeRead::AboveCap`] so `?raw=1` and `move` can stream.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn read_whole(st: &DriveState, found: &Found, viewer: &str) -> Result<WholeRead, Response> {
    todo!("0.6 rev1: read_whole used a substrate API that is gone ([E0599] no method named open found for struct FileRow in the current scope: method not found in FileRow)")
}

/// The row's CEG envelope, as a client's receipt sheet renders it (CSD-006,
/// CIRISServer#616): who it is about, who signed it, who can see it, what it
/// is. Read off the row, never inferred. A file row rides the producer's own
/// authority, not a consent grant, so `consent_scope` is whatever the row
/// declares — `null` for every row edge's file door writes today.
fn envelope_of(row: &Attestation) -> serde_json::Value {
    let env = &row.attestation_envelope;
    let target = ["family_key_id", "community_key_id"]
        .iter()
        .find_map(|k| env.get(*k).and_then(serde_json::Value::as_str));
    serde_json::json!({
        "attestation_id": row.attestation_id,
        "attestation_type": row.attestation_type,
        "attesting_key_id": row.attesting_key_id,
        "attested_key_id": row.attested_key_id,
        "subject_key_ids": row.subject_key_ids,
        "cohort_scope": row.cohort_scope,
        "cohort_target": target,
        (crate::gone::persist::federation::envelope::paths::DIMENSION): crate::gone::persist::federation::admission::envelope_dimension(env),
        "tier": row.tier,
        "consent_scope": env.get("consent_scope"),
        "asserted_at": row.asserted_at.to_rfc3339(),
    })
}

/// The row an edge rename replaced, when `file` is one (edge v33.1
/// `files::rename`). Edge's renamed row does not name its prior; the prior's
/// `supersedes` names the replacement (`replacement_attestation_id`). The
/// prior is a SUPERSEDED row of the same room, author and blob, so it is found
/// in edge's lifecycle listing, and the link read off its composer. A
/// read-time walk, used by the metadata read only — not per listed row.
async fn renamed_from(
    st: &DriveState,
    caller: &str,
    room: &ScopeRoom,
    file: &files::FileRow,
) -> Option<String> {
    todo!("0.6 rev1: renamed_from used a substrate API that is gone ([E0425] cannot find function in_room_with in module files: not found in files)")
}

fn replaces_of(row: &Attestation) -> Option<String> {
    row.attestation_envelope
        .get(FIELD_REPLACES)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

// ─── Routes ────────────────────────────────────────────────────────────────

/// `POST /v1/files` — write a file at a chosen cohort. JSON or multipart.
async fn write_file(
    State(st): State<DriveState>,
    headers: HeaderMap,
    // The RAW body: the multipart form streams it (0.5.218), so no extractor
    // may buffer it first. Both forms' ceilings are enforced in
    // `parse_upload`.
    body: Body,
) -> Response {
    let owner = match drive_author(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    // DECLARED-CONFORMANCE GATE, ahead of the membership read (Codex,
    // CIRISServer#628). A file published into a cohort room is a
    // federation-wire production exactly as a chat message is, so a node
    // declared consumer-only must not author one — `contacts_chat` gates its
    // author door on the same verb, and a producer that skipped it would make
    // the declaration a statement the node does not keep.
    //
    // ORDER IS LOAD-BEARING, for the same reason it is in chat: this is a pure
    // function of the node's OWN declaration, so answering it first cannot
    // leak whether a cohort exists here, where the membership check below
    // necessarily touches the directory.
    if let Some(resp) =
        crate::conformance::require_op(&st.engine, crate::auth::gate::CapabilityVerb::ChatAuthor)
            .await
    {
        return resp;
    }
    let up = match parse_upload(&headers, body).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let Some(cohort_token) = up.cohort.as_deref() else {
        return bad_body(
            "an upload must name its `cohort` (self | family | community) — there is no default \
             audience for a file"
                .to_owned(),
        );
    };
    let cohort = match Cohort::parse(Some(cohort_token)) {
        Ok(c) => c,
        Err(e) => return refuse(StatusCode::BAD_REQUEST, "drive.unknown_cohort", e),
    };
    let room = match room_for(cohort, up.room_id.as_deref(), &owner.key_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Err(e) = require_cohort_member(&st, &owner.key_id, cohort, &room).await {
        return e;
    }
    let media_type = up
        .media_type
        .clone()
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    match publish_upload(
        &st,
        &headers,
        &owner.key_id,
        cohort,
        &room,
        up.bytes,
        &media_type,
        up.filename.as_deref(),
    )
    .await
    {
        Ok((published, addressed)) => (
            StatusCode::OK,
            Json(write_response(&published, addressed, &room, None, vec![])),
        )
            .into_response(),
        Err(e) => e,
    }
}

/// The drive's resume cursor: which room, and where in it. Opaque to clients
/// (base64url JSON); the persist cursor inside is persist's own, never minted
/// here — a cursor this server built would be a second spelling of persist's
/// ordering.
#[derive(Debug, Serialize, Deserialize)]
struct DriveCursor {
    room: String,
    #[serde(default)]
    at: Option<crate::gone::persist::ceg::AttestationCursor>,
}

fn room_key(room: &ScopeRoom) -> String {
    todo!("0.6 rev1: room_key used a substrate API that is gone ([E0599] no method named row_scope_token found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom)")
}

fn encode_cursor(c: &DriveCursor) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(c).unwrap_or_default())
}

fn decode_cursor(s: &str) -> Option<DriveCursor> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim())
        .ok()?;
    serde_json::from_slice(&raw).ok()
}

/// `GET /v1/drive` — everything this identity can reach, with the bytes' state
/// named per row, a page at a time.
async fn read_drive(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Query(q): Query<DriveQuery>,
) -> Response {
    todo!("0.6 rev1: read_drive used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

/// `GET /v1/files/{attestation_id}/meta` — everything about a file except its
/// bytes, without opening them.
async fn file_meta(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Response {
    todo!("0.6 rev1: file_meta used a substrate API that is gone ([E0599] no method named row_scope_token found for struct ScopeRoom in the current scope: method not found in ScopeRoom)")
}

/// `GET /v1/files/{attestation_id}/custody` — **which of my devices this file
/// is on, out of how many** (`FSD/FILE_CUSTODY.md`; the source walk is in
/// [`crate::file_custody`]'s module doc).
///
/// THE SAME DOORS AS THE BYTES, IN THE SAME ORDER. The owner session
/// (`drive.owner_session_required`), the cohort named and membership-checked
/// (`room_from_query`), the row found through edge's gated reader
/// (`find_file`), a withdrawn row answered 410 exactly as a read is — and then
/// persist's custody door, asked as the drive's viewer key, which runs
/// `read_any_for_viewer`'s tier gate: a viewer who cannot open the bytes gets
/// the byte read's refusal (`drive.not_granted`, `drive.evicted`, …)
/// through the same `refuse_state`, and learns nothing about who else can.
/// A custody view is not a side door to the access list.
///
/// A device that holds the ROW but not yet the bytes gets a 200, not the byte
/// read's 409 (the maintainer's ruling on #704: "no copy here is a receipt
/// (node responsive, no copy)"): the view is authorized by the row, and this
/// device's own entry is `holds: "none"` with `checked_at`. Persist's custody
/// reads the blob's head row, which such a device does not have, so `access`,
/// `size_bytes` and the announced holders are `null`/empty there and a `why`
/// says so; the device that wrote the file is the complete answer — it is
/// also the device that admits every receipt.
async fn file_custody(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Response {
    todo!("0.6 rev1: file_custody used a substrate API that is gone ([E0599] no method named custody found for struct FileRow in the current scope: method not found in FileRow)")
}

/// A single `Range: bytes=…` request, resolved against the plaintext size.
enum RangeAsk {
    /// No usable Range header: serve the whole file.
    Whole,
    /// Serve `[start, end]` inclusive.
    Part(u64, u64),
    /// RFC 9110 §14.4: 416.
    Unsatisfiable,
}

/// RFC 9110 §14.1.2, one range. A multi-range or malformed header is IGNORED
/// (the whole representation is served), which the RFC permits; a range past
/// the end is 416; an end past the file is clamped to it (RFC 9110 §14.1.2 —
/// the HTTP door clamps, edge's `open_range` does not, so the clamp is HERE
/// and edge is only ever asked for bytes that exist).
///
/// No cap on a range's LENGTH since 0.5.218. Before it, a satisfiable range
/// longer than [`WHOLE_READ_CAP`] was shortened to it, because the range was
/// read into memory in one call. It is now served in [`streaming::RANGE_WINDOW`]
/// windows (edge's `FileRow::open_range`, CIRISEdge#737), so `bytes=0-` on a
/// 2 GiB file is 2 GiB in 1 MiB steps, never 2 GiB held.
fn parse_range(h: Option<&str>, total: u64) -> RangeAsk {
    let Some(spec) = h.and_then(|v| v.trim().strip_prefix("bytes=")) else {
        return RangeAsk::Whole;
    };
    if spec.contains(',') {
        return RangeAsk::Whole;
    }
    let Some((a, b)) = spec.split_once('-') else {
        return RangeAsk::Whole;
    };
    let (a, b) = (a.trim(), b.trim());
    let (start, end) = if a.is_empty() {
        // Suffix: the last `n` bytes.
        let Ok(n) = b.parse::<u64>() else {
            return RangeAsk::Whole;
        };
        if n == 0 || total == 0 {
            return RangeAsk::Unsatisfiable;
        }
        (total.saturating_sub(n), total - 1)
    } else {
        let Ok(s) = a.parse::<u64>() else {
            return RangeAsk::Whole;
        };
        let e = if b.is_empty() {
            u64::MAX
        } else {
            match b.parse::<u64>() {
                Ok(e) if e >= s => e,
                _ => return RangeAsk::Whole,
            }
        };
        if s >= total {
            return RangeAsk::Unsatisfiable;
        }
        (s, e.min(total - 1))
    };
    RangeAsk::Part(start, end)
}

/// `Content-Disposition: attachment` with the file's name — an ASCII fallback
/// (`filename=`) and the exact UTF-8 name (`filename*=`, RFC 6266 / 5987).
fn content_disposition(filename: Option<&str>) -> HeaderValue {
    let Some(name) = filename.filter(|n| !n.trim().is_empty()) else {
        return HeaderValue::from_static("attachment");
    };
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let v = format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
        urlencoding::encode(name)
    );
    HeaderValue::from_str(&v).unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

/// `GET /v1/files/{attestation_id}` — the bytes, or the reason they are not
/// here. JSON by default; `?raw=1` answers the bytes themselves, with `Range`.
///
/// # What streams and what does not (0.5.218)
///
/// * **JSON** (no `raw`): whole, always — the bytes are one base64 value.
///   Above [`WHOLE_READ_CAP`] it is `413 drive.too_large_for_whole_read`,
///   pointing at `?raw=1`.
/// * **`?raw=1`, no `Range`, at or below the cap**: whole, as before, with
///   RFC 9530 `Repr-Digest` computed over the bytes in hand.
/// * **`?raw=1`, no `Range`, above the cap**: STREAMED from edge's
///   `FileRow::chunks()` (one ≤ 1 MiB chunk in hand, [`streaming::IN_FLIGHT`]
///   queued), `Content-Length` from the probe. **No `Repr-Digest`**: the
///   header precedes the body, and the digest of a streamed body is known
///   only after its last byte. Computing it first would mean decrypting the
///   whole file twice or holding it — the exact cost streaming exists to
///   avoid — and a header that promised a digest the node had not computed
///   would be worse than none. The plaintext digest a client verifies
///   against is `content_digest` on the JSON read or `/meta`, where it can be
///   computed (at or below the cap); above it a client hashes what it
///   receives against the row's own claim when edge's file row carries one
///   (CIRISEdge#638).
/// * **`?raw=1` with `Range`**: any satisfiable single range, of any length,
///   through `FileRow::open_range` in [`streaming::RANGE_WINDOW`] windows —
///   never a `Repr-Digest` (a 206 is not the representation).
///
/// A streamed body's FIRST item is awaited before the status line, so a
/// refusal the probe could not foresee is still a status; a failure after it
/// tears the body (see `drive/streaming.rs`).
/// `GET /v1/files/{id}/rendition` — `?size=display|thumb|info` and
/// `?play=loop|once|still`, plus the read's `cohort` / `room_id`.
#[derive(Debug, Deserialize)]
pub struct RenditionQuery {
    #[serde(default)]
    pub cohort: Option<String>,
    #[serde(default)]
    pub room_id: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub play: Option<String>,
}



/// The access every read of a file's bytes goes through: a session, the
/// room, the row as the owner sees it, the room's moderation, this node's
/// key. Answers the file, its descriptor and the viewer key.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn open_for_viewer(
    st: &DriveState,
    headers: &HeaderMap,
    attestation_id: &str,
    q: &FileQuery,
) -> Result<(Found, Described, String), Response> {
    let Some(owner) = crate::drive_auth::owner(st, headers).await else {
        return Err(drive_no_session());
    };
    let (_, room) = room_from_query(st, &owner.key_id, q).await?;
    let found = find_file(st, &owner.key_id, &room, attestation_id, Plane::Drive).await?;
    // A FLAGGED FILE OPENS ONLY FOR A VIEWER WHO CHOSE TO SEE IT: whole, raw
    // or rendered, the bytes are the same bytes.
    let viewer = viewer_key(st).await.map_err(|e| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "drive.no_node_key",
            format!("resolve this node's key: {e}"),
        )
    })?;
    let described = describe(st, &found.file, &viewer).await;
    Ok((found, described, viewer))
}

async fn read_file(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Response {
    todo!("0.6 rev1: read_file used a substrate API that is gone ([E0609] no field attestation_id on type FileRow: unknown field)")
}

/// An edge read refusal on a raw read, before the status line: the byte-state
/// words for an unopened file, 416 for a range edge found outside it.
fn read_refusal(e: &files::FileError) -> Response {
    todo!("0.6 rev1: read_refusal used a substrate API that is gone ([E0599] no associated function or constant named Unopened found for struct FileError in the current scope: associated function or constant n)")
}

/// `PUT /v1/files/{attestation_id}` — replace a file's bytes. Author only.
/// Publishes the new row, THEN withdraws the old one, so a failure between the
/// two leaves both rather than neither.
async fn replace_file(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
    // Raw, as `write_file`'s: the multipart form streams.
    body: Body,
) -> Response {
    let owner = match drive_author(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(resp) =
        crate::conformance::require_op(&st.engine, crate::auth::gate::CapabilityVerb::ChatAuthor)
            .await
    {
        return resp;
    }
    let (cohort, room) = match room_from_query(&st, &owner.key_id, &q).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let found = match find_file(&st, &owner.key_id, &room, &attestation_id, Plane::Drive).await {
        Ok(f) => f,
        Err(e) => return e,
    };
    if let Err(e) = require_author(&st, &owner.key_id, &found.row) {
        return e;
    }
    if let Some(w) = &found.withdrawn_by {
        return row_withdrawn_refusal(w);
    }
    let up = match parse_upload(&headers, body).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    // Unnamed members keep the old file's: a replace changes the BYTES. The
    // old name and type are read through the descriptor (CIRISEdge#698).
    let old = describe_here(&st, &found.file).await;
    let media_type = up
        .media_type
        .clone()
        .or_else(|| old.media_type.clone())
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let filename = up.filename.clone().or_else(|| old.filename.clone());
    let (published, addressed) = match publish_upload(
        &st,
        &headers,
        &owner.key_id,
        cohort,
        &room,
        up.bytes,
        &media_type,
        filename.as_deref(),
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return e,
    };
    let w = match withdraw_rows(
        &st,
        &headers,
        &owner.key_id,
        Plane::Drive,
        &found.row,
        &found.file,
        "replaced by its author",
    )
    .await
    {
        Ok(w) => w,
        Err(e) => return withdraw_failed(e),
    };
    tracing::info!(
        old = %attestation_id, new = %readable_id(&published), evicted = w.evicted,
        "drive: file replaced — new row published, old rows withdrawn"
    );
    (
        StatusCode::OK,
        Json(write_response(
            &published,
            addressed,
            &room,
            Some(attestation_id),
            w.withdrawn,
        )),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RenameRequest {
    pub filename: String,
}

/// `POST /v1/files/{attestation_id}/rename` — a new row over the SAME bytes
/// (no re-upload, no re-seal), then the old row withdrawn. Author only.
async fn rename_file(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
    body: Result<Json<RenameRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    todo!("0.6 rev1: rename_file used a substrate API that is gone ([E0425] cannot find function rename in module files: not found in files)")
}

/// `DELETE /v1/files/{attestation_id}` — withdraw a file. Author only
/// (subject take-back is FSD §7). Persist then refuses every read of the bytes
/// (CC 2.3), the local copy is evicted, and holders drop it on their next pass.
async fn withdraw_file(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Response {
    let owner = match drive_author(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(resp) =
        crate::conformance::require_op(&st.engine, crate::auth::gate::CapabilityVerb::ChatAuthor)
            .await
    {
        return resp;
    }
    let (_, room) = match room_from_query(&st, &owner.key_id, &q).await {
        Ok(r) => r,
        Err(e) => return e,
    };
    let found = match find_file(&st, &owner.key_id, &room, &attestation_id, Plane::Drive).await {
        Ok(f) => f,
        Err(e) => return e,
    };
    if let Err(e) = require_author(&st, &owner.key_id, &found.row) {
        return e;
    }
    if let Some(w) = &found.withdrawn_by {
        return row_withdrawn_refusal(w);
    }
    match withdraw_rows(
        &st,
        &headers,
        &owner.key_id,
        Plane::Drive,
        &found.row,
        &found.file,
        "withdrawn by its author",
    )
    .await
    {
        Ok(w) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "attestation_id": attestation_id,
                "withdrawn": w.withdrawn,
                "evicted": w.evicted,
            })),
        )
            .into_response(),
        Err(e) => withdraw_failed(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct MoveRequest {
    pub cohort: String,
    #[serde(default)]
    pub room_id: Option<String>,
    /// Keep the source row (a copy / "share to") instead of withdrawing it.
    #[serde(default)]
    pub keep_source: bool,
}

/// `POST /v1/files/{attestation_id}/move` — reseal at the target room's tier,
/// publish there, and (unless `keep_source`) withdraw the source. "Going out
/// asks": this call IS the ask. Author only, and a member of the target.
async fn move_file(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    Query(q): Query<FileQuery>,
    body: Result<Json<MoveRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    todo!("0.6 rev1: move_file used a substrate API that is gone ([E0425] cannot find function canonicalizes in this scope: not found in this scope)")
}

fn file_error(e: &files::FileError, room: &ScopeRoom) -> Response {
    todo!("0.6 rev1: file_error used a substrate API that is gone ([E0223] ambiguous associated type)")
}

/// A self or family room: the content S1 keeps on personal devices only.
fn personal_room(room: &ScopeRoom) -> bool {
    todo!("0.6 rev1: personal_room used a substrate API that is gone ([E0223] ambiguous associated type)")
}

/// Is this node a personal device (phone / laptop) under S1?
fn personal_device_class() -> bool {
    use crate::gone::persist::federation::types::device_class;
    matches!(
        crate::backend::host_device_class(),
        device_class::PHONE | device_class::LAPTOP
    )
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("bytes_base64 is not base64: {e}"))
}

fn base64_encode(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

// ─────────────────────────────────────────────────────────────────────────────
// NOTES — self-chat as a note-taking mechanism
// ─────────────────────────────────────────────────────────────────────────────
//
// A note is a chat message in the SELF room: same row shape, same sealed body,
// same crossing — the only difference is the room, and therefore the audience.
// That is the whole design. Writing a note is talking to yourself across your
// own devices, so it needs no new object: the self room already means "this
// identity's devices", the body is already sealed to the room's tier, and the
// row already crosses `With::MyDevices`.
//
// It also gets the properties for free that a bespoke notes table would have
// had to re-earn: a note is a CEG row with an author and a time, it is
// invisible to the substrate (CC 5.2 — no holder claim is emitted for self),
// and it reaches a new device through the same retroactive re-grant as
// everything else the owner holds. Editing one is the same replace-and-withdraw
// as a file; deleting one is the same withdrawal.

#[derive(Debug, Deserialize)]
pub struct NoteWrite {
    pub body: String,
}

#[derive(Debug, Serialize)]
pub struct Note {
    pub attestation_id: String,
    pub asserted_at: String,
    pub author_key_id: String,
    /// The note, when this device can open it; `None` with `state` saying why.
    pub body: Option<String>,
    /// One of [`BYTE_STATES`] — the SAME words `GET /v1/drive` uses for the same
    /// fact (CIRISServer#644: notes said `open` where the drive said `here`) —
    /// plus `unreadable`, the one note-only fact: the bytes opened and are not
    /// UTF-8 text.
    pub state: String,
    pub detail: String,
}

/// A note is an UNNAMED text row in the self room. Both conditions, because
/// both are what `write_note` stamps: `text/plain` and `filename: None`. The
/// media type alone is not enough — `POST /v1/files` can put a named `.txt` in
/// the same room, and a notes list that swallowed it would report somebody's
/// uploaded file as something they had written.
///
/// Read through the DESCRIPTOR (CIRISEdge#698): a sealed row's clear members
/// are `None`, so testing them would call every sealed upload a note. A row
/// whose descriptor did not open here is not known to be a note and is not
/// listed as one.
fn is_note(d: &Described) -> bool {
    d.how != "sealed"
        && d.media_type
            .as_deref()
            .is_some_and(|m| m.starts_with("text/plain"))
        && d.filename.is_none()
}

#[allow(clippy::result_large_err)] // the Err IS an axum Response
fn require_note_body(body: &str) -> Result<(), Response> {
    if body.trim().is_empty() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "notes.empty",
            "A note with nothing in it isn't a note.".into(),
        ));
    }
    Ok(())
}

/// Publish a note's text into the self room. See `write_note` for why a note
/// is a file and not a chat row.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn publish_note(
    st: &DriveState,
    headers: &HeaderMap,
    owner_key_id: &str,
    body: &str,
) -> Result<(files::PublishedFile, ScopeRoom), Response> {
    todo!("0.6 rev1: publish_note used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

/// `POST /v1/notes` — write a note to yourself.
async fn write_note(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Json(req): Json<NoteWrite>,
) -> Response {
    todo!("0.6 rev1: write_note used a substrate API that is gone ([E0599] ScopeRoom doesn't implement std::fmt::Display: method cannot be called on ScopeRoom due to unsatisfied trait bounds)")
}

/// The note `attestation_id` in the owner's self room, author-checked — or
/// `notes.not_found` for anything that is not one of their live notes.
#[allow(clippy::result_large_err)] // the Err IS an axum Response
async fn find_own_note(
    st: &DriveState,
    owner_key_id: &str,
    attestation_id: &str,
) -> Result<Found, Response> {
    todo!("0.6 rev1: find_own_note used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

/// `PUT /v1/notes/{attestation_id}` — edit a note: the new text is a new note
/// row, and the old one is withdrawn.
async fn update_note(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
    body: Result<Json<NoteWrite>, axum::extract::rejection::JsonRejection>,
) -> Response {
    todo!("0.6 rev1: update_note used a substrate API that is gone ([E0599] ScopeRoom doesn't implement std::fmt::Display: method cannot be called on ScopeRoom due to unsatisfied trait bounds)")
}

/// `DELETE /v1/notes/{attestation_id}` — withdraw a note.
async fn withdraw_note(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Path(attestation_id): Path<String>,
) -> Response {
    let owner = match notes_author(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(resp) =
        crate::conformance::require_op(&st.engine, crate::auth::gate::CapabilityVerb::ChatAuthor)
            .await
    {
        return resp;
    }
    let found = match find_own_note(&st, &owner.key_id, &attestation_id).await {
        Ok(f) => f,
        Err(e) => return e,
    };
    match withdraw_rows(
        &st,
        &headers,
        &owner.key_id,
        Plane::Notes,
        &found.row,
        &found.file,
        "withdrawn by its author",
    )
    .await
    {
        Ok(w) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "attestation_id": attestation_id,
                "withdrawn": w.withdrawn,
                "evicted": w.evicted,
            })),
        )
            .into_response(),
        Err(e) => withdraw_failed(e),
    }
}

/// `GET /v1/notes` — your notes, newest first, with unopened ones named and
/// withdrawn ones gone.
async fn read_notes(
    State(st): State<DriveState>,
    headers: HeaderMap,
    Query(q): Query<DriveQuery>,
) -> Response {
    todo!("0.6 rev1: read_notes used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

/// `GET /v1/media/policy` — this node's media render policy (CIRISServer#643),
/// published ahead of the ingest pipeline (#614). See [`crate::media_gate::policy`].
async fn media_policy() -> Response {
    (StatusCode::OK, Json(crate::media_gate::policy())).into_response()
}

pub fn router(
    engine: Arc<Engine>,
    node_signer: Arc<crate::gone::edge::identity::LocalSigner>,
    user_seed_dir: std::path::PathBuf,
    // CIRISEdge#499 — the same plane the chat router is given. The drive does
    // not INSTALL rooms (that needs the group registry) but it must be able to
    // say whether one is addressed, or a write reports `crossed` for bytes
    // nobody can fetch.
    scope_lifecycle: Option<Arc<crate::gone::edge::scope_lifecycle::ScopeLifecycle>>,
) -> Router {
    let state = DriveState {
        engine,
        node_signer,
        user_seed_dir,
        scope_lifecycle,
    };
    // THE UPLOAD ROUTES ONLY carry a raised body limit. axum's 2 MB default
    // stands everywhere else; before 0.5.216 it stood HERE too, so the largest
    // file anyone could upload was ~1.5 MB of base64 while the comment on the
    // form said edge capped at 1 MiB — two stale numbers, neither the real one.
    //
    // Since 0.5.218 the upload handlers take the RAW body (the multipart form
    // streams it to the seal) and enforce their two ceilings themselves —
    // [`UPLOAD_BODY_LIMIT`] for JSON, [`STREAMED_UPLOAD_BODY_LIMIT`] for
    // multipart — in `parse_upload`, so no `DefaultBodyLimit` layer is needed
    // (axum's limit applies only to the buffering extractors).
    use axum::routing::{get, post, put};
    Router::new()
        .route("/v1/files", post(write_file))
        .route("/v1/drive", get(read_drive))
        // Public: a node's render policy is what its clients need BEFORE they
        // hold a session, and it discloses nothing about anyone (#643).
        .route("/v1/media/policy", get(media_policy))
        .route(
            "/v1/files/{attestation_id}",
            get(read_file).put(replace_file).delete(withdraw_file),
        )
        .route("/v1/files/{attestation_id}/meta", get(file_meta))
        .route("/v1/files/{attestation_id}/custody", get(file_custody))
        .route("/v1/files/{attestation_id}/rename", post(rename_file))
        .route("/v1/files/{attestation_id}/move", post(move_file))
        .route("/v1/notes", get(read_notes).post(write_note))
        .route(
            "/v1/notes/{attestation_id}",
            put(update_note).delete(withdraw_note),
        )
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upload_limit_admits_a_capped_file_in_either_form() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 3 * 1024]);
        assert!(b64.len() <= 4 * 1024);
        assert!(UPLOAD_BODY_LIMIT > WHOLE_READ_CAP.div_ceil(3) * 4);
        assert_eq!(WHOLE_READ_CAP, 64 * 1024 * 1024);
        // The streamed form: edge's ~2.5 GiB, well above the whole-read cap,
        // and its body limit leaves room for the form around the file.
        const { assert!(STREAMED_FILE_CEILING > WHOLE_READ_CAP as u64 * 32) };
        const { assert!(STREAMED_UPLOAD_BODY_LIMIT > STREAMED_FILE_CEILING) };
    }

    #[test]
    fn a_range_is_resolved_against_the_plaintext_size() {
        assert!(matches!(parse_range(None, 10), RangeAsk::Whole));
        assert!(matches!(
            parse_range(Some("bytes=2-4"), 10),
            RangeAsk::Part(2, 4)
        ));
        assert!(matches!(
            parse_range(Some("bytes=5-"), 10),
            RangeAsk::Part(5, 9)
        ));
        assert!(matches!(
            parse_range(Some("bytes=-3"), 10),
            RangeAsk::Part(7, 9)
        ));
        assert!(matches!(
            parse_range(Some("bytes=8-100"), 10),
            RangeAsk::Part(8, 9)
        ));
        // No length cap (0.5.218): a range longer than the whole-read cap is
        // served whole, in windows.
        let big = 3 * WHOLE_READ_CAP as u64;
        assert!(matches!(
            parse_range(Some("bytes=0-"), big),
            RangeAsk::Part(0, e) if e == big - 1
        ));
        assert!(matches!(
            parse_range(Some("bytes=10-"), 10),
            RangeAsk::Unsatisfiable
        ));
        assert!(matches!(
            parse_range(Some("bytes=-0"), 10),
            RangeAsk::Unsatisfiable
        ));
        // Ignored, per RFC 9110: multi-range and malformed.
        assert!(matches!(
            parse_range(Some("bytes=0-1,4-5"), 10),
            RangeAsk::Whole
        ));
        assert!(matches!(
            parse_range(Some("bytes=5-2"), 10),
            RangeAsk::Whole
        ));
        assert!(matches!(
            parse_range(Some("items=0-1"), 10),
            RangeAsk::Whole
        ));
    }

    #[test]
    fn content_disposition_names_the_file_in_both_forms() {
        let v = content_disposition(Some("Mira's \"boat\" — 1.jpg"));
        let s = v.to_str().expect("ascii header");
        assert!(s.starts_with("attachment; filename=\""));
        assert!(s.contains("filename*=UTF-8''"));
        assert!(
            !s.contains("\"boat\""),
            "a quote inside the name is escaped: {s}"
        );
        assert_eq!(content_disposition(None), "attachment");
    }
}
