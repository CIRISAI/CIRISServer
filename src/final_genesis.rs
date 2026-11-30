//! **The final genesis** (`FSD/FINAL_GENESIS.md`) — the ceremony routes over
//! persist's assembler (`ciris_persist::federation::genesis::ceremony`,
//! CIRISPersist#973).
//!
//! One ceremony mints the whole root at once: every serve node's record, the
//! labelled charter (successor and per-holder recovery commitments), one
//! quorum-scrubbed grant per serve node, the lifecycle row, the
//! `humanity-accord` family record and the `ciris-canonical` birth record — all
//! carried in ONE bundle, which is the only genesis artifact.
//!
//! The server holds no envelope rules of its own. persist plans the items,
//! recomputes their bytes on every call, verifies each partial as it arrives
//! and runs `verify_ceremony_outputs` at `finish`. The server's part:
//!
//! - **plan** — gather the inputs (the compiled holder roster, the serve nodes,
//!   the operator's successor and recovery keys), stamp `produced_at` ONCE from
//!   this host's clock, and store the state;
//! - **sign** — open one holder's YubiKey + USB pair, sign every item persist
//!   says that holder owes NOW (`next_items`), hand each partial to
//!   `add_partial`, store the state. A holder signs twice: round one (records
//!   and rows), then round two (the two genesis records and the authorization),
//!   which opens once every holder has signed the charter;
//! - **status** — what is owed, by whom;
//! - **finish** — assemble, verify, and write the bundle beside the state.
//!
//! The state lives in `<home>/final-genesis/state.json`, so a restart mid-
//! ceremony resumes with byte-identical items. Every route is loopback-only
//! (it is merged into the accord router's loopback half).

// The helpers return a ready refusal (`Response`) as their error so each route
// can `?`/`return` it as-is; boxing it buys nothing on a loopback ceremony.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;

use crate::gone::persist::federation::genesis::ceremony::{
    CeremonyError, CeremonyInputs, CeremonyState, CommunityInput, ServeNodeInput,
};
use crate::gone::persist::federation::trust_root::CommittedKey;
use crate::gone::persist::prelude::Engine;

/// The `ciris-canonical` community's display name.
pub const COMMUNITY_NAME: &str = "CIRIS Canonical Services";
/// The infrastructure community's key id.
pub const COMMUNITY_KEY_ID: &str = "ciris-canonical";
/// What the charter and every grant confer (the existing charter's set).
pub const GENESIS_SCOPE: [&str; 4] = [
    "infra:attest",
    "infra:serve",
    "infra:store",
    "infra:transport",
];
/// A serve node's roles: `infra:serve` alone was withheld on the mesh; the
/// registry slice walks for `infra:attest`.
pub const SERVE_NODE_ROLES: [&str; 4] = GENESIS_SCOPE;

#[derive(Clone)]
struct FinalGenesisState {
    engine: Arc<Engine>,
    home: std::path::PathBuf,
}

/// Where a genesis door replays a bundle (persist v60): a throwaway in-memory
/// database, on any backend this node stores to. It holds only what a fresh node
/// holds, and the replay is a verification, so it need not be the live backend.
async fn replay_scratch() -> Result<crate::gone::persist::store::SqliteBackend, Response> {
    crate::gone::persist::store::SqliteBackend::open_in_memory()
        .await
        .map_err(|e| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": format!("genesis scratch: {e:#}") })),
            )
                .into_response()
        })
}

/// One ceremony transaction at a time on this node: every route that reads
/// the state (or recovery file), changes it and writes it back holds this for
/// the whole read-modify-write. Two holders signing at once otherwise load the
/// same state and the later write drops the earlier holder's verified
/// partials (Codex on #725).
static CEREMONY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn dir(home: &std::path::Path) -> std::path::PathBuf {
    home.join("final-genesis")
}
fn state_path(home: &std::path::Path) -> std::path::PathBuf {
    dir(home).join("state.json")
}
fn bundle_path(home: &std::path::Path) -> std::path::PathBuf {
    dir(home).join("canonical_seed.json")
}
fn recovery_path(home: &std::path::Path) -> std::path::PathBuf {
    dir(home).join("recovery-keys.json")
}

/// The six keys of the original accord ceremony (2026-07): the seated holders
/// A1/B1/C1 and their vaulted spares A2/B2/C2, public halves only, copied from
/// CIRISVerify's committed custody trail (`accord_ceremony_artifacts/holders`,
/// #157, verified in CI against the Yubico attestation root). The holders are
/// pinned equal to persist's baked roster by `tests/accord_ceremony_keys.rs`,
/// which is what makes the spares beside them trustworthy.
const ACCORD_CEREMONY_KEYS: &str = include_str!("../genesis/accord_ceremony_keys.json");

/// Every ceremony key by id (A1, B1, C1, A2, B2, C2).
pub fn accord_ceremony_keys() -> BTreeMap<String, CommittedKey> {
    #[derive(Deserialize)]
    struct File {
        keys: BTreeMap<String, CommittedKey>,
    }
    serde_json::from_str::<File>(ACCORD_CEREMONY_KEYS)
        .map(|f| f.keys)
        .unwrap_or_default()
}

/// The maintainer's pairing (2026-10-02: "Yes those are the recovery keys"):
/// each seated holder recovers with its own spare — A1 → A2, B1 → B2, C1 → C2.
pub const RECOVERY_PAIRING: [(&str, &str); 3] = [("A1", "A2"), ("B1", "B2"), ("C1", "C2")];

/// The spare `holder` must recover with, when `holder` is one of the seated
/// A1/B1/C1 (`None` for any other roster, e.g. a test anchor's).
fn paired_spare(holder: &str) -> Option<&'static str> {
    RECOVERY_PAIRING
        .iter()
        .find(|(h, _)| *h == holder)
        .map(|(_, spare)| *spare)
}

/// The recovery keys a ceremony may commit: every holder of the seated roster
/// with its OWN spare (A1 → A2, B1 → B2, C1 → C2), and no key named for two
/// holders on any roster. Checked on what `/recovery-key` records and on what
/// `plan` commits — from the request or merged from the record (Codex on
/// #725/#726: B2 recorded for A1 was accepted, and the merge then committed B2
/// for two holders).
fn check_recovery_keys(keys: &BTreeMap<String, CommittedKey>) -> Result<(), Response> {
    for (holder, key) in keys {
        if let Some(spare) = paired_spare(holder) {
            if key.key_id != spare {
                return Err(refuse(
                    StatusCode::BAD_REQUEST,
                    "final_genesis.recovery_key_wrong_holder",
                    format!(
                        "{holder} recovers with {spare} (the accord pairing), not {}",
                        key.key_id
                    ),
                ));
            }
        }
        if let Some((other, _)) = keys
            .iter()
            .find(|(h, k)| *h != holder && k.key_id == key.key_id)
        {
            return Err(refuse(
                StatusCode::CONFLICT,
                "final_genesis.recovery_key_shared",
                format!(
                    "{} is named as the recovery key of both {holder} and {other}",
                    key.key_id
                ),
            ));
        }
    }
    Ok(())
}

/// The recovery keys from the ceremony record, keyed by holder — for the
/// holders actually on `roster` only (so a test-anchor roster gets none).
fn recorded_ceremony_recovery_keys(roster: &[String]) -> BTreeMap<String, CommittedKey> {
    let keys = accord_ceremony_keys();
    RECOVERY_PAIRING
        .iter()
        .filter(|(holder, _)| roster.iter().any(|r| r == holder))
        .filter_map(|(holder, spare)| keys.get(*spare).map(|k| ((*holder).to_string(), k.clone())))
        .collect()
}

/// The recovery keys plan uses when the request names none, per holder: the
/// key read off that holder's spare (`POST /recovery-key`, source
/// `"hardware"`) over the original ceremony's record (`"record"`). Merged per
/// holder, so verifying one spare against its token and not the others still
/// plans (CIRISClient#154: an all-or-nothing file broke a partial check). The
/// hardware read is already refused unless it equals the record.
fn effective_recovery_keys(
    home: &std::path::Path,
    roster: &[String],
) -> BTreeMap<String, (CommittedKey, &'static str)> {
    let mut keys: BTreeMap<String, (CommittedKey, &'static str)> =
        recorded_ceremony_recovery_keys(roster)
            .into_iter()
            .map(|(h, k)| (h, (k, "record")))
            .collect();
    for (h, k) in load_recovery(home) {
        keys.insert(h, (k, "hardware"));
    }
    keys
}

/// The recovery keys recorded so far (holder key id → committed key).
fn load_recovery(home: &std::path::Path) -> BTreeMap<String, CommittedKey> {
    std::fs::read_to_string(recovery_path(home))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn refuse(code: StatusCode, reason: &str, detail: impl Into<String>) -> Response {
    (
        code,
        Json(serde_json::json!({ "error": reason, "reason_id": reason, "detail": detail.into() })),
    )
        .into_response()
}

fn ceremony_refusal(e: &CeremonyError) -> Response {
    todo!("0.6 rev1: ceremony_refusal used a substrate API that is gone ([E0599] no method named as_str found for reference &CeremonyError in the current scope: method not found in &CeremonyError)")
}

fn load(home: &std::path::Path) -> Result<CeremonyState, Response> {
    todo!("0.6 rev1: load used a substrate API that is gone ([E0599] no associated function or constant named from_json found for struct CeremonyState in the current scope: associated function or const)")
}

fn store(home: &std::path::Path, state: &CeremonyState) -> Result<(), Response> {
    todo!("0.6 rev1: store used a substrate API that is gone ([E0599] no method named to_json found for reference &CeremonyState in the current scope: method not found in &CeremonyState)")
}

// ─── plan ───────────────────────────────────────────────────────────────────

/// One serve node: either just its key id (its record is read from this
/// node's directory) or its full input (a node minted elsewhere whose record
/// has not reached this directory yet).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ServeNodeSpec {
    Id(String),
    /// Its key id and the address peers dial it at — `transport_hints:
    /// [{kind: "ip", destination: "host:4242"}]`, the shape the baked
    /// canonical carries. A canonical the bundle seats without one is a
    /// canonical no fresh node can find.
    WithHints {
        key_id: String,
        transport_hints: Vec<serde_json::Value>,
    },
    Full(ServeNodeInput),
}

#[derive(Debug, Deserialize)]
struct PlanRequest {
    /// The canonicals the bundle seats. Every one must be a FRESH, unique key
    /// (`FSD/FINAL_GENESIS.md` §6: never a key two hosts hold).
    serve_nodes: Vec<ServeNodeSpec>,
    /// CC 3.2 T3 — the successor set, as key material. Omitted: the recovery
    /// keys (the maintainer, 2026-10-02: the successor set is the three
    /// spares, A2/B2/C2 — the same keys each holder recovers with).
    #[serde(default)]
    successor_keys: Vec<CommittedKey>,
    /// CC 4.2.6 — holder key id → that holder's recovery key. Omitted: the
    /// keys recorded through `POST /recovery-key` (read off each spare).
    #[serde(default)]
    recovery_keys: BTreeMap<String, CommittedKey>,
    /// The operator confirms this host's clock is synchronized. Required where
    /// the server cannot read the sync state itself; refused if it can and the
    /// clock is NOT synchronized.
    #[serde(default)]
    clock_checked: bool,
    /// Replace a ceremony already planned on this node.
    #[serde(default)]
    replace: bool,
    /// CC 5.3.4 (bundle v4, CIRISPersist#1106) — each seated serve node's
    /// CURRENT signed `transport_destination` row WITH its transit KEX pair,
    /// emitted offline on that canonical's own host (edge's
    /// `emit_transport_destination`, which signs from custody and refuses a
    /// row with no pair). One per serve node; persist's bundle verification
    /// decides admissibility (`genesis_serve_transport_destination_invalid`).
    #[serde(default)]
    serve_transport_destinations:
        Vec<crate::gone::persist::federation::self_at_login::SignedTransportDestination>,
}

/// Is this host's clock NTP-synchronized? `Some(answer)` where it can be read
/// (Linux `timedatectl`), `None` where it cannot.
fn clock_synchronized() -> Option<bool> {
    let out = std::process::Command::new("timedatectl")
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

async fn serve_node_input(
    engine: &Engine,
    spec: ServeNodeSpec,
    produced_at: chrono::DateTime<chrono::Utc>,
) -> Result<ServeNodeInput, Response> {
    todo!("0.6 rev1: serve_node_input used a substrate API that is gone ([E0609] no field registration_envelope on type ServeNodeInput: unknown field)")
}

/// A seated serve node's registration envelope carries the CEREMONY instant
/// as its signed `valid_from`. persist replaces an already-anchored record
/// only with a strictly newer signed instant, so a record passed through with
/// its old `valid_from` (the 2026-10-04 final genesis carried 2026-07-31's)
/// installs on fresh nodes but never on upgraded ones — the same key on two
/// provenances (found by persist while baking).
fn stamp_valid_from(envelope: &mut serde_json::Value, produced_at: chrono::DateTime<chrono::Utc>) {
    if !envelope.is_object() {
        *envelope = serde_json::json!({});
    }
    envelope["valid_from"] =
        serde_json::Value::String(produced_at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
}

/// A serve node the bundle seats must say where it is dialled: the baked
/// canonical carries `transport_hints` in its registration envelope and every
/// fresh node finds the canonical from it. A ceremony-minted record copied
/// from a node's own directory row has none (found by the dry run: the
/// people's nodes never treated the minted canonical as one).
fn require_dial_hint(input: ServeNodeInput) -> Result<ServeNodeInput, Response> {
    todo!("0.6 rev1: require_dial_hint used a substrate API that is gone ([E0609] no field registration_envelope on type ServeNodeInput: unknown field)")
}

/// `POST /v1/accord/final-genesis/plan` — stamp the ceremony once and store it.
async fn plan(State(st): State<FinalGenesisState>, body: axum::body::Bytes) -> Response {
    todo!("0.6 rev1: plan used a substrate API that is gone ([E0599] no method named iter found for unit type () in the current scope: method not found in ())")
}

/// Each serve node's current signed row: the one the request carries, else
/// the newest row this directory holds for it that carries a transit pair. A
/// running node's route row is edge's (its self-route producer signs it WITH
/// the pair, CIRISEdge#406/#805), so the canonical hosting the ceremony — and
/// any serve node whose row has replicated here — needs nothing passed.
async fn gather_serve_transport_destinations(
    engine: &Engine,
    serve_keys: &[String],
    supplied: Vec<crate::gone::persist::federation::self_at_login::SignedTransportDestination>,
) -> Result<Vec<crate::gone::persist::federation::self_at_login::SignedTransportDestination>, Response> {
    let mut rows = supplied;
    for key in serve_keys {
        if rows
            .iter()
            .any(|r| &r.transport_destination.occurrence_key_id == key)
        {
            continue;
        }
        let held = crate::federation_admin::current_transit_route(engine, key)
            .await
            .map_err(|e| {
                refuse(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "final_genesis.store",
                    format!("list_signed_transport_destinations_for({key}): {e:#}"),
                )
            })?;
        if let Some(row) = held {
            rows.push(row);
        }
    }
    Ok(rows)
}

/// CC 5.3.4 — a bundle that seats a canonical with no transit pair seeds
/// nothing, and under the sealed transport (CC 5.3.3.5 E1) a fresh node then
/// reaches no one. So every seated serve node must come with exactly its own
/// row carrying a pair; anything else refuses the plan BY NAME rather than
/// minting that bundle. The row's signature and the separation rule are
/// persist's to judge (at `plan` and again at `finish`).
fn check_serve_transport_destinations(
    serve_keys: &[String],
    rows: &[crate::gone::persist::federation::self_at_login::SignedTransportDestination],
) -> Result<(), Response> {
    let about = |r: &crate::gone::persist::federation::self_at_login::SignedTransportDestination| {
        r.transport_destination.occurrence_key_id.clone()
    };
    let missing: Vec<&str> = serve_keys
        .iter()
        .filter(|k| {
            !rows
                .iter()
                .any(|r| &about(r) == *k && matches!(r.transit_kex_pair(), Ok(Some(_))))
        })
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "final_genesis.serve_node_without_transit_pair",
            format!(
                "no signed transport_destination row with a transit KEX pair for {missing:?}, \
                 passed or held here — run each canonical on a sealed-transport release so it \
                 publishes its row (or emit it offline on its host) and pass it in \
                 serve_transport_destinations; a bundle that seats a canonical without a pair \
                 seeds nothing (CC 5.3.4)"
            ),
        ));
    }
    let stray: Vec<String> = rows
        .iter()
        .map(about)
        .filter(|k| !serve_keys.contains(k))
        .collect();
    if !stray.is_empty() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "final_genesis.transit_row_not_a_serve_node",
            format!("serve_transport_destinations carries rows for {stray:?}, which this genesis does not seat"),
        ));
    }
    Ok(())
}

// ─── recovery keys ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[cfg_attr(not(feature = "pkcs11"), allow(dead_code))]
struct RecoveryKeyRequest {
    /// The seated holder this recovery key belongs to (A1, B1, C1).
    holder_key_id: String,
    /// The spare's seal alias (A2, B2, C2) — what its YubiKey + USB open.
    recovery_key_id: String,
    mldsa_usb_path: String,
    #[serde(default)]
    pkcs11: crate::accord_provision::ProvisionPkcs11,
}

/// `POST /v1/accord/final-genesis/recovery-key` — read a holder's SPARE key
/// off its YubiKey + USB and record its public halves as that holder's
/// recovery key (CC 4.2.6; the maintainer: A2 recovers A1, B2 B1, C2 C1).
/// Nothing is signed: the charter commits to the key material, so only the
/// public keys are needed, and reading them from the hardware means nobody
/// copies key material by hand.
async fn record_recovery_key(
    State(st): State<FinalGenesisState>,
    body: axum::body::Bytes,
) -> Response {
    let _ceremony = CEREMONY_LOCK.lock().await;
    let req: RecoveryKeyRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "final_genesis.bad_request",
                e.to_string(),
            )
        }
    };
    record_recovery_key_impl(st, req).await
}

#[cfg(not(feature = "pkcs11"))]
async fn record_recovery_key_impl(_st: FinalGenesisState, _req: RecoveryKeyRequest) -> Response {
    refuse(
        StatusCode::NOT_IMPLEMENTED,
        "final_genesis.no_hardware_signer",
        "signing needs the `pkcs11` feature (the holder's YubiKey + USB ML-DSA signer)",
    )
}

#[cfg(feature = "pkcs11")]
async fn record_recovery_key_impl(st: FinalGenesisState, req: RecoveryKeyRequest) -> Response {
    todo!("0.6 rev1: record_recovery_key_impl used a substrate API that is gone ([E0599] no method named iter found for unit type () in the current scope: method not found in ())")
}

// ─── status ─────────────────────────────────────────────────────────────────

fn status_body(state: &CeremonyState) -> Response {
    todo!("0.6 rev1: status_body used a substrate API that is gone ([E0599] no method named status found for reference &CeremonyState in the current scope: method not found in &CeremonyState)")
}

/// `GET /v1/accord/final-genesis` — what is owed, by whom, and what can be
/// signed now.
async fn status(State(st): State<FinalGenesisState>) -> Response {
    match load(&st.home) {
        Ok(state) => status_body(&state),
        Err(r) => r,
    }
}

// ─── sign ───────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[cfg_attr(not(feature = "pkcs11"), allow(dead_code))]
struct SignRequest {
    /// The holder signing — the seal alias their YubiKey + USB open.
    key_id: String,
    mldsa_usb_path: String,
    #[serde(default)]
    pkcs11: crate::accord_provision::ProvisionPkcs11,
    /// TEST-ANCHOR ONLY — the DRY RUN: sign as a software test-anchor holder
    /// from its Ed25519 seed (base64), instead of a YubiKey + USB. Compiled
    /// out of production builds, and refused at runtime unless
    /// `CIRIS_TESTING_MODE=true` (the same fence every test-anchor door uses).
    #[cfg(feature = "test-anchor")]
    #[serde(default)]
    test_holder_seed_b64: Option<String>,
}

/// `POST /v1/accord/final-genesis/sign` — sign everything this holder owes now.
async fn sign(State(st): State<FinalGenesisState>, body: axum::body::Bytes) -> Response {
    let _ceremony = CEREMONY_LOCK.lock().await;
    let req: SignRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "final_genesis.bad_request",
                e.to_string(),
            )
        }
    };
    #[cfg(feature = "test-anchor")]
    if req.test_holder_seed_b64.is_some() {
        return sign_software(st, req);
    }
    sign_impl(st, req).await
}

/// The dry run's signer: a software test-anchor holder, the same identity
/// persist's own minter signs with (`Identity::from_seeds` over the Ed25519
/// seed and its derived ML-DSA-65 seed).
#[cfg(feature = "test-anchor")]
fn sign_software(st: FinalGenesisState, req: SignRequest) -> Response {
    use base64::Engine as _;
    use crate::gone::persist::federation::accord_test_support::Identity;
    use crate::gone::persist::federation::genesis::ceremony::Partial;
    use crate::gone::persist::federation::genesis::test_anchor_mldsa_seed;

    if std::env::var("CIRIS_TESTING_MODE").ok().as_deref() != Some("true") {
        return refuse(
            StatusCode::FORBIDDEN,
            "final_genesis.not_testing_mode",
            "a software holder seed is accepted only with CIRIS_TESTING_MODE=true (the dry run)",
        );
    }
    let seed: [u8; 32] = match req
        .test_holder_seed_b64
        .as_deref()
        .and_then(|s| {
            base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .ok()
        })
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
    {
        Some(s) => s,
        None => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "final_genesis.bad_request",
                "test_holder_seed_b64 must be base64 of exactly 32 bytes",
            )
        }
    };
    let holder = req.key_id.trim().to_string();
    let identity = match Identity::from_seeds(&holder, &seed, &test_anchor_mldsa_seed(&seed)) {
        Ok(i) => i,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "final_genesis.signer_unavailable",
                format!("{e}"),
            )
        }
    };
    let mut state = match load(&st.home) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let items = match state.next_items() {
        Ok(items) => items,
        Err(e) => return ceremony_refusal(&e),
    };
    let mut signed = Vec::new();
    for item in items
        .into_iter()
        .filter(|i| i.waits_on.is_empty() && i.owed.iter().any(|h| h == &holder))
    {
        let (classical, pqc) = identity.sign_bytes(&item.bytes);
        if let Err(e) = state.add_partial(Partial {
            item: item.id.clone(),
            holder_key_id: holder.clone(),
            signature_classical: classical,
            signature_pqc: pqc,
        }) {
            let _ = store(&st.home, &state);
            return ceremony_refusal(&e);
        }
        signed.push(item.id);
    }
    if signed.is_empty() {
        return refuse(
            StatusCode::CONFLICT,
            "final_genesis.nothing_to_sign",
            format!("{holder} owes nothing signable right now"),
        );
    }
    if let Err(r) = store(&st.home, &state) {
        return r;
    }
    match state.status() {
        Ok(owed) => Json(serde_json::json!({ "signed": signed, "owed": owed })).into_response(),
        Err(e) => ceremony_refusal(&e),
    }
}

#[cfg(not(feature = "pkcs11"))]
async fn sign_impl(_st: FinalGenesisState, _req: SignRequest) -> Response {
    refuse(
        StatusCode::NOT_IMPLEMENTED,
        "final_genesis.no_hardware_signer",
        "signing needs the `pkcs11` feature (the holder's YubiKey + USB ML-DSA signer)",
    )
}

#[cfg(feature = "pkcs11")]
async fn sign_impl(st: FinalGenesisState, req: SignRequest) -> Response {
    todo!("0.6 rev1: sign_impl used a substrate API that is gone ([E0599] no method named next_items found for struct CeremonyState in the current scope: method not found in CeremonyState)")
}

// ─── finish ─────────────────────────────────────────────────────────────────

/// `POST /v1/accord/final-genesis/finish` — assemble, verify (the same doors a
/// booting node runs), and write the bundle.
async fn finish(State(st): State<FinalGenesisState>) -> Response {
    todo!("0.6 rev1: finish used a substrate API that is gone ([E0599] no method named finish found for struct CeremonyState in the current scope: method not found in CeremonyState)")
}

/// `POST /v1/accord/genesis/{propose,cosign}` — the retired 2-of-3 re-mint.
/// On persist v53 its charter lacks the per-holder recovery commitments and
/// the genesis records, so it could only ever be refused; it answers 410 and
/// names the one genesis.
pub(crate) async fn remint_superseded() -> Response {
    refuse(
        StatusCode::GONE,
        "accord.genesis_superseded",
        "the 2-of-3 propose/cosign re-mint is retired; the genesis is one ceremony signed by \
         all three holders at /v1/accord/final-genesis (plan, sign, finish)",
    )
}

/// `GET /v1/accord/final-genesis/recovery-keys` — what plan will commit as
/// each holder's recovery key, before anything is planned: the spare's key id,
/// its `commitment` (persist's `recovery_commitment`, the exact value the
/// charter carries — a fingerprint the operator can read back off the bundle)
/// and its source (`record` = the original ceremony's record, `hardware` =
/// read off the spare's token on this node). `complete` once every holder on
/// the roster has one.
async fn recovery_keys(State(st): State<FinalGenesisState>) -> Response {
    todo!("0.6 rev1: recovery_keys used a substrate API that is gone ([E0599] no method named iter found for unit type () in the current scope: method not found in ())")
}

// ─── amend (CC 5.3.4, persist v59 #1106) ────────────────────────────────────
//
// The steward's ruling (2026-10-18, CIRISConstitution#172): the bundle v4
// re-mint is an AMEND, not a second genesis. It carries the pinned bundle's
// charter, grants, roster and heads BYTE FOR BYTE, adds only each seated
// canonical's signed transit row, and needs only the charter's quorum of
// holder authorizations over the new digest (2 of 3 today). Anything else
// changing is persist's `genesis_amend_carried_bytes_changed` — that is a full
// ceremony. No recovery-key reads: the commitments are carried.

fn amend_path(home: &std::path::Path) -> std::path::PathBuf {
    dir(home).join("amend.json")
}

/// What an amend in progress keeps between requests (persist's `AmendState`
/// is rebuilt from it on every call — the same inputs give the same bytes).
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
struct AmendStored {
    pinned_json: String,
    serve_transport_destinations:
        Vec<crate::gone::persist::federation::self_at_login::SignedTransportDestination>,
    authorizations: Vec<crate::gone::persist::federation::genesis::GenesisAuthorization>,
}

fn amend_refusal(e: &crate::gone::persist::federation::genesis::amend::AmendRefused) -> Response {
    todo!("0.6 rev1: amend_refusal used a substrate API that is gone ([E0425] cannot find value AMEND_CARRIED_BYTES_CHANGED in module a: not found in a)")
}

fn amend_load(home: &std::path::Path) -> Result<AmendStored, Response> {
    let text = std::fs::read_to_string(amend_path(home)).map_err(|_| {
        refuse(
            StatusCode::CONFLICT,
            "final_genesis.amend_not_planned",
            "no amend is planned on this node — POST /v1/accord/final-genesis/amend/plan",
        )
    })?;
    serde_json::from_str(&text).map_err(|e| {
        refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "final_genesis.store_failed",
            e.to_string(),
        )
    })
}

fn amend_store(home: &std::path::Path, stored: &AmendStored) -> Result<(), Response> {
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(dir(home))?;
        std::fs::write(amend_path(home), serde_json::to_vec_pretty(stored)?)
    };
    write().map_err(|e| {
        refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "final_genesis.store_failed",
            e.to_string(),
        )
    })
}

/// persist's `AmendState` over `stored`: re-planned (the pinned input
/// re-verified) and every stored authorization re-added.
async fn amend_state(
    stored: &AmendStored,
) -> Result<crate::gone::persist::federation::genesis::amend::AmendState, Response> {
    todo!("0.6 rev1: amend_state used a substrate API that is gone ([E0599] no associated function or constant named plan found for struct AmendState in the current scope: associated function or constant not )")
}

fn amend_status_body(
    state: &crate::gone::persist::federation::genesis::amend::AmendState,
) -> serde_json::Value {
    todo!("0.6 rev1: amend_status_body used a substrate API that is gone ([E0609] no field authorizations on type &AmendState: unknown field)")
}

#[derive(Debug, Deserialize)]
struct AmendPlanRequest {
    /// The pinned bundle to amend, as the JSON a node bakes. Omitted: the
    /// bundle this node runs on (`canonical_genesis_bundle`).
    #[serde(default)]
    pinned_bundle: Option<String>,
    /// Each seated canonical's signed transit row; any not passed is read
    /// from this directory (as the full plan does).
    #[serde(default)]
    serve_transport_destinations:
        Vec<crate::gone::persist::federation::self_at_login::SignedTransportDestination>,
    /// Replace an amend already planned on this node.
    #[serde(default)]
    replace: bool,
}

/// `POST /v1/accord/final-genesis/amend/plan`.
async fn amend_plan(State(st): State<FinalGenesisState>, body: axum::body::Bytes) -> Response {
    todo!("0.6 rev1: amend_plan used a substrate API that is gone ([E0308] mismatched types: expected &_, found ())")
}

/// `GET /v1/accord/final-genesis/amend`.
async fn amend_status(State(st): State<FinalGenesisState>) -> Response {
    let stored = match amend_load(&st.home) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match amend_state(&stored).await {
        Ok(state) => Json(amend_status_body(&state)).into_response(),
        Err(r) => r,
    }
}

/// `POST /v1/accord/final-genesis/amend/sign` — one holder authorizes the
/// amended bundle's digest (the amend's only signing item).
async fn amend_sign(State(st): State<FinalGenesisState>, body: axum::body::Bytes) -> Response {
    todo!("0.6 rev1: amend_sign used a substrate API that is gone ([E0599] no method named authz_bytes found for struct AmendState in the current scope: method not found in AmendState)")
}

/// The amend's one signature, by the holder `req` names: the YubiKey + USB
/// pair, or (test anchor, `CIRIS_TESTING_MODE`) a software holder seed.
async fn sign_amend_bytes(req: &SignRequest, bytes: &[u8]) -> Result<(String, String), Response> {
    #[cfg(feature = "test-anchor")]
    if let Some(seed_b64) = req.test_holder_seed_b64.as_deref() {
        use base64::Engine as _;
        use crate::gone::persist::federation::accord_test_support::Identity;
        use crate::gone::persist::federation::genesis::test_anchor_mldsa_seed;
        if std::env::var("CIRIS_TESTING_MODE").ok().as_deref() != Some("true") {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "final_genesis.not_testing_mode",
                "a software holder seed is accepted only with CIRIS_TESTING_MODE=true (the dry run)",
            ));
        }
        let seed: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(seed_b64.trim())
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or_else(|| {
                refuse(
                    StatusCode::BAD_REQUEST,
                    "final_genesis.bad_request",
                    "test_holder_seed_b64 must be base64 of exactly 32 bytes",
                )
            })?;
        let identity =
            Identity::from_seeds(req.key_id.trim(), &seed, &test_anchor_mldsa_seed(&seed))
                .map_err(|e| {
                    refuse(
                        StatusCode::BAD_REQUEST,
                        "final_genesis.signer_unavailable",
                        format!("{e}"),
                    )
                })?;
        return Ok(identity.sign_bytes(bytes));
    }
    sign_amend_hardware(req, bytes).await
}

#[cfg(not(feature = "pkcs11"))]
async fn sign_amend_hardware(
    _req: &SignRequest,
    _bytes: &[u8],
) -> Result<(String, String), Response> {
    Err(refuse(
        StatusCode::NOT_IMPLEMENTED,
        "final_genesis.no_hardware_signer",
        "signing needs the `pkcs11` feature (the holder's YubiKey + USB ML-DSA signer)",
    ))
}

#[cfg(feature = "pkcs11")]
async fn sign_amend_hardware(
    req: &SignRequest,
    bytes: &[u8],
) -> Result<(String, String), Response> {
    use crate::gone::verify::self_at_login::SelfSigner;
    let identity = crate::accord_provision::open_holder_identity(
        req.key_id.trim(),
        req.mldsa_usb_path.trim(),
        &req.pkcs11,
    )
    .await
    .map_err(|(code, msg)| refuse(code, "final_genesis.signer_unavailable", msg))?;
    identity.sign_bound(bytes).await.map_err(|e| {
        refuse(
            StatusCode::BAD_GATEWAY,
            "final_genesis.sign_failed",
            format!("authorize the amend: {e}"),
        )
    })
}

/// `POST /v1/accord/final-genesis/amend/finish` — assemble at the quorum,
/// verify with the doors a booting node runs, write the v4 bundle.
async fn amend_finish(State(st): State<FinalGenesisState>) -> Response {
    todo!("0.6 rev1: amend_finish used a substrate API that is gone ([E0599] no method named finish found for struct AmendState in the current scope: method not found in AmendState)")
}

/// The routes, loopback-only (merged into the accord router's loopback half).
pub fn router(engine: Arc<Engine>, home: std::path::PathBuf) -> Router {
    Router::new()
        .route("/v1/accord/final-genesis", axum::routing::get(status))
        .route(
            "/v1/accord/final-genesis/recovery-key",
            axum::routing::post(record_recovery_key),
        )
        .route(
            "/v1/accord/final-genesis/recovery-keys",
            axum::routing::get(recovery_keys),
        )
        .route("/v1/accord/final-genesis/plan", axum::routing::post(plan))
        .route("/v1/accord/final-genesis/sign", axum::routing::post(sign))
        .route(
            "/v1/accord/final-genesis/finish",
            axum::routing::post(finish),
        )
        .route(
            "/v1/accord/final-genesis/amend",
            axum::routing::get(amend_status),
        )
        .route(
            "/v1/accord/final-genesis/amend/plan",
            axum::routing::post(amend_plan),
        )
        .route(
            "/v1/accord/final-genesis/amend/sign",
            axum::routing::post(amend_sign),
        )
        .route(
            "/v1/accord/final-genesis/amend/finish",
            axum::routing::post(amend_finish),
        )
        .with_state(FinalGenesisState { engine, home })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CIRISClient#154 — verifying ONE spare on its token must not drop the
    /// other holders' recorded keys: plan merges per holder.
    #[test]
    fn a_partial_hardware_check_keeps_the_record_for_the_rest() {
        let home = std::env::temp_dir().join(format!(
            "ciris-fg-partial-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(dir(&home)).unwrap();
        let record = accord_ceremony_keys();
        let a2 = record.get("A2").expect("A2 on record").clone();
        std::fs::write(
            recovery_path(&home),
            serde_json::to_string(&BTreeMap::from([("A1".to_string(), a2.clone())])).unwrap(),
        )
        .unwrap();
        let roster = ["A1", "B1", "C1"].map(String::from);
        let keys = effective_recovery_keys(&home, &roster);
        assert_eq!(keys.len(), 3, "every holder keeps a recovery key: {keys:?}");
        assert_eq!(keys["A1"], (a2, "hardware"));
        assert_eq!(keys["B1"].0.key_id, record["B2"].key_id);
        assert_eq!(keys["B1"].1, "record");
        assert_eq!(keys["C1"].0.key_id, record["C2"].key_id);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A seated holder recovers only with its own spare, and no spare stands
    /// for two holders — what plan and `/recovery-key` both enforce.
    #[test]
    fn recovery_keys_follow_the_pairing_and_are_distinct() {
        let record = accord_ceremony_keys();
        let paired: BTreeMap<String, CommittedKey> = RECOVERY_PAIRING
            .iter()
            .map(|(h, s)| ((*h).to_string(), record[*s].clone()))
            .collect();
        assert!(check_recovery_keys(&paired).is_ok());

        let mut wrong = paired.clone();
        wrong.insert("A1".into(), record["B2"].clone());
        let r = check_recovery_keys(&wrong).expect_err("B2 for A1 is refused");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // Off the seated roster there is no pairing, but a shared key is
        // still refused.
        let k = record["A2"].clone();
        let shared = BTreeMap::from([("x".to_string(), k.clone()), ("y".to_string(), k)]);
        let r = check_recovery_keys(&shared).expect_err("one key for two holders is refused");
        assert_eq!(r.status(), StatusCode::CONFLICT);
    }
}
