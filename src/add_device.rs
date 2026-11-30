//! **Add a device** — a new device joins its owner's identity as a new
//! occurrence, peer to peer, with the owner's consent (CIRISServer#177,
//! `FSD/ADD_DEVICE.md`, model `formal/add_device`).
//!
//! Edge owns the plane: CIRISEdge#683's first contact on the opaque plane, the
//! server's device-join kind [`DEVICE_JOIN_KIND`]. A never-seen device B sends an
//! `OpaqueRequest` signed by its NODE key carrying its self-signed key record;
//! edge rate-limits it per sender, per link and node-wide BEFORE any
//! cryptography, proves possession, admits the key (which grants nothing) and
//! hands this module the request. This module owns the rest:
//!
//! * **On A (the owner's device)** — a synchronous answerer
//!   ([`register_answerer`]) that holds `join` requests only while the owner has
//!   opened "add a device", bounds them ([`PENDING_CEILING`], one per sender),
//!   derives the MATCHING CODE itself (N1), and answers `status` polls; and the
//!   owner's routes under `/v1/self/device-requests`, where approval signs the
//!   owner-binding to B's node and B's occurrence under the owner's self, records
//!   both here, and re-wraps the self DEKs to B. A decided request frees its slot
//!   at once (N3 — the starvation TLC found).
//! * **On B (the new device)** — `POST /v1/setup/add-device` (loopback,
//!   first-run): resolve the person's code, mint B's own device occurrence keys,
//!   send the join, then poll until the owner answers; on approval apply the
//!   binding through B's own `/v1/setup/root` with B's own claim PIN (binding
//!   first), then the occurrence (N4). The wizard collects its session with the
//!   existing `POST /v1/setup/claimed-session`.
//!
//! No key material crosses in either direction (N6).
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::federation::{EncryptionPubkeys, SignedIdentityOccurrence, SignedKeyRecord};
use crate::gone::persist::prelude::{Engine, HybridPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::refusal::{refuse, refuse_with};

/// The server's device-join kind on edge's opaque plane (CIRISEdge#683,
/// `FSD/FIRST_CONTACT.md` §2.2).
pub const DEVICE_JOIN_KIND: u32 = 0x0000_0002;
/// The most join requests A holds at once (N3).
pub const PENDING_CEILING: usize = 8;
/// How long an undecided request is held, and how long B keeps asking.
pub const REQUEST_TTL: Duration = Duration::from_secs(15 * 60);
/// How long a decided answer stays collectable by B's poll.
pub const DECIDED_TTL: Duration = Duration::from_secs(15 * 60);
/// The default and maximum "add a device" window on A.
pub const WINDOW_DEFAULT: Duration = Duration::from_secs(10 * 60);
pub const WINDOW_MAX: Duration = Duration::from_secs(30 * 60);
/// B's poll cadence while waiting for the owner.
pub const POLL_EVERY: Duration = Duration::from_secs(3);
/// One opaque round trip.
const ROUND_TIMEOUT_MS: u64 = 20_000;

// ─── wire ──────────────────────────────────────────────────────────────────

/// B → A, opaque payload of kind [`DEVICE_JOIN_KIND`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum JoinOp {
    /// Ask to join. Signed (by edge) with B's node key.
    Join(Box<JoinRequest>),
    /// Ask how the owner answered.
    Status {
        request_id: String,
        challenge: String,
    },
    /// The requester changed its mind (wrong fedID, or a new ID after all).
    /// Honoured only from the same sender with the same challenge. A pending
    /// request is dropped; an APPROVED one is undone (the owner's device evicts
    /// what it recorded for it).
    Withdraw {
        request_id: String,
        challenge: String,
    },
}

/// What B asks A to sign. Public halves only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequest {
    pub v: u32,
    /// B's NodeCode — what the owner-binding pins. The node it names is the
    /// request's signer, or has signed `node_proof` for that signer.
    pub node_code: String,
    /// 32 fresh random bytes, hex. Correlates B's polls and seeds the code.
    pub challenge: String,
    pub label: String,
    pub device_class: String,
    /// B's new device occurrence key, self-signed (proof of possession).
    pub occurrence_key_record: SignedKeyRecord,
    /// B's content-KEM keys for that occurrence (the self-DEK recipient).
    pub encryption_pubkeys: EncryptionPubkeys,
    /// On a split home the agent is on the wire and the NodeCode names the node,
    /// so the node vouches for the request: its Ed25519 signature over
    /// [`node_proof_message`], base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_proof: Option<String>,
    /// With `node_proof`: first contact introduced the agent's key, and A must
    /// hold the node's before it can record an owner-binding naming it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_key_record: Option<SignedKeyRecord>,
}

/// What the node signs to vouch for a join sent by another key of its home.
#[must_use]
pub fn node_proof_message(sender: &str, challenge: &str) -> Vec<u8> {
    format!("ciris:add-device:node-proof:v1\n{sender}\n{challenge}").into_bytes()
}

/// **The node a join is really from**, or `None` if the request can't show one.
/// Nobody may ask on another node's behalf: the sender is the node, or it holds a
/// proof only that node's private key can make. A split home has to take the
/// second path, since its wire identity is the agent (CC 3.4.7.3).
#[must_use]
pub fn request_node(req: &JoinRequest, sender: &str) -> Option<String> {
    use base64::Engine as _;
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    let b64 = base64::engine::general_purpose::STANDARD;
    let nc = crate::nodecode::decode(&req.node_code).ok()?;
    if nc.key_id == sender {
        return Some(nc.key_id);
    }
    let record = &req.node_key_record.as_ref()?.record;
    if record.key_id != nc.key_id || record.pubkey_ed25519_base64 != nc.pubkey_ed25519_base64 {
        return None;
    }
    let key: [u8; 32] = b64
        .decode(&nc.pubkey_ed25519_base64)
        .ok()?
        .try_into()
        .ok()?;
    let sig: [u8; 64] = b64
        .decode(req.node_proof.as_deref()?)
        .ok()?
        .try_into()
        .ok()?;
    VerifyingKey::from_bytes(&key)
        .ok()?
        .verify(
            &node_proof_message(sender, &req.challenge),
            &Signature::from_bytes(&sig),
        )
        .ok()?;
    Some(nc.key_id)
}

/// A → B, the answer payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JoinAnswer {
    Pending {
        request_id: String,
        match_code: String,
    },
    Approved(Box<Approval>),
    Denied,
    /// The request is not (or no longer) known to A.
    Unknown,
    /// A is not taking join requests now (window closed, or full). Generic on
    /// purpose: a refusal that says why is a tuning oracle (#554 D3).
    NotAccepting,
}

/// What the owner signed for B.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub node_code: String,
    pub cohort_scope: String,
    pub owner_binding: crate::auth::ownership::SignedOwnerBinding,
    /// A's own key record: B's setup/root admits the device that claimed it.
    #[serde(default)]
    pub claimer_key_record: Option<SignedKeyRecord>,
    /// B's occurrence under the owner's self, signed by the owner.
    pub occurrence: SignedIdentityOccurrence,
    /// The owner's full v3 code (key id, Ed25519 key, ML-DSA-65 commitment, and
    /// the approving node with its transport key). The signer is REMOTE, so B
    /// validates the whole approval against this and the fedID the person
    /// entered, offline: no canonical lookup.
    #[serde(default)]
    pub owner_code: Option<String>,
}

/// N1: the matching code, derived by A from (requester key, challenge). Six
/// digits; an attacker who copies B's challenge still gets a different code.
pub fn match_code(sender_key_id: &str, challenge: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"ciris-device-join-code-v1\n");
    h.update(sender_key_id.as_bytes());
    h.update(b"\n");
    h.update(challenge.as_bytes());
    let d = h.finalize();
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{n:06}")
}

fn opaque(status: u16, answer: &JoinAnswer) -> crate::gone::edge::OpaqueResponse {
    todo!("0.6 rev1: opaque used a substrate API that is gone ([E0560] struct OpaqueResponse has no field named kind: OpaqueResponse does not have this field)")
}

// ─── A: the host side ──────────────────────────────────────────────────────

struct Held {
    id: String,
    /// The wire signer, which polls and withdraws.
    sender: String,
    /// The node that asked, which the owner-binding names. The same key unless
    /// this is a split home.
    node: String,
    req: JoinRequest,
    code: String,
    at: Instant,
    /// Approved by the owner but HELD by the self roster (CC 3.3.6.3): set
    /// when the approval became a proposal, so the undecided-request TTL does
    /// not drop it while the roster decides ([`HELD_TTL`]).
    held_since: Option<Instant>,
}

/// How long an approval the self roster holds stays resumable: the lone
/// path's window and an hour's margin for the sweep that lands it.
fn held_ttl() -> Duration {
    Duration::from_secs(crate::gone::persist::federation::self_roster::W_SELF_SECS as u64 + 3600)
}

enum Decision {
    Approved(Box<Approval>, crate::gone::edge::Introductions),
    Denied,
}

struct Decided {
    sender: String,
    challenge: String,
    decision: Decision,
    at: Instant,
}

#[derive(Default)]
struct Host {
    window_until: Option<Instant>,
    pending: Vec<Held>,
    decided: HashMap<String, Decided>,
}

fn host() -> &'static Mutex<Host> {
    static H: OnceLock<Mutex<Host>> = OnceLock::new();
    H.get_or_init(|| Mutex::new(Host::default()))
}

impl Host {
    fn sweep(&mut self) {
        let now = Instant::now();
        let before = self.pending.len();
        self.pending.retain(|h| match h.held_since {
            Some(since) => now.duration_since(since) < held_ttl(),
            None => now.duration_since(h.at) < REQUEST_TTL,
        });
        if self.pending.len() != before {
            tracing::info!(
                expired = before - self.pending.len(),
                "device-join: undecided requests expired"
            );
        }
        self.decided
            .retain(|_, d| now.duration_since(d.at) < DECIDED_TTL);
        if self.window_until.is_some_and(|w| now >= w) {
            self.window_until = None;
        }
    }

    fn open(&self) -> bool {
        self.window_until.is_some_and(|w| Instant::now() < w)
    }
}

/// The synchronous edge answerer for [`DEVICE_JOIN_KIND`].
fn answer(ctx: crate::gone::edge::OpaqueRequestContext) -> crate::gone::edge::OpaqueAnswer {
    todo!("0.6 rev1: answer used a substrate API that is gone ([E0609] no field payload on type OpaqueRequestContext: unknown field)")
}

/// Register the device-join answerer on this node's edge. Called once at compose.
pub fn register_answerer(edge: &crate::gone::edge::Edge) {
    todo!("0.6 rev1: register_answerer used a substrate API that is gone ([E0599] no method named register_opaque_answerer found for reference &edge::Edge in the current scope: method not found in &edge::Edge)")
}

// ─── B: the requester side ─────────────────────────────────────────────────

/// The live edge, for B's sends. Set once at compose.
static EDGE: OnceLock<Arc<crate::gone::edge::Edge>> = OnceLock::new();

/// Hand this module the composition root's edge (B sends through it).
pub fn set_edge(edge: Arc<crate::gone::edge::Edge>) {
    let _ = EDGE.set(edge);
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct JoinProgress {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_key_id: Option<String>,
    /// The identity this device is joining, once the owner's approval verified.
    /// The wizard SHOWS it; it never asks for a fedID name on this path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn progress() -> &'static Mutex<JoinProgress> {
    static P: OnceLock<Mutex<JoinProgress>> = OnceLock::new();
    P.get_or_init(|| {
        Mutex::new(JoinProgress {
            state: "idle".into(),
            ..Default::default()
        })
    })
}

fn set_progress(f: impl FnOnce(&mut JoinProgress)) {
    if let Ok(mut p) = progress().lock() {
        f(&mut p);
    }
}

// ─── HTTP ──────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct AddDeviceState {
    pub engine: Arc<Engine>,
    /// THIS node's federation key id (the node being added, on B; the owner's
    /// node, on A).
    pub node_key_id: String,
    /// THIS node's NodeCode (B sends it; the owner-binding pins it).
    pub node_code: String,
    /// THIS node's self-signed key record (A hands it to B as the claimer).
    pub self_key_record: Option<SignedKeyRecord>,
    /// The owner user alias fallback and seed dir (A resolves the owner's pen).
    pub user_key_id: String,
    pub user_seed_dir: std::path::PathBuf,
    /// Where B's device occurrence keys are minted.
    pub identity_dir: std::path::PathBuf,
    /// This node's own read-API base (B applies the binding to itself).
    pub local_self_url: String,
    /// This node's claim PIN file (B's local presence for its own setup/root).
    pub claim_pin_file: std::path::PathBuf,
    pub policy: HybridPolicy,
}

#[derive(Debug, Deserialize)]
struct StartRequest {
    contact: String,
    #[serde(default)]
    label: Option<String>,
}

/// `POST /v1/setup/add-device` — B asks the person's existing device to add it.
async fn start(State(st): State<AddDeviceState>, Json(req): Json<StartRequest>) -> Response {
    todo!("0.6 rev1: start used a substrate API that is gone ([E0599] the associated function or constant new exists for struct PersistLens, but its trait bounds were not satisfied: associated function )")
}

/// Ask each canonical which nodes `fed_id` announced
/// (`GET /v1/federation/people/{fed_id}/nodes`). Best effort: an unreachable
/// canonical, or one too old to serve the read, contributes nothing and the
/// code's nodes still stand.
pub(crate) async fn canonical_nodes_of(engine: &Engine, fed_id: &str) -> Vec<String> {
    todo!("0.6 rev1: canonical_nodes_of used a substrate API that is gone ([E0308] mismatched types: expected Vec<(String, TransportHint)>, found Vec<(String, Hint)>)")
}

/// The `nodes` array of the canonical's answer.
fn nodes_from_body(v: &serde_json::Value) -> Vec<String> {
    v.get("nodes")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// `a` then whatever `b` adds, without repeats. The order is kept: the code's
/// nodes, the ones the person handed over, are asked first.
fn union_nodes(mut a: Vec<String>, b: Vec<String>) -> Vec<String> {
    for n in b {
        if !a.contains(&n) {
            a.push(n);
        }
    }
    a
}

/// The person's nodes other than this one, in the order given.
fn other_nodes(nodes: &[String], me: &str) -> Vec<String> {
    nodes.iter().filter(|n| *n != me).cloned().collect()
}

/// What asking one node came to, when it did not take the request.
#[derive(Debug, PartialEq, Eq)]
enum AskOutcome {
    NoRoute,
    Unreachable(String),
    NotAccepting,
    Unexpected(String),
}

/// What to tell the person when no node took the request.
#[derive(Debug, PartialEq, Eq)]
enum AskVerdict {
    NotAccepting,
    Unreachable(String),
    Unexpected(String),
}

/// A node that ANSWERED beats one that did not: "open Add a device on it" is
/// the actionable reply when one device is up and another is gone.
fn summarize_asks(outcomes: &[AskOutcome]) -> AskVerdict {
    if outcomes.contains(&AskOutcome::NotAccepting) {
        return AskVerdict::NotAccepting;
    }
    let detail = |want_unexpected: bool| -> Vec<String> {
        outcomes
            .iter()
            .filter_map(|o| match o {
                AskOutcome::Unexpected(d) if want_unexpected => Some(d.clone()),
                AskOutcome::Unreachable(d) if !want_unexpected => Some(d.clone()),
                _ => None,
            })
            .collect()
    };
    let unexpected = detail(true);
    if !unexpected.is_empty() {
        return AskVerdict::Unexpected(unexpected.join("; "));
    }
    let unreachable = detail(false);
    if unreachable.is_empty() {
        AskVerdict::Unreachable("no route to any of your devices".into())
    } else {
        AskVerdict::Unreachable(unreachable.join("; "))
    }
}

/// One outstanding join request on B: where it went and what it expects back.
struct Asked {
    target: String,
    request_id: String,
    challenge: String,
    /// The alias B minted its occurrence keys under.
    alias: String,
    /// The fedID the person entered; the approval must be for exactly it.
    expected_owner: String,
    /// The occurrence key B minted; the owner's occurrence must name it.
    occurrence_key: String,
    /// This request's generation; a cancel or a newer request retires the poll.
    gen: u64,
}

/// B's poll: ask until the owner answers, then verify and hold (§2.1).
async fn poll_until_answered(st: AddDeviceState, edge: Arc<crate::gone::edge::Edge>, asked: Asked) {
    todo!("0.6 rev1: poll_until_answered used a substrate API that is gone ([E0599] no method named send_opaque_request_introducing found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge:)")
}

// ─── withdraw / cancel ──────────────────────────────────────────────────────

/// A's state, for undoing an approval its requester withdrew.
static A_STATE: OnceLock<AddDeviceState> = OnceLock::new();

/// B's request generation: a cancel or a newer request retires the old poll.
static GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// B's outstanding request, for `DELETE /v1/setup/add-device`.
struct CurrentAsk {
    target: String,
    request_id: String,
    challenge: String,
    alias: String,
}

fn current() -> &'static Mutex<Option<CurrentAsk>> {
    static C: OnceLock<Mutex<Option<CurrentAsk>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

/// On A: the requester withdrew AFTER the owner approved. Undo what the
/// approval recorded here — revoke B's occurrence and withdraw the
/// owner-binding — under the owner-binding's loop authority. Safe on the
/// requester's word: it only removes what that requester asked for.
fn undo_approval(a: Approval, request_id: String) {
    let Some(st) = A_STATE.get().cloned() else {
        tracing::warn!(request_id = %request_id, "device-join: approved request withdrawn, but no state to undo it with — remove the device from your list");
        return;
    };
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(request_id = %request_id, "device-join: approved request withdrawn off a runtime — remove the device from your list");
        return;
    };
    handle.spawn(async move {
        let owner = a.owner_binding.attesting_key_id.clone();
        let occurrence = a.occurrence.identity_occurrence.occurrence_key_id.clone();
        let node = match crate::nodecode::decode(&a.node_code) {
            Ok(nc) => nc.key_id,
            Err(e) => {
                tracing::warn!(error = %e, "device-join: withdrawn approval names an unreadable node");
                return;
            }
        };
        let me = crate::node_key::wire_identity()
            .map(str::to_owned)
            .unwrap_or_else(|| st.node_key_id.clone());
        let capsule = match crate::owner_signer_capsule::for_owned_node(&st.engine, &me).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, node = %node, "device-join: approved request withdrawn but the owner's pen is not here — remove the device from your list");
                return;
            }
        };
        let report = crate::self_devices::evict_device(
            &st.engine,
            &capsule,
            &owner,
            std::slice::from_ref(&node),
            std::slice::from_ref(&occurrence),
            Some("the device withdrew its own join request"),
        )
        .await;
        tracing::info!(request_id = %request_id, node = %node, occurrence = %occurrence, report = ?report, "device-join: an APPROVED request was withdrawn by its device — evicted");
    });
}

/// Remove `<alias>.*` files in `dir` (B's never-used request keys).
fn remove_alias_files(dir: &std::path::Path, alias: &str) {
    let prefix = format!("{alias}.");
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// `DELETE /v1/setup/add-device` — the person changed their mind. Retire the
/// poll, discard a held approval and this request's never-used keys, and tell
/// the other device to drop (or undo) it. Answers `idle`. Refused once the
/// claim has been applied.
async fn cancel(State(st): State<AddDeviceState>) -> Response {
    todo!("0.6 rev1: cancel used a substrate API that is gone ([E0599] no method named send_opaque_request_introducing found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge:)")
}

// ─── B: validate now, apply at the end of first run ────────────────────────

/// A verified approval waiting for the wizard to finish.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    approval: Approval,
    alias: String,
    owner: String,
    /// Where the request went, so a cancel after a restart can still withdraw.
    #[serde(default)]
    target: String,
    #[serde(default)]
    request_id: String,
    #[serde(default)]
    challenge: String,
}

fn pending() -> &'static Mutex<Option<Pending>> {
    static P: OnceLock<Mutex<Option<Pending>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(None))
}

fn pending_path(st: &AddDeviceState) -> std::path::PathBuf {
    st.identity_dir
        .parent()
        .unwrap_or(&st.identity_dir)
        .join("add_device_pending.json")
}

/// Keep a verified approval in memory and on disk (0600), so a restart mid-
/// wizard still completes. It holds only public, signed material.
fn hold(st: &AddDeviceState, p: Pending) -> Result<(), String> {
    let path = pending_path(st);
    let bytes = serde_json::to_vec(&p).map_err(|e| format!("serialize: {e}"))?;
    if let Ok(mut g) = pending().lock() {
        *g = Some(p);
    }
    std::fs::write(&path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// On boot: a verified approval written before a restart is held again.
fn restore_pending(st: &AddDeviceState) {
    let path = pending_path(st);
    let Ok(bytes) = std::fs::read(&path) else {
        return;
    };
    match serde_json::from_slice::<Pending>(&bytes) {
        Ok(p) => {
            let owner = p.owner.clone();
            if let Ok(mut g) = pending().lock() {
                *g = Some(p);
            }
            set_progress(|pr| {
                pr.state = "approved".into();
                pr.owner_key_id = Some(owner);
            });
            tracing::info!(path = %path.display(), "add-device: a verified approval from before this boot is HELD — complete first run to apply it");
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "add-device: unreadable held approval ignored")
        }
    }
}

/// **Verify the owner's approval offline, without applying it.** The signer is
/// remote, so everything is checked against the owner's v3 code carried in the
/// approval and the fedID the person entered:
/// 1. the approval pins THIS node's NodeCode;
/// 2. the v3 code names the identity the person entered;
/// 3. the code's fedID fingerprint matches its Ed25519 key;
/// 4. the binding's Ed25519 key is the code's, and its full ML-DSA-65 key
///    matches the code's commitment;
/// 5. the owner-binding verifies (structure + hybrid signature, Strict);
/// 6. the occurrence names this identity and this device's minted key, and its
///    hybrid signature verifies under the same owner keys;
/// 7. this device still has its claim PIN (local presence for the apply).
///
/// Returns the owner's fedID.
fn preflight(
    st: &AddDeviceState,
    a: &Approval,
    expected_owner: &str,
    occurrence_key: &str,
) -> Result<String, String> {
    use base64::Engine as _;
    use crate::gone::verify::fedcode;
    let b64 = base64::engine::general_purpose::STANDARD;
    if a.node_code != st.node_code {
        return Err("the approval pins a different node than this one".into());
    }
    let node_key = crate::nodecode::decode(&st.node_code)
        .map_err(|e| format!("this node's own NodeCode: {e}"))?
        .key_id;
    let code = a
        .owner_code
        .as_deref()
        .ok_or("the approval carries no owner code (v3); the approving device must be upgraded")?;
    let fc = fedcode::decode(code).map_err(|e| format!("the owner's code: {e}"))?;
    if fc.key_id != expected_owner {
        return Err(format!(
            "the approval is for {} but you entered {expected_owner}",
            fc.key_id
        ));
    }
    let ed = b64
        .decode(&fc.pubkey_ed25519_base64)
        .map_err(|e| format!("the code's Ed25519 key: {e}"))?;
    let derived = fedcode::derive_key_id("x", &ed);
    let fp = derived.rsplit('-').next().unwrap_or_default();
    if fp.is_empty() || !fc.key_id.ends_with(fp) {
        return Err("the code's fedID does not match its own Ed25519 key".into());
    }
    let b = &a.owner_binding;
    if b.attesting_key_id != fc.key_id {
        return Err("the owner-binding is signed by someone other than the code's identity".into());
    }
    if b.ed25519_pubkey_b64 != fc.pubkey_ed25519_base64 {
        return Err("the owner-binding's Ed25519 key is not the code's".into());
    }
    let pqc = b64
        .decode(&b.ml_dsa_65_pubkey_b64)
        .map_err(|e| format!("the owner-binding's ML-DSA-65 key: {e}"))?;
    fedcode::AdmittedHybridKey::admit(&fc, &pqc)
        .map_err(|e| format!("the owner's ML-DSA-65 key vs the code's commitment: {e}"))?;
    crate::auth::ownership::verify_signed_owner_binding(&node_key, st.policy, b)
        .map_err(|e| format!("the owner-binding: {e}"))?;
    let occ = &a.occurrence;
    let row = &occ.identity_occurrence;
    if occ.attesting_key_id != fc.key_id || row.identity_key_id != fc.key_id {
        return Err("the occurrence is not the owner's".into());
    }
    if row.occurrence_key_id != occurrence_key {
        return Err("the occurrence names a different key than this device minted".into());
    }
    let bytes = crate::gone::persist::verify::canonical::ceg_produce_canonicalize(&occ.signed_envelope)
        .map_err(|e| format!("the occurrence envelope: {e}"))?;
    let members = [crate::gone::verify::threshold::ThresholdMember {
        member_id: fc.key_id.clone(),
        ed25519_public_key_base64: fc.pubkey_ed25519_base64.clone(),
        mldsa65_public_key_base64: Some(b.ml_dsa_65_pubkey_b64.clone()),
        role: None,
    }];
    let sigs = [crate::gone::verify::threshold::ThresholdSignature {
        member_id: fc.key_id.clone(),
        ed25519_signature_base64: occ.signature.ed25519_signature_base64.clone(),
        mldsa65_signature_base64: occ.signature.mldsa65_signature_base64.clone(),
    }];
    crate::gone::verify::threshold::verify_threshold_signatures(&bytes, &members, &sigs, 1)
        .map_err(|e| format!("the occurrence signature: {e}"))?;
    let pin = std::fs::read_to_string(&st.claim_pin_file).unwrap_or_default();
    if pin.trim().is_empty() {
        return Err("this device has no claim PIN left; it may already be claimed".into());
    }
    Ok(fc.key_id)
}

/// The local account the wizard collected, when it asked for one. Optional: an older
/// client sends no body, and a node with no agent has no use for it.
#[derive(Debug, Default, Deserialize)]
struct CompleteRequest {
    #[serde(default)]
    owner_username: Option<String>,
    #[serde(default)]
    owner_password: Option<String>,
}

/// `POST /v1/setup/add-device/complete` — the end of first run on a device
/// joining an existing identity: apply the verified, held approval (the claim
/// through this node's own setup/root, then the occurrence and the active
/// identity). The wizard then collects its session with `claimed-session`, as
/// the new-identity path does.
///
/// `owner_username` / `owner_password`, when the wizard asked for them, go to
/// `setup/root` as the creator's do. With an agent the runtime restarts after setup
/// and ends the wizard's session, so without them this device has no way to sign in.
async fn complete(State(st): State<AddDeviceState>, body: axum::body::Bytes) -> Response {
    let account: CompleteRequest = serde_json::from_slice(&body).unwrap_or_default();
    let held = pending().lock().ok().and_then(|g| g.clone());
    let Some(p) = held else {
        return refuse(
            StatusCode::CONFLICT,
            "add_device.not_approved",
            "your other device has not approved this one yet",
        );
    };
    match apply(&st, p.approval, &p.alias, &account).await {
        Ok(()) => {
            if let Ok(mut g) = pending().lock() {
                *g = None;
            }
            let _ = std::fs::remove_file(pending_path(&st));
            set_progress(|pr| pr.state = "applied".into());
            tracing::info!(owner = %p.owner, "add-device: APPLIED at first-run completion — this device is now an occurrence of its owner's identity");
            (
                StatusCode::OK,
                Json(progress().lock().map(|pr| pr.clone()).unwrap_or_default()),
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "add-device: applying the held approval failed");
            refuse(StatusCode::BAD_GATEWAY, "add_device.apply_failed", e)
        }
    }
}

/// The owner's v3 code, built from the owner's registered key and this
/// (approving) node's transport key, so B can verify and reach A offline.
async fn owner_code(st: &AddDeviceState, owner: &str) -> Result<String, String> {
    use base64::Engine as _;
    use crate::gone::verify::fedcode;
    let directory = st.engine.federation_directory();
    let rec = directory
        .lookup_public_key(owner)
        .await
        .map_err(|e| format!("look up the owner's key: {e}"))?
        .ok_or("the owner's key is not registered on this device")?;
    let pqc_b64 = rec
        .pubkey_ml_dsa_65_base64
        .as_deref()
        .ok_or("the owner's key record carries no ML-DSA-65 half")?;
    let pqc = base64::engine::general_purpose::STANDARD
        .decode(pqc_b64)
        .map_err(|e| format!("the owner's ML-DSA-65 key: {e}"))?;
    let commitment = hex::encode(Sha256::digest(&pqc));
    let mut fc = fedcode::FedCode::new(
        fedcode::FedKind::User,
        owner.to_string(),
        rec.pubkey_ed25519_base64.clone(),
    )
    .with_ml_dsa_65_pubkey_sha256(commitment);
    let me = crate::node_key::wire_identity()
        .map(str::to_owned)
        .unwrap_or_else(|| st.node_key_id.clone());
    if let Ok(routes) = directory.list_transport_destinations_for(&me).await {
        if let Some(t) = routes
            .into_iter()
            .find_map(|d| d.transport_ed25519_pubkey_base64)
        {
            fc = fc.with_owned_nodes(vec![fedcode::OwnedNode::new(me, t)]);
        }
    }
    fedcode::encode(&fc).map_err(|e| format!("encode the owner's code: {e}"))
}

/// **Is `record` a roster key of `fed_id`, named the way CC 3.3.6.3 names one?**
/// (`CLM-self-roster-key-id`, history: CIRISServer#793) A roster key other than
/// the genesis key is `<fedID>-<fingerprint of its own Ed25519 key>`: the whole
/// fedID string as the CC 2.6.8 label, then the key's own fingerprint. A device
/// name (`device-<hex>-<fp>`, what 0.5.231 minted) or a fedID label with a
/// foreign fingerprint is refused — a key named under another identity, or
/// under nothing, is never signed into this fedID's roster.
pub fn roster_key_named_under(fed_id: &str, record: &SignedKeyRecord) -> Result<(), String> {
    use base64::Engine as _;
    let ed = base64::engine::general_purpose::STANDARD
        .decode(&record.record.pubkey_ed25519_base64)
        .map_err(|e| format!("the roster key's Ed25519 key is not base64: {e}"))?;
    let want = crate::gone::verify::fedcode::derive_key_id(fed_id, &ed);
    if record.record.key_id != want {
        return Err(format!(
            "a roster key of {fed_id} must be named {want:?} (the fedID, then its own Ed25519 \
             fingerprint — CC 3.3.6.3); this request names {:?}",
            record.record.key_id
        ));
    }
    Ok(())
}

/// Apply the owner's approval on B: the binding through B's OWN setup/root with
/// B's own claim PIN (local presence), then the owner-signed occurrence.
async fn apply(
    st: &AddDeviceState,
    a: Approval,
    alias: &str,
    account: &CompleteRequest,
) -> Result<(), String> {
    let pin = std::fs::read_to_string(&st.claim_pin_file)
        .map_err(|e| format!("read this device's claim PIN file: {e}"))?;
    let body = serde_json::json!({
        "node_code": a.node_code,
        "cohort_scope": a.cohort_scope,
        "claim_pin": pin.trim(),
        "owner_binding": a.owner_binding,
        "claimer_key_record": a.claimer_key_record,
        "owner_username": account.owner_username,
        "owner_password": account.owner_password,
    });
    let url = format!("{}/v1/setup/root", st.local_self_url.trim_end_matches('/'));
    let resp = reqwest::Client::new()
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("setup/root: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "setup/root answered {}: {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        ));
    }
    // Binding first, occurrence second: the owner's key is registered now.
    st.engine
        .federation_directory()
        .put_identity_occurrence(a.occurrence)
        .await
        .map_err(|e| format!("admit the owner-signed occurrence: {e}"))?;
    // This device now speaks for the identity with ITS OWN key: make it the
    // active user identity here, so every owner act on this device (the self
    // room, consent, re-wraps) signs as the occurrence the owner admitted.
    crate::write_active_user_alias(&st.identity_dir.join("user"), alias)
        .map_err(|e| format!("make the occurrence this device's active identity: {e}"))?;
    Ok(())
}

/// `GET /v1/setup/add-device` — where B's request stands.
async fn status(State(_st): State<AddDeviceState>) -> Response {
    (
        StatusCode::OK,
        Json(progress().lock().map(|p| p.clone()).unwrap_or_default()),
    )
        .into_response()
}

// ── A's owner routes ──

#[derive(Debug, Deserialize, Default)]
struct OpenRequest {
    #[serde(default)]
    seconds: Option<u64>,
}

/// `POST /v1/self/device-requests/open` — the owner opens "add a device".
async fn open_window(
    State(st): State<AddDeviceState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = crate::federation_peers::require_owner_session(&st.engine, &headers).await {
        return r;
    }
    let req: OpenRequest = if body.is_empty() {
        OpenRequest::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let dur = req
        .seconds
        .map(Duration::from_secs)
        .unwrap_or(WINDOW_DEFAULT)
        .min(WINDOW_MAX);
    let mut h = host().lock().unwrap_or_else(|p| p.into_inner());
    h.window_until = Some(Instant::now() + dur);
    tracing::info!(
        seconds = dur.as_secs(),
        "device-join: the owner opened \"add a device\""
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({ "open": true, "seconds": dur.as_secs() })),
    )
        .into_response()
}

/// `GET /v1/self/device-requests` — what is waiting for the owner.
async fn list_requests(State(st): State<AddDeviceState>, headers: HeaderMap) -> Response {
    if let Err(r) = crate::federation_peers::require_owner_session(&st.engine, &headers).await {
        return r;
    }
    let mut h = host().lock().unwrap_or_else(|p| p.into_inner());
    h.sweep();
    let rows: Vec<_> = h
        .pending
        .iter()
        .map(|p| {
            serde_json::json!({
                "request_id": p.id,
                "label": p.req.label,
                "device_class": p.req.device_class,
                "match_code": p.code,
                "node_key_id": p.node,
                "requested_secs_ago": p.at.elapsed().as_secs(),
            })
        })
        .collect();
    let window = h
        .window_until
        .map(|w| w.saturating_duration_since(Instant::now()).as_secs());
    (
        StatusCode::OK,
        Json(serde_json::json!({ "requests": rows, "window_secs_left": window })),
    )
        .into_response()
}

/// `POST /v1/self/device-requests/{id}/deny`.
async fn deny(
    State(st): State<AddDeviceState>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
) -> Response {
    if let Err(r) = crate::federation_peers::require_owner_session(&st.engine, &headers).await {
        return r;
    }
    let mut h = host().lock().unwrap_or_else(|p| p.into_inner());
    let Some(pos) = h.pending.iter().position(|p| p.id == id) else {
        return refuse(
            StatusCode::NOT_FOUND,
            "add_device.request_unknown",
            "no such pending request",
        );
    };
    let held = h.pending.remove(pos); // N3: a decided request frees its slot at once
    h.decided.insert(
        id,
        Decided {
            sender: held.sender,
            challenge: held.req.challenge,
            decision: Decision::Denied,
            at: Instant::now(),
        },
    );
    (StatusCode::OK, Json(serde_json::json!({ "denied": true }))).into_response()
}

/// `POST /v1/self/device-requests/{id}/approve` — the owner's consent.
async fn approve(
    State(st): State<AddDeviceState>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
) -> Response {
    if let Err(r) = crate::federation_peers::require_owner_session(&st.engine, &headers).await {
        return r;
    }
    let (sender, node, req, code) = {
        let h = host().lock().unwrap_or_else(|p| p.into_inner());
        match h.pending.iter().find(|p| p.id == id) {
            Some(p) => (
                p.sender.clone(),
                p.node.clone(),
                p.req.clone(),
                p.code.clone(),
            ),
            None => {
                return refuse(
                    StatusCode::NOT_FOUND,
                    "add_device.request_unknown",
                    "no such pending request",
                )
            }
        }
    };
    match sign_and_record(&st, &node, &req).await {
        Ok(signed) => record_approved(&id, &sender, &req, &code, signed).into_response(),
        Err(e) if e.starts_with(ROSTER_CHANGE_HELD) => {
            // CC 3.3.6.3: from a roster of two or more keys the addition is a
            // PROPOSAL. Hold the request (the new device keeps polling and sees
            // it pending) and resume it the moment the roster lands the key.
            let occ_key = req.occurrence_key_record.record.key_id.clone();
            {
                let mut h = host().lock().unwrap_or_else(|p| p.into_inner());
                if let Some(p) = h.pending.iter_mut().find(|p| p.id == id) {
                    p.held_since.get_or_insert_with(Instant::now);
                }
            }
            let owner = crate::auth::ownership::is_steward_bound(&st.engine, &st.node_key_id)
                .await
                .unwrap_or_default();
            let proposal_id = st
                .engine
                .self_roster_standing(&owner)
                .await
                .ok()
                .and_then(|v| {
                    v.into_iter()
                        .find(|s| s.proposal.target == occ_key)
                        .map(|s| s.proposal.id)
                });
            tokio::spawn(resume_when_landed(
                st.clone(),
                id.clone(),
                owner,
                occ_key.clone(),
            ));
            tracing::info!(
                request_id = %id, node = %sender, occurrence = %occ_key, proposal = ?proposal_id,
                "device-join: approval HELD by the self roster — resumes when the roster lands the key (CC 3.3.6.3)"
            );
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "approved": false,
                    "held": true,
                    "match_code": code,
                    "node_key_id": node,
                    "occurrence_key_id": occ_key,
                    "proposal_id": proposal_id,
                    "detail": e,
                })),
            )
                .into_response()
        }
        Err(e) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "add_device.approve_failed",
            e,
        ),
    }
}

/// Move an approved request to `decided`, where the new device's next poll
/// collects it. One body for the approval made at once and the one resumed.
fn record_approved(
    id: &str,
    sender: &str,
    req: &JoinRequest,
    code: &str,
    (approval, intro, granted): (Approval, crate::gone::edge::Introductions, usize),
) -> (StatusCode, Json<serde_json::Value>) {
    // The node the owner approved, which on a split home is not the wire signer.
    let node =
        crate::nodecode::decode(&req.node_code).map_or_else(|_| sender.to_owned(), |nc| nc.key_id);
    let occurrence_key_id = approval
        .occurrence
        .identity_occurrence
        .occurrence_key_id
        .clone();
    let mut h = host().lock().unwrap_or_else(|p| p.into_inner());
    h.pending.retain(|p| p.id != id); // N3
    h.decided.insert(
        id.to_owned(),
        Decided {
            sender: sender.to_owned(),
            challenge: req.challenge.clone(),
            decision: Decision::Approved(Box::new(approval), intro),
            at: Instant::now(),
        },
    );
    tracing::info!(
        request_id = %id, node = %node, occurrence = %occurrence_key_id, self_dek_granted = granted,
        "device-join: APPROVED — owner-binding and occurrence signed by the owner; self DEKs re-wrapped"
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "approved": true,
            "match_code": code,
            "node_key_id": node,
            "occurrence_key_id": occurrence_key_id,
            "self_dek_granted": granted,
        })),
    )
}

/// How often a held approval re-reads the roster.
const HELD_RECHECK: Duration = Duration::from_secs(5);

/// **Resume a held approval** once the self roster lands its key (a quorum of
/// the other devices assented, or the lone path's window closed). The signing
/// is re-run whole: the key is now on the roster, so the re-signed occurrence
/// is a re-assertion, not a roster change, and lands at once — and the
/// approval the new device collects is the ordinary one. Ends when the request
/// leaves `pending` (denied, withdrawn, expired) or is approved.
async fn resume_when_landed(st: AddDeviceState, id: String, owner: String, occ_key: String) {
    let dir = st.engine.federation_directory();
    loop {
        tokio::time::sleep(HELD_RECHECK).await;
        let held = {
            let mut h = host().lock().unwrap_or_else(|p| p.into_inner());
            h.sweep();
            h.pending
                .iter()
                .find(|p| p.id == id && p.held_since.is_some())
                .map(|p| {
                    (
                        p.sender.clone(),
                        p.node.clone(),
                        p.req.clone(),
                        p.code.clone(),
                    )
                })
        };
        let Some((sender, node, req, code)) = held else {
            return;
        };
        match crate::gone::persist::federation::self_roster::roster_now(dir.as_ref(), &owner).await {
            Ok(r) if r.contains(&occ_key) => {}
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "device-join: roster read for a held approval");
                continue;
            }
        }
        match sign_and_record(&st, &node, &req).await {
            Ok(signed) => {
                let _ = record_approved(&id, &sender, &req, &code, signed);
                tracing::info!(request_id = %id, occurrence = %occ_key, "device-join: the self roster LANDED the key — the held approval is delivered");
                return;
            }
            Err(e) => {
                tracing::warn!(request_id = %id, error = %e, "device-join: the roster landed the key but re-signing the approval failed — retrying");
            }
        }
    }
}

/// How long the join waits for the other device's route before answering
/// "try again" (the canonical's next bootstrap-plane round carries it). Under the
/// client's 30 s request timeout, or it never reads the answer: run 41896619027.
const OWNER_ROUTE_WAIT: std::time::Duration = std::time::Duration::from_secs(25);

/// Wait until this node holds at least one of `targets`' signed routes WITH
/// its transit pair (`transit_kex_pair_for`, Rooted), kicking a replication
/// round toward the canonical every few seconds. `Err` is the 503 to answer: retryable, and it
/// names the case the online path cannot serve — an UNANNOUNCED device's rows
/// never leave its owner's nodes, so only the pairing QR / LAN reaches it
/// (CC 3.2 (f)).
async fn await_owner_route(
    engine: &crate::gone::persist::prelude::Engine,
    targets: &[String],
    fed_id: &str,
) -> Result<(), Response> {
    todo!("0.6 rev1: await_owner_route used a substrate API that is gone ([E0308] mismatched types: expected &[(String, TransportHint)], found &Vec<(String, Hint)>)")
}

/// The marker [`sign_and_record`] puts on an addition the self roster's door
/// held (CC 3.3.6.3), so the approval answers it by name.
const ROSTER_CHANGE_HELD: &str = "the self roster holds this addition as a proposal";

/// Sign the owner-binding to B's node and B's occurrence under the owner's self
/// with the OWNER's pen; record both here; re-wrap the self DEKs to B.
async fn sign_and_record(
    st: &AddDeviceState,
    node: &str,
    req: &JoinRequest,
) -> Result<(Approval, crate::gone::edge::Introductions, usize), String> {
    todo!("0.6 rev1: sign_and_record used a substrate API that is gone ([E0061] this function takes 0 arguments but 2 arguments were supplied)")
}

/// The routes. B's are loopback-only (first-run, no session); A's are
/// owner-session gated.
pub fn router(state: AddDeviceState) -> Router {
    restore_pending(&state);
    let _ = A_STATE.set(state.clone());
    let setup = Router::new()
        .route(
            "/v1/setup/add-device",
            axum::routing::post(start).get(status).delete(cancel),
        )
        .route(
            "/v1/setup/add-device/complete",
            axum::routing::post(complete),
        )
        .layer(axum::middleware::from_fn(
            crate::auth::loopback::require_loopback,
        ))
        .with_state(state.clone());
    let owner = Router::new()
        .route(
            "/v1/self/device-requests",
            axum::routing::get(list_requests),
        )
        .route(
            "/v1/self/device-requests/open",
            axum::routing::post(open_window),
        )
        .route(
            "/v1/self/device-requests/{id}/approve",
            axum::routing::post(approve),
        )
        .route(
            "/v1/self/device-requests/{id}/deny",
            axum::routing::post(deny),
        )
        .with_state(state);
    setup.merge(owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_matching_code_depends_on_the_requester_not_only_the_challenge() {
        let ch = "ab".repeat(32);
        let b = match_code("ciris-node-b", &ch);
        let m = match_code("attacker-node", &ch);
        assert_eq!(b.len(), 6);
        assert_ne!(
            b, m,
            "an attacker who copies B's challenge must show a different code (N1)"
        );
        assert_eq!(b, match_code("ciris-node-b", &ch), "deterministic");
    }

    /// A split home has its agent on the wire and its node in the NodeCode, so a
    /// join must show the node vouched for that agent. Every agent install is one.
    #[test]
    fn a_split_home_proves_its_node_and_nobody_else_can() {
        use base64::Engine as _;
        use ed25519_dalek::{Signer as _, SigningKey};
        let b64 = base64::engine::general_purpose::STANDARD;
        let node = SigningKey::from_bytes(&[3u8; 32]);
        let pubkey = b64.encode(node.verifying_key().to_bytes());
        let node_code = crate::nodecode::encode(&crate::nodecode::NodeCode {
            key_id: "the-node".into(),
            pubkey_ed25519_base64: pubkey.clone(),
            transport_hint: None,
            alias_hint: None,
        })
        .expect("encode");
        let challenge = "ab".repeat(32);
        let record: SignedKeyRecord = serde_json::from_value(serde_json::json!({ "record": {
            "key_id": "the-node",
            "pubkey_ed25519_base64": pubkey,
            "pubkey_ml_dsa_65_base64": null,
            "algorithm": "hybrid",
            "identity_type": "node",
            "identity_ref": "the-node",
            "valid_from": "2026-11-05T00:00:00.000Z",
            "valid_until": null,
            "registration_envelope": {},
            "original_content_hash": "",
            "scrub_signature_classical": "",
            "scrub_signature_pqc": null,
            "scrub_key_id": "the-node",
            "scrub_timestamp": "2026-11-05T00:00:00.000Z",
            "pqc_completed_at": null,
            "persist_row_hash": "",
        }}))
        .expect("a key record");
        let proof = |signer: &SigningKey, sender: &str, ch: &str| {
            Some(b64.encode(signer.sign(&node_proof_message(sender, ch)).to_bytes()))
        };
        let occurrence = record.clone();
        let req = |node_proof: Option<String>, node_key_record: Option<SignedKeyRecord>| {
            serde_json::from_value::<JoinRequest>(serde_json::json!({
                "v": 1, "node_code": node_code, "challenge": challenge, "label": "x",
                "device_class": "phone",
                "occurrence_key_record": occurrence,
                "encryption_pubkeys": {"x25519_base64": "", "ml_kem_768_base64": ""},
            }))
            .map(|mut r| {
                r.node_proof = node_proof;
                r.node_key_record = node_key_record;
                r
            })
            .expect("a join request")
        };
        let good = proof(&node, "the-agent", &challenge);

        assert_eq!(
            request_node(&req(None, None), "the-node").as_deref(),
            Some("the-node"),
            "an unsplit node is its own signer, and needs no proof"
        );
        assert_eq!(
            request_node(&req(good.clone(), Some(record.clone())), "the-agent").as_deref(),
            Some("the-node"),
            "the agent of a split home, vouched for by its node"
        );
        assert_eq!(request_node(&req(None, None), "the-agent"), None);
        assert_eq!(
            request_node(&req(good.clone(), None), "the-agent"),
            None,
            "the host couldn't hold the node's key"
        );
        assert_eq!(
            request_node(&req(good, Some(record.clone())), "someone-else"),
            None,
            "a proof made for one sender is no use to another"
        );
        let stranger = SigningKey::from_bytes(&[4u8; 32]);
        assert_eq!(
            request_node(
                &req(
                    proof(&stranger, "the-agent", &challenge),
                    Some(record.clone())
                ),
                "the-agent"
            ),
            None,
            "only the named node's key can vouch"
        );
        assert_eq!(
            request_node(
                &req(proof(&node, "the-agent", "another-challenge"), Some(record)),
                "the-agent"
            ),
            None,
            "a proof is for one request"
        );
    }
}

#[cfg(test)]
mod ask_every_node_tests {
    use super::*;

    #[test]
    fn every_other_node_is_a_target_in_order() {
        let nodes = vec![
            "ciris-client-old".to_owned(),
            "me".to_owned(),
            "ciris-node-real".to_owned(),
        ];
        assert_eq!(
            other_nodes(&nodes, "me"),
            vec!["ciris-client-old".to_owned(), "ciris-node-real".to_owned()],
            "the stale node that sorts first does not hide the real one"
        );
    }

    #[test]
    fn the_codes_nodes_come_first_and_the_canonicals_add_to_them() {
        let code = vec!["from-code".to_owned()];
        let reg = vec!["from-code".to_owned(), "registered".to_owned()];
        assert_eq!(
            union_nodes(code, reg),
            vec!["from-code".to_owned(), "registered".to_owned()]
        );
        // A bare fedID: nothing from a code, everything from the canonical.
        assert_eq!(
            union_nodes(Vec::new(), vec!["registered".to_owned()]),
            vec!["registered".to_owned()]
        );
    }

    #[test]
    fn the_canonicals_answer_parses_and_junk_is_nothing() {
        let v = serde_json::json!({ "nodes": ["a", "b", 7] });
        assert_eq!(nodes_from_body(&v), vec!["a".to_owned(), "b".to_owned()]);
        assert!(nodes_from_body(&serde_json::json!({ "error": "x" })).is_empty());
    }

    #[test]
    fn a_node_that_answered_beats_one_that_is_gone() {
        let gone = AskOutcome::Unreachable("ciris-client-old: no route".into());
        assert_eq!(
            summarize_asks(&[gone, AskOutcome::NotAccepting]),
            AskVerdict::NotAccepting,
            "tell the person to open Add a device, not that their device is unreachable"
        );
    }

    #[test]
    fn nothing_routable_says_so() {
        assert_eq!(
            summarize_asks(&[AskOutcome::NoRoute, AskOutcome::NoRoute]),
            AskVerdict::Unreachable("no route to any of your devices".into())
        );
        let v = summarize_asks(&[
            AskOutcome::Unreachable("a: x".into()),
            AskOutcome::Unreachable("b: y".into()),
        ]);
        assert_eq!(
            v,
            AskVerdict::Unreachable("a: x; b: y".into()),
            "every attempt is named"
        );
    }
}
