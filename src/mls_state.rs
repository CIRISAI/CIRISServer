//! **Durable MLS state** (CIRISServer#630, edge v32 CIRISEdge#676,
//! `FSD/MLS_STATE_AT_REST.md` in CIRISEdge).
//!
//! Every room this node is in (the owner's self room and every chat room)
//! keeps its MLS group state (ratchet tree, epoch secrets, own leaf, signer)
//! in ONE sealed store per node, opened once at boot and rooted in persist's
//! single hardware-sealed seed. Before this, each room opened its own
//! in-memory store keyed by the room id, so a restart lost every group and the
//! KeyPackage material a pending Welcome was sealed to. A restarted device
//! could never rejoin its own self room (`decide` saw its stale leaf as
//! present and never Welcomed it again).
//!
//! # What lives where
//!
//! - **The key is persist's** (`XChaChaKvStore::open_mls_state`, HKDF from
//!   the one sealed seed under `mls-state-at-rest-v1`). This module derives
//!   nothing. A room id is public; a store keyed by one is a store keyed by
//!   nothing, which is why the old per-room in-memory stores were never
//!   written to disk.
//! - **No seed, no durable store.** A host without hardware custody (no TPM,
//!   Keystore or Secure Enclave; CI runners) gets
//!   `ScopeStateProvider::ephemeral()`, the pre-#630 behaviour, stated as such
//!   in the boot log. A store that EXISTS and will not open is not papered
//!   over: it is logged at ERROR by name and the node runs ephemeral, so the
//!   operator can inspect the store rather than lose it.
//! - **One store per NODE, keyed by the node's key id.** In-process tests run
//!   several nodes in one process, and two nodes of one pair room share its
//!   room id. A process-wide single store would mix their groups. A node that
//!   registered no store (every test fixture) gets its own ephemeral one on
//!   first use.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::gone::edge::mls::cohort_group::{CohortKeyMaterial, CommitClaim};
use crate::gone::edge::mls::{CohortGroup, ScopeStateProvider};

/// The retained-epoch window every room here opens with (the value both
/// drives already used).
pub const RETAINED_EPOCHS: u64 = 16;

/// How this node's MLS state is held, as the boot log and `/v1/health`-style
/// readers state it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Posture {
    /// Sealed on disk: groups survive a restart. `custody` is persist's word
    /// for the key root (`hardware` | `software`, from the content-master row,
    /// persist v50 #920): a host with no TPM now opens on disk under its
    /// software master rather than falling back to memory.
    Durable { path: String, custody: String },
    /// In memory: a restart loses every group, and a restarted device rejoins
    /// by publishing a fresh KeyPackage (the rejoin rule, `Rejoin` at the
    /// holder).
    Ephemeral { reason: String },
}

/// `(store, posture, explicit)` — `explicit` for a store a host registered on
/// purpose (`register_for_node`), which the boot open must not replace.
type Registry = HashMap<String, (ScopeStateProvider, Posture, bool)>;

fn registry() -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Open this node's store at `path` ONCE, at boot, and register it for
/// `node_key_id`. Never fails the boot: every outcome is a posture, and the
/// degraded ones are logged by name.
///
/// `node_key_id` is the key every room path looks the store up by (the chat
/// signer's). `wire_key_id` is the node's resolved WIRE identity, which on an
/// actor/node split differs from it (Codex, #689): a host that registered its
/// store under the wire node is found there, and the same store is then
/// registered under `node_key_id` too, so the rooms use it rather than a
/// second store opened beside it.
pub async fn open_for_node(
    engine: &crate::gone::persist::Engine,
    node_key_id: &str,
    wire_key_id: &str,
    path: &Path,
) -> Posture {
    // 0.6: edge owns room crypto; its MLS store opener (`open_mls_state`) is
    // gone and the room port brings the store back. Until then: no store.
    let _ = (engine, node_key_id, wire_key_id, path);
    tracing::info!("0.6: MLS state store not ported (rooms have no store)");
    Posture::Ephemeral {
        reason: "0.6: MLS state store not ported".to_owned(),
    }
}

fn explicit_posture(node_key_id: &str) -> Option<Posture> {
    registry()
        .lock()
        .ok()
        .and_then(|r| r.get(node_key_id).filter(|e| e.2).map(|e| e.1.clone()))
}

/// Release `node_key_id`'s store: its opened KV and state-access key go with
/// it. Called at serve teardown and on a failed boot, because the embedded
/// restart flow can serve another identity in the same process and the
/// registry would otherwise hold every stopped identity's store (Codex, #689).
/// An explicit registration is released too: the host registers again before
/// the next serve if it wants one.
pub fn unregister(node_key_id: &str) {
    if let Ok(mut r) = registry().lock() {
        r.remove(node_key_id);
    }
    if let Ok(mut c) = claim_paths().lock() {
        c.remove(node_key_id);
    }
}

/// Unregisters its nodes' stores when dropped — held by the serve function for
/// its whole life, so a teardown AND every early return of a failed boot
/// release the store without each path remembering to. Both keys a split node
/// registers under (the rooms' key and the wire node's) are released.
pub struct Registration(Vec<String>);

impl Registration {
    pub fn new(node_key_ids: &[&str]) -> Self {
        Self(node_key_ids.iter().map(|k| (*k).to_owned()).collect())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        for k in &self.0 {
            unregister(k);
        }
    }
}

// ─── The room's ORIGINAL claim, kept beside the store (Codex, #689) ─────────
//
// A self room's creation contest is decided by the claim its group was CREATED
// under, and that claim cannot be rebuilt from the group once its creator is
// removed: edge drops a removed member from the persisted join map, and exposes
// no slot for a host's metadata (CIRISEdge#696). So the claim is kept here, one small JSON file
// beside the MLS store. It is not secret — it is already a signed row
// (`CommitClaim` = committer key id + instant) — and it is only read when the
// group itself reloads, so a stale entry beside an ephemeral store is inert.

const CLAIMS_FILE: &str = "mls-claims.json";

fn claim_paths() -> &'static Mutex<HashMap<String, std::path::PathBuf>> {
    static C: OnceLock<Mutex<HashMap<String, std::path::PathBuf>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Where `node_key_id`'s room claims are kept. Set by [`open_for_node`]; a
/// test or host that registers a store directly sets it here.
pub fn set_claims_path(node_key_id: &str, path: std::path::PathBuf) {
    if let Ok(mut c) = claim_paths().lock() {
        c.insert(node_key_id.to_owned(), path);
    }
}

fn claims_file(node_key_id: &str) -> Option<std::path::PathBuf> {
    claim_paths().lock().ok()?.get(node_key_id).cloned()
}

fn read_claims(path: &Path) -> HashMap<String, CommitClaim> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e, "room claims unreadable — reloaded rooms infer their claim from the group");
            HashMap::new()
        }),
        Err(_) => HashMap::new(),
    }
}

fn write_claims(path: &Path, claims: &HashMap<String, CommitClaim>) -> Result<(), String> {
    let bytes = serde_json::to_vec(claims).map_err(|e| format!("encode room claims: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| format!("write room claims at {}: {e}", path.display()))
}

/// Keep the claim `room`'s group is created or joined under. Written BEFORE
/// the group exists (Codex, #689): an `Err` means the caller does not create
/// or join, because a durable group without its claim would be judged by an
/// inferred one after a restart. A claim with no group is inert. A node with
/// no claims file (in-process) keeps none.
pub fn remember_claim(node_key_id: &str, room: &str, claim: &CommitClaim) -> Result<(), String> {
    let Some(path) = claims_file(node_key_id) else {
        return Ok(());
    };
    let mut claims = read_claims(&path);
    if claims.get(room) == Some(claim) {
        return Ok(());
    }
    claims.insert(room.to_owned(), claim.clone());
    write_claims(&path, &claims)
}

/// The claim `room`'s group was created under, if it was kept.
pub fn remembered_claim(node_key_id: &str, room: &str) -> Option<CommitClaim> {
    read_claims(&claims_file(node_key_id)?).remove(room)
}

/// Drop `room`'s kept claim, with the group ([`forget`]).
pub fn forget_claim(node_key_id: &str, room: &str) {
    let Some(path) = claims_file(node_key_id) else {
        return;
    };
    let mut claims = read_claims(&path);
    if claims.remove(room).is_some() {
        if let Err(e) = write_claims(&path, &claims) {
            tracing::warn!(%room, error = %e, "the dropped room's claim was not removed");
        }
    }
}

/// Delete `room`'s durable state (group, join map, pending material) — for a
/// room this node INTENTIONALLY drops (abandoned in a creation contest, or a
/// removal whose Commit could not be placed). Without it the reload on the
/// next tick restores the very group the drive just discarded (Codex, #689).
///
/// An `Err` means the group is STILL on disk (Codex, #689): the caller keeps
/// the room held and retries, rather than dropping it in memory and letting
/// the next reload restore it.
pub async fn forget(store: &ScopeStateProvider, room: &str) -> Result<(), String> {
    todo!("0.6 rev1: forget used a substrate API that is gone ([E0599] no method named forget_room found for reference &ScopeStateProvider in the current scope: method not found in &ScopeStateProvider)")
}

/// Register `store` for `node_key_id` directly: an operator-passphrase store
/// (edge FSD §1, the phone-class tier) or a test's on-disk store. Replaces any
/// store already registered for the node.
pub fn register_for_node(node_key_id: &str, store: ScopeStateProvider, posture: Posture) {
    if let Ok(mut r) = registry().lock() {
        r.insert(node_key_id.to_owned(), (store, posture, true));
    }
}

/// This node's store. A node that registered none gets its own ephemeral one,
/// created on first use and kept for the process's life.
pub fn store_for(node_key_id: &str) -> ScopeStateProvider {
    todo!("0.6 rev1: store_for used a substrate API that is gone ([E0599] no associated function or constant named ephemeral found for struct ScopeStateProvider in the current scope: associated function or )")
}

/// This node's posture, when a store has been opened or created for it.
pub fn posture_for(node_key_id: &str) -> Option<Posture> {
    registry()
        .lock()
        .ok()
        .and_then(|r| r.get(node_key_id).map(|(_, p, _)| p.clone()))
}

/// **One live handle per room per node** (2026-11-25). A call keys from the
/// Edge's [`CohortGroups`] (`Edge::join_call` opens the room there and keeps
/// that handle for the call's life); the chat driver used to hold a second,
/// independent [`CohortGroup`] over the same store. Each handle keeps its own
/// in-memory MLS state, so a commit the chat driver applied (a member added or
/// removed) never reached a call already holding the other handle: a call
/// joined while that commit was in flight stayed on the old epoch, dialled
/// addresses nobody registered, and never connected until a restart (edge's
/// reading of the N=6/250 run that never formed, 0.5.254). Every chat room
/// group is now taken from, or handed to, this one registry, which the Edge's
/// calls read too ([`CohortGroup`] clones share one state).
pub fn groups_for(node_key_id: &str) -> std::sync::Arc<crate::gone::edge::mls::CohortGroups> {
    todo!("0.6 rev1: groups_for used a substrate API that is gone ([E0599] no associated function or constant named with_retention found for struct CohortGroups in the current scope: associated function or c)")
}

/// `room`'s live group from the node's registry, reloading it from the store
/// if no handle is live: [`load`] through [`groups_for`].
pub async fn load_shared(node_key_id: &str, room: &str) -> Result<Option<CohortGroup>, String> {
    todo!("0.6 rev1: load_shared used a substrate API that is gone ([E0599] no method named open_existing found for struct Arc<CohortGroups> in the current scope: method not found in Arc<CohortGroups>)")
}

/// Hand a group the chat driver just created or joined (and so persisted) to
/// the node's registry, and get back the registry's live handle for it, the one
/// a call will also hold. Any handle the registry still had for `room` is
/// dropped first, so the store's head is what every holder sees from here on.
pub async fn share(
    node_key_id: &str,
    room: &str,
    fresh: CohortGroup,
) -> Result<CohortGroup, String> {
    todo!("0.6 rev1: share used a substrate API that is gone ([E0599] no method named evict found for struct Arc<CohortGroups> in the current scope: method not found in Arc<CohortGroups>)")
}

/// Drop the registry's live handle for `room` (its stored state was forgotten).
pub async fn evict(node_key_id: &str, room: &str) {
    todo!("0.6 rev1: evict used a substrate API that is gone ([E0599] no method named evict found for struct Arc<CohortGroups> in the current scope: method not found in Arc<CohortGroups>)")
}

/// Reload `room`'s group from the store, if this node persisted one — the
/// restart path. `Ok(None)`: this node never had the room (or runs ephemeral).
pub async fn load(store: &ScopeStateProvider, room: &str) -> Result<Option<CohortGroup>, String> {
    todo!("0.6 rev1: load used a substrate API that is gone ([E0599] no associated function or constant named load found for struct mls::CohortGroup in the current scope: associated function or constan)")
}

/// Keep a published KeyPackage's private material across a restart, so the
/// Welcome sealed to it can still be consumed (edge FSD §3). One slot per
/// room; the newest publication wins.
///
/// An `Err` means the KeyPackage must NOT be published (Codex, #689): a
/// creator could add this device to a tree whose Welcome a restarted node can
/// never open, and a creator does not re-add a member already in its tree.
pub async fn stash_pending(
    store: &ScopeStateProvider,
    room: &str,
    material: &CohortKeyMaterial,
) -> Result<(), String> {
    todo!("0.6 rev1: stash_pending used a substrate API that is gone ([E0061] this function takes 0 arguments but 1 argument was supplied)")
}

/// The stashed material for `room`, if a KeyPackage was published and no
/// Welcome consumed it yet.
pub async fn restore_pending(
    store: &ScopeStateProvider,
    room: &str,
) -> Result<Option<CohortKeyMaterial>, String> {
    todo!("0.6 rev1: restore_pending used a substrate API that is gone ([E0599] no method named pending_join_get found for reference &ScopeStateProvider in the current scope: method not found in &ScopeStateProvid)")
}

/// The room's state now supersedes the pending material (edge's
/// `CohortGroups::join` does the same).
pub async fn clear_pending(store: &ScopeStateProvider, room: &str) {
    todo!("0.6 rev1: clear_pending used a substrate API that is gone ([E0599] no method named pending_join_delete found for reference &ScopeStateProvider in the current scope: method not found in &ScopeStatePro)")
}

