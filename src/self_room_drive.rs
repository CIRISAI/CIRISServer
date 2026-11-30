//! **The self room's driver** — the last rung under "my stuff on my other
//! devices" (CIRISServer#622 / CIRISEdge#646, `FSD/CONTENT_TRANSFER.md` §6.3).
//!
//! # Why a driver exists at all
//!
//! A community room is created by a person inviting another. A self room has
//! nobody to invite: it must appear the moment an identity owns a second
//! device, with no human act. And if both devices create one, they derive
//! different exporter secrets and address each other at destinations nobody
//! registered — correct by every local check and dark on the wire, which is the
//! shape this whole arc exists to remove.
//!
//! So edge owns the RULE and this owns the IO, the same split as
//! [`ScopeLifecycle`](ciris_edge::scope_lifecycle::ScopeLifecycle):
//! [`self_room::roster`] says who belongs (the directory's answer),
//! [`self_room::snapshot`] says what the lifecycle installs (the MLS tree's),
//! and [`self_room::decide`] says what this node should do about the
//! difference. Nothing here decides; every branch below performs one named
//! action and says what it did.
//!
//! # The bootstrap needs no room
//!
//! KeyPackage, Welcome and Commit are ordinary `self`-placed rows, so they
//! reach the identity's other nodes over the ROW plane — which since persist
//! v46.3.0 / edge v29.3.0 carries a `self` row to the owner's own nodes with no
//! grant between them (`send_set_for`, CC 3.2/3.3.6: an owner consenting to
//! their own node is a category error, so membership is a cryptographic fact
//! instead). Only the BYTES need the room. There is no chicken-and-egg.
//!
//! # What this does not do yet
//!
//! The MLS group is held in memory for the life of the process, exactly as the
//! chat rooms are. A restart therefore re-derives: `decide` sees no held room,
//! creates one, meets the other device's live claim as a `rival`, and
//! `Abandon`s in its favour — convergent, but churn. Durable group state is
//! CIRISServer#623 and belongs to every room at once, not to this one.

use crate::attestation_reads::AllAttestations as _;
use std::sync::Arc;

use crate::gone::edge::identity::LocalSigner;
use crate::gone::edge::mls::cohort_group::CohortKeyMaterial;
use crate::gone::edge::mls::{CohortGroup, CommitClaim};
use crate::gone::edge::scope_lifecycle::ScopeLifecycle;
use crate::gone::edge::scope_room::ScopeRoom;
use crate::gone::edge::self_room::{self, HeldRoom, SelfRoomAction};
use crate::gone::persist::prelude::Engine;

/// What one tick did — named, because a ladder reads these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfRoomTick {
    /// No owner binding yet: nothing to be a self-collective of.
    NoOwner,
    /// The owner's roster does not contain this node. The owner-binding is
    /// wrong; never derive a room from a roster we are not in.
    NotInRoster,
    /// One device. Correct and complete — a self room of one has nobody to
    /// address, and this ends the moment a second device announces.
    SoleDevice,
    /// This node created the room and is now its committer.
    Created { members: usize },
    /// Our KeyPackage is published; the creator adds us when it reads it.
    PublishedKeyPackage,
    /// The creator's Welcome arrived and we are IN the room.
    Joined { members: usize },
    /// Devices admitted to the tree this tick.
    Added(usize),
    /// Devices removed from the tree this tick (forward secrecy: first).
    Removed(usize),
    /// Another node's claim wins; ours is dropped and we join from theirs.
    Abandoned,
    /// A commit was due (`Add` / `Remove` / `Rejoin`) and this device does not
    /// hold the room's commit duty (CC 3.1.3.1, [`crate::session_claims`]):
    /// `handler` names the device that does, `None` means nobody holds it and
    /// nobody commits until the person is on a device in the room. Never acted
    /// on here — two devices committing at one epoch fork the room.
    NotHandledHere { handler: Option<String> },
    /// Converged — the tree matches the directory.
    Idle,
    /// The tick could not complete. The string names the rung, not the symptom.
    Failed(String),
}

/// The room this node holds, with the claim it was created under.
///
/// THE CLAIM IS STORED, NOT REBUILT. `decide` settles a two-room contest by
/// comparing our claim to a rival's, and `first_rival` reads rivals off their
/// SIGNED commit rows — stable, dated values. Rebuilding ours with
/// `Utc::now()` on every tick made it perpetually the youngest, so a rival
/// always won and this node always abandoned; with both nodes doing that, both
/// drop their group and neither room survives. The winner has to be decided by
/// a value that does not move (Codex, CIRISServer#628).
#[derive(Clone)]
pub struct HeldGroup {
    pub group: Arc<CohortGroup>,
    pub claim: CommitClaim,
}

/// Everything the driver needs, resolved once at compose.
pub struct SelfRoomState {
    pub engine: Arc<Engine>,
    pub node_signer: Arc<LocalSigner>,
    pub user_seed_dir: std::path::PathBuf,
    pub lifecycle: Option<Arc<ScopeLifecycle>>,
    /// The live group **and the claim it was created under**, held across
    /// ticks — see the module note on durability.
    pub held: Arc<tokio::sync::Mutex<Option<HeldGroup>>>,
    /// Our KeyPackage material while we wait to be added.
    pub pending: Arc<tokio::sync::Mutex<Option<CohortKeyMaterial>>>,
}

impl SelfRoomState {
    /// This node's MLS store — ONE per node, sealed on disk under persist's
    /// hardware-rooted key when the host can seal it, ephemeral otherwise
    /// (`crate::mls_state`, CIRISServer#630). It replaced a per-room
    /// in-memory store keyed by the room id: a restart lost the group and the
    /// KeyPackage material its Welcome was sealed to, and the restarted device
    /// could never rejoin (a survivor saw its stale leaf as present).
    fn store(&self) -> crate::gone::edge::mls::ScopeStateProvider {
    todo!("0.6 rev1: store used a substrate API that is gone ([E0609] no field key_id on type Arc<edge::identity::LocalSigner>: unknown field)")
}
}

/// One tick of the self-room drive. Idempotent: every branch is safe to run
/// again, because `decide` re-reads the world each time.
///
/// 0.6: a no-op until rooms are ported (the v39 `PersistLens` / MLS cohort
/// path is gone; compose logs "0.6: self-room drive not ported" once at
/// startup). Every tick answers [`SelfRoomTick::Idle`].
pub async fn drive_once(st: &SelfRoomState) -> SelfRoomTick {
    let _ = st;
    SelfRoomTick::Idle
}

/// The oldest rival claim among the identity's other nodes, if any.
/// The best commit claim published by ONE node in this room.
///
/// `first_rival` folds every node's claims into a single winner; this asks
/// about one node, which is what a joiner needs: it is adopting a particular
/// creator's room, so it must store that creator's claim.
/// The claim a RELOADED room is held under: the claim of the node that
/// CREATED THE LOADED GROUP — never the best claim anywhere (Codex, #689). A
/// device that persisted a losing group and restarts after an older rival is
/// visible must still see its tree as the LOSER's, so `decide` abandons it; a
/// rival's claim pinned onto an unrelated tree would keep two room secrets.
///
/// The creator is the tree member with the earliest recorded join instant
/// (edge persists the join map with the group, CIRISEdge#676 §4.1; the creator
/// is recorded at creation). Its claim is its own signed commit claim in the
/// room when it has committed, else its join instant. Edge v32 writes the join
/// map only on a commit (CIRISEdge#695), so a group that never committed
/// reloads without one: its only member is this node, and the claim is this
/// node's, dated `now()` — harmless, as such a room holds nobody else.
async fn reloaded_claim(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    own: &str,
    room_id: &str,
    group: &CohortGroup,
) -> CommitClaim {
    todo!("0.6 rev1: reloaded_claim used a substrate API that is gone ([E0599] no method named member_joins found for reference &mls::CohortGroup in the current scope: method not found in &mls::CohortGroup)")
}

async fn claim_of(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    node: &str,
    room_id: &str,
) -> Option<CommitClaim> {
    todo!("0.6 rev1: claim_of used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were supplied)")
}

/// **Apply every remote Commit we have not applied yet.**
///
/// A membership change publishes an MLS Commit that EVERY existing member must
/// apply before it can derive the new epoch's secrets and addresses. This loop
/// read those rows only to extract a `CommitClaim` and threw the payload away,
/// and nothing else applied them — so once a room had two devices, the first
/// add or remove after that left every other device on the old epoch with
/// stale membership, and three-device rooms and removals could not converge
/// (Codex, CIRISServer#628).
///
/// `apply_remote_commit_claimed` is idempotent per commit and defers one that
/// is framed ahead of our epoch (it holds it until the chain reaches it), so
/// replaying the room's whole commit history every tick is safe and is how a
/// device that missed several catches up.
async fn apply_remote_commits(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    group: &Arc<CohortGroup>,
    roster: &[String],
    own: &str,
    room_id: &str,
) -> usize {
    todo!("0.6 rev1: apply_remote_commits used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were supplied)")
}

async fn first_rival(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    roster: &[String],
    own: &str,
    room_id: &str,
) -> Option<CommitClaim> {
    todo!("0.6 rev1: first_rival used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were supplied)")
}

/// The key this node's owner-binding is over: the wire node on a split install
/// (compose moves the binding off the actor), else the engine's own key. Every
/// owner lookup in this drive goes through here, so the tick and the pen can
/// never ask about two different keys again (CIRISServer#628, #783).
async fn bound_node_key(st: &SelfRoomState) -> Result<String, String> {
    match crate::node_key::wire_identity() {
        Some(w) => Ok(w.to_owned()),
        None => st
            .engine
            .local_derived_key_id()
            .await
            .map_err(|e| format!("resolve this node's key: {e}")),
    }
}

/// Open the owner's pen — the actor a `self` row is crossed as.
///
/// Authorized by the node's OWNER BINDING, not by a session: this is a loop,
/// and `acquire`'s first line refuses a caller-less request (`NotSignedIn`).
/// Passing `bearer: None` here is how every owner-authored arm of this drive
/// refused on every tick while `Create` — the one arm that signs as the node —
/// succeeded, so a node created its self room and never admitted its second
/// device. See `owner_signer_capsule::for_owned_node`.
async fn owner_pen(
    st: &SelfRoomState,
    owner: &str,
) -> Result<crate::owner_signer_capsule::OwnerSignerCapsule, String> {
    let _ = owner; // the binding names the owner; we do not take the caller's word for it
                   // The SAME key the tick resolved its owner through: the wire node, whose
                   // owner-binding a split moved off the actor. `st.node_signer` is the
                   // engine's ACTOR key on a split install, so asking the capsule about it
                   // answered `Unowned` every 30 s on Eric's desktop agent while the tick
                   // above had just found the owner (CIRISServer#783).
    let node_key = bound_node_key(st).await?;
    crate::owner_signer_capsule::for_owned_node(&st.engine, &node_key)
        .await
        .map_err(|e| {
            format!(
                "the self room is keyed to the person who owns these devices, and this node \
                 cannot wield that identity: {e:?}"
            )
        })
}

/// **Join from a creator's Welcome, if one has arrived.**
///
/// `Ok(Some(members))` — we are in the room. `Ok(None)` — nothing to join yet,
/// so the caller publishes (or re-publishes) a KeyPackage.
///
/// The material is TAKEN before the join and is NOT restored on failure — it
/// cannot be: `CohortGroup::join` consumes it and `CohortKeyMaterial` is not
/// `Clone`. That is the right shape anyway. A Welcome is sealed to one
/// KeyPackage, so material that failed to consume one is spent; clearing
/// `pending` makes the next tick MINT AND REPUBLISH a fresh KeyPackage, which
/// is a recovery, where hoarding the dead material would retry the same
/// failure forever.
///
/// The claim stored is the CREATOR's, not a fresh one — we are adopting their
/// room, so their claim is the one that must win any later contest. Dating it
/// `now()` here would make this node's copy of the room look younger than the
/// room itself and invite it to abandon what it just joined.
async fn join_if_welcomed(
    st: &SelfRoomState,
    room: &ScopeRoom,
    roster: &[String],
    own: &str,
    rival: Option<&CommitClaim>,
) -> Result<Option<usize>, String> {
    todo!("0.6 rev1: join_if_welcomed used a substrate API that is gone ([E0599] no method named content_group_id found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom)")
}

async fn publish_key_package(
    st: &SelfRoomState,
    room: &ScopeRoom,
    node_key: &str,
) -> Result<(), String> {
    todo!("0.6 rev1: publish_key_package used a substrate API that is gone ([E0423] expected function, found module mint_cohort_key_material)")
}

async fn create_room(
    st: &SelfRoomState,
    room: &ScopeRoom,
    owner: &str,
    node_key: &str,
) -> Result<usize, String> {
    todo!("0.6 rev1: create_room used a substrate API that is gone ([E0599] no associated function or constant named new found for struct mls::CommitClaim in the current scope: associated function or constant)")
}

/// Undo an add whose rows could not be placed, so the next tick retries.
///
/// The tree is mutated by `add_member` BEFORE the Welcome exists to place, so
/// a failure after it leaves a member `decide` counts as present and therefore
/// never re-adds. Removing restores `in the tree ⇒ was welcomed`.
///
/// A failed rollback is WARNed, not returned: the caller is already returning
/// the placement error, and replacing it with the rollback's would name the
/// second problem and hide the first. This is the one state the drive cannot
/// repair by itself — the tree holds a member that was never welcomed — so it
/// says so in those words.
async fn rollback_add(group: &Arc<CohortGroup>, node: &str, cause: &str) {
    todo!("0.6 rev1: rollback_add used a substrate API that is gone ([E0599] no method named remove_member found for reference &Arc<mls::CohortGroup> in the current scope: method not found in &Arc<mls::CohortG)")
}

/// A device's KeyPackage is missing from `room`: say WHY when this node does
/// hold KeyPackage rows from that device. "Not arrived yet" is the ordinary
/// wait and stays quiet; "arrived and not matched" is the self-files ladder's
/// `Added(0)` — rows in the database, a lookup that cannot see them — and it
/// used to be silent for the whole ladder. Names each row's tier, scope and
/// room target, which are the three things the lookup filters on.
async fn note_unmatched_key_packages(
    dir: &dyn crate::gone::persist::federation::FederationDirectory,
    node: &str,
    room: &str,
) {
    todo!("0.6 rev1: note_unmatched_key_packages used a substrate API that is gone ([E0308] mismatched types: expected &str, found ())")
}

async fn add_members(
    st: &SelfRoomState,
    room: &ScopeRoom,
    owner: &str,
    nodes: &[String],
) -> Result<usize, String> {
    todo!("0.6 rev1: add_members used a substrate API that is gone ([E0277] the size for values of type [u8] cannot be known at compilation time: doesn't have a size known at compile-time)")
}

async fn remove_members(
    st: &SelfRoomState,
    room: &ScopeRoom,
    owner: &str,
    nodes: &[String],
) -> Result<usize, String> {
    todo!("0.6 rev1: remove_members used a substrate API that is gone ([E0599] no method named remove_member found for struct Arc<mls::CohortGroup> in the current scope: method not found in Arc<mls::CohortGroup>)")
}

async fn cross(
    st: &SelfRoomState,
    room: &ScopeRoom,
    row: crate::gone::persist::federation::types::Attestation,
    capsule: &crate::owner_signer_capsule::OwnerSignerCapsule,
) -> Result<(), String> {
    todo!("0.6 rev1: cross used a substrate API that is gone ([E0560] struct attestation_bind::Signers has no field named node: attestation_bind::Signers does not have this field)")
}

/// Put the room's derived addresses where the byte path can find them —
/// install the first time, advance when the epoch moved, refresh when the
/// roster resolved late at the same epoch (CIRISEdge#648).
async fn install_or_advance(
    st: &SelfRoomState,
    room: &ScopeRoom,
    owner: &str,
    group: &CohortGroup,
) {
    todo!("0.6 rev1: install_or_advance used a substrate API that is gone ([E0277] ScopeRoom doesn't implement std::fmt::Display: unsatisfied trait bound)")
}
