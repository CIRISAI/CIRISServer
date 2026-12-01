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















