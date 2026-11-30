//! **`ciris-server accord reactivate`** — the constitutional way back from a
//! HUMANITY_ACCORD halt (CC 4.2.1 §69 / CEG §9.2).
//!
//! A halted node pauses its agents and keeps serving (the disk latch, read by
//! [`crate::accord_halt::load_halt_latch`] at boot — rc7, CIRISConstitution#146).
//! The **only** thing that clears it is a verified **`accord:lifecycle:active`**
//! invocation carrying ≥M of the N family seats' cosignatures — *"not an operator
//! restart."* The quorum, not the operator, brings the node back. verify v6.11.0's
//! [`InvocationKind::LifecycleActive`] (its own wire- and scope-isolated canonical
//! domain) makes that proof wire-checkable; this runs OFFLINE (the server can't
//! serve while latched), reads the entrenched family roster straight from persist,
//! verifies the quorum, and removes the latch.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use ciris_keyring::{HardwareSigner, PqcSigner};
use crate::gone::persist::federation::cohort::Cohort;
use crate::gone::persist::prelude::Engine;
use crate::gone::verify::accord_genesis::{
    accord_roster_from_family, humanity_accord_genesis, HUMANITY_ACCORD_FAMILY_KEY_ID,
    IDENTITY_TYPE_ACCORD_HOLDER,
};
use crate::gone::verify::humanity_accord::{Invocation, InvocationKind};
use crate::gone::verify::threshold::{
    verify_threshold_signatures, QuorumPolicy, ThresholdMember, ThresholdSignature,
};

use crate::accord_halt::halt_latch_path;
use crate::compose::{federation_pqc_signer, federation_signer};
use crate::config::ServerConfig;

/// The reactivation proof an operator presents to `accord reactivate` — a 2/3 (M-of-N)
/// `accord:lifecycle:active` invocation collected from the family seats (each holder
/// signs on their own device, exactly as for a halt).
#[derive(Debug, serde::Deserialize)]
pub struct ReactivationProof {
    /// The `lifecycle:active` invocation (its canonical bytes use the distinct
    /// `LIFECYCLE_DOMAIN_PREFIX`, so a halt signature can never be replayed here).
    pub invocation: Invocation,
    /// ≥M family-seat cosignatures over the invocation's canonical bytes.
    pub signatures: Vec<ThresholdSignature>,
}

/// Verify a 2/3 (M-of-N) `lifecycle:active` proof against the entrenched family and,
/// on success, clear the halt latch so the node may boot again.
pub async fn reactivate_accord(cfg: &ServerConfig, proof: ReactivationProof) -> Result<()> {
    todo!("0.6 rev1: reactivate_accord used a substrate API that is gone ([E0308] mismatched types: expected &str, found ())")
}

