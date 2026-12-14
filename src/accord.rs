//! **HUMANITY_ACCORD server surface** (CIRISServer#41, CC 4.2 / §9.2) — the
//! safe-mesh kill-switch + the accord-holder registry. This is the server-side
//! half that is buildable TODAY on verify v6.6.x's accord verification surface
//! (`humanity_accord::{Invocation, verify_invocation, InvocationDedup}` +
//! `threshold`) and persist v9.4.0's `accord_holder` `federation_keys` rows
//! (`list_keys_by_identity_type`, CIRISPersist#105):
//!
//!   1. `POST /v1/accord/holder` (OWNER-GATED) — admit a holder's **self-signed**
//!      `accord_holder` `SignedKeyRecord` through the canonical
//!      [`Engine::register_federation_key`] gate. Holders self-provision their OWN
//!      keys at genesis (no human provisions another's — runbook §3/§6); the node
//!      owner registers the genesis-established holder records here.
//!   2. `GET /v1/accord-holders` — the **cold-start recognition** roster (runbook
//!      §10.2): a fresh consumer reads the accord-holder pubkeys with NO TOFU, so
//!      it can verify a 2-of-3 invocation against pinned keys.
//!   3. `POST /v1/accord/verify-invocation` — the **authoritative server-side
//!      2-of-3** verification of a HUMANITY_ACCORD invocation (the operational
//!      kill-switch, CC 4.2.1 / §9.2.1): [`verify_invocation`] over the registered
//!      holder set + an [`InvocationDedup`] anti-replay window. The verify CLI's
//!      local quorum is advisory; THIS is canonical (against `federation_keys`).
//!
//! ## The accord IS a persist family (generic family ops + accord specialization)
//!
//! The HUMANITY_ACCORD kill-switch roster is the LIVE membership of a first-class
//! persist *family* (`federation_families`, `consensus_protocol: quorum:2/3`,
//! entrenched), read through the GENERIC [`crate::family`] layer
//! (`active_family_members`). The accord is the specialization on top — it adds the
//! founder-signed genesis, the custody gate, the 2/3 invocation verify, and the
//! disk halt. The **authoritative kill-switch roster is [`accord_roster`] =
//! `family::active_threshold_roster("humanity-accord")`** — the family SEATS, NOT
//! "every `accord_holder` row": a vaulted cold-spare is a registered identity but
//! NOT a member, so it can never be a seat (closing the one-human-two-keys
//! self-quorum hole). A spare is swapped into a seat only via a family member
//! SWAP (revoke primary + add spare — [`crate::family::swap_member`]), preserving
//! exactly N distinct-human seats.
//!
//! ## Genesis ceremony + invocation concurrence (v0.5.17, verify v6.7.1)
//!
//! - `POST /v1/accord/genesis/envelope` → `assemble` (`accord_genesis`, 2-of-3
//!   distinct-founder quorum, fail-closed) → on success the node (1) records the
//!   2/3-founder-signed genesis as a node-authored `accord_family_genesis` CEG
//!   attestation (the signed AUTHORIZATION proof) AND (2) CONFIRMS the entrenched
//!   `federation_families` row. persist v13.3.0 (CIRISPersist#386) SEEDS that keyless
//!   2/3 row at boot on every node and V097 drops the old `family_key_id` FK, so
//!   assemble is IDEMPOTENT — no ceremonial anchor key, and it never re-inserts (an
//!   insert-or-replace would let an owner overwrite the baked constitutional family).
//!   `GET /v1/accord/family` reads the entrenched row + its live roster.
//! - `POST /v1/accord/invocation` (open) / `…/concur` (advance) + `GET
//!   /v1/accord/invocations` — the multi-party path that accumulates holder
//!   cosignatures toward the 2-of-3 (advisory status; `verify-invocation` is
//!   authoritative against `federation_keys`).
//!
//! ## Custody gate (v0.5.19 — the safe-mesh FLOOR pin)
//!
//! `POST /v1/accord/holder` accepts an optional `custody_attestation` (the
//! holder's `portable_2fa` YubiKey PIV `9c → f9 → …intermediates… → Yubico
//! Attestation Root 1` chain). When present it is verified via
//! [`verify_accord_custody_attestation`] against the PINNED durable root
//! ([`YUBICO_ATTESTATION_ROOT_1_DER`]) + the FIPS-certified + touch-always floor +
//! the attested-key==holder bind — BEFORE the key is admitted. CIRISVerify#91 +
//! #62 are both resolved + validated on a real YubiKey 5 FIPS (fw 5.7.4); the real
//! `ciris_keyring::pkcs11` cryptoki backend is live (no longer stubbed).
//! ## Operational halt — the ENFORCEABLE kill-switch (CC 4.2.1 / 4.2.3 / §9.2.1)
//!
//! `POST /v1/accord/message` is the inbound accord-message sink (a peer or a
//! holder app delivers a signed invocation object here). The node:
//!
//!   1. replicates any authentic accord-holder-signed message onward to all known
//!      peers (concurrence-seeking gossip; loop-stopped by a seen-set);
//!   2. for a verified 2-of-3 `CONSTITUTIONAL` quorum — the global halt —
//!      replicates to all peers FIRST, then latches the disk halt
//!      ([`crate::accord_halt`]) and terminates (fail-secure, full halt). The
//!      latch gates every future startup until it is manually removed ("not a
//!      recoverable pause"). `create`/`concur` share this path, so a concurring
//!      cosignature that reaches 2-of-3 halts too.
//!   3. `notify` / `drill` messages flow through the SAME replicate-and-surface
//!      path but NEVER halt (a drill is the EAS-style test of the delivery path).
//!
//! ## What is NOT here yet (and why the mesh still waits)
//!
//! The remaining floor work is the **foolproof holder-provisioning UI** (drive
//! [`crate::accord_custody::provision_portable_holder`] from a guided desktop flow
//! — the holder selects the ML-DSA USB path on an already-FIPS-approved key) + the
//! **operational genesis ceremony RUN** (mint the canonical holders on real
//! YubiKeys, register them with their custody attestations, assemble the family).
//! The canonical mesh grows by baking accord-scrubbed canonical records (the seed
//! op) — each carrying its trust (the `canonical` role) AND its reachability (the
//! signed envelope transport hint, CIRISPersist#381) — which MUST NOT happen before
//! the kill-switch is enforceable AND the accord keys are under genuine 2-factor
//! distributed-human custody (now gate-enforced).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::gone::persist::federation::cohort::Cohort;
use crate::gone::persist::federation::types::{
    identity_type, Family, FamilyMember, SignedFamily, SignedKeyRecord,
};
use crate::gone::persist::federation::EmitAttestationInput;
use crate::gone::persist::prelude::Engine;
use crate::gone::verify::accord_custody_attestation::{
    custody_attestation_to_platform_attestation, verify_accord_custody_attestation,
};
use crate::gone::verify::accord_genesis::{
    accord_invocation_status, accord_roster_from_family, assemble_accord_family_genesis,
    build_accord_family_envelope, build_accord_invocation_object, humanity_accord_genesis,
    parse_accord_invocation, strict_majority, ACCORD_CONSENSUS_PROTOCOL,
    ACCORD_FAMILY_GENESIS_KIND, HUMANITY_ACCORD_FAMILY_KEY_ID,
};
use crate::gone::verify::ceg_outbox::SignedCegObject;
use crate::gone::verify::humanity_accord::{Invocation, InvocationDedup, InvocationKind};
use crate::gone::verify::threshold::{
    verify_threshold_signatures, QuorumPolicy, ThresholdMember, ThresholdSignature,
};

use crate::accord_halt::{
    confirm_halt, latch_halt, read_halt_latch, release_halt, HaltConfirmation, HaltRecord,
    HaltStanding,
};
use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::resolve_bearer;





/// The PINNED durable accord-custody trust anchor — **Yubico Attestation Root 1**
/// (`developers.yubico.com/PKI/yubico-ca-1.pem`, CN="Yubico Attestation Root 1",
/// DER). The safe-mesh floor pins THIS durable root, NOT the rotating "Yubico PIV
/// Attestation B 1" intermediate; the f9 device cert + the two PIV intermediates
/// ride in the holder's custody-attestation chain
/// (`yubikey_attestation_chain_hex`), which `verify_accord_custody_attestation`
/// walks (variable length) up to this anchor. Validated against a real YubiKey 5
/// FIPS (fw 5.7.4) by the verify team. See the `accord-custody-gate-pinning` note.
/// `pub(crate)`: the CC 4.2.2.1 hardware-class gate
/// ([`crate::hardware_attestation`]) verifies every `ExternalSecureElement`
/// claim against this SAME anchor — one pinned trust root for the node, not two.
pub(crate) const YUBICO_ATTESTATION_ROOT_1_DER: &[u8] =
    include_bytes!("accord_pki/yubico_attestation_root_1.der");
/// The node-boot wiring the operational halt needs: WHERE to latch the disk halt,
/// WHO the known peers are to replicate to, and (in prod) that a verified halt
/// terminates the process. Built from [`crate::config::ServerConfig`] in
/// `compose.rs`; [`AccordHalt::disabled`] is the inert default used by unit tests
/// that don't exercise the halt path.
#[derive(Clone)]
pub struct AccordHalt {
    /// The node `home` the [`crate::accord_halt::HALT_LATCH_FILE`] is written
    /// under. `None` disables the disk latch (test / no-home contexts).
    pub home: Option<PathBuf>,
    /// Known-peer base URLs (e.g. `http://10.0.0.2:4243`) the node replicates
    /// authentic accord messages to — and, for a global halt, replicates to FIRST
    /// (before latching). From `bootstrap_peers`; may be empty (0.5 canonical mesh).
    pub peers: Vec<String>,
    /// This node's federation `key_id` (`cfg.key_id`, the FSD-003 fingerprinted
    /// form) — stamped into the latch's **release binding** (CIRISServer#347) so a
    /// release token is valid against this node and no other. `None` disables the
    /// offline release path for this node (the latch carries no binding, and
    /// [`crate::accord_release`] fails closed on it).
    pub node_id: Option<String>,
}

impl AccordHalt {
    /// The inert default — no disk latch, no peers, no process exit.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            home: None,
            peers: Vec::new(),
            node_id: None,
        }
    }
}














// ─── POST /v1/accord/holder (OWNER-GATED) ─────────────────────────────────────



// ─── GET /v1/accord-holders (cold-start recognition) ──────────────────────────



// ─── POST /v1/accord/verify-invocation (the kill-switch, server-canonical 2/3) ─



// ─── Genesis ceremony (CC 4.2 / §9 — build envelope → assemble 2/3 → entrench) ─






// ─── Invocation concurrence (the multi-party path to the 2/3 kill-switch) ──────



/// Produce a holder [`ThresholdSignature`] over an invocation's §9.2.1 canonical
/// bytes by opening the holder's YubiKey (slot-9c Ed25519) + the USB-wrapped
/// ML-DSA-65 as a `HardwareRootedIdentity` and calling its bound signer. The
/// `member_id` is the identity's federation `key_id` (see [`co_sign_accord_family`]
/// for the same derivation). `pkcs11`-gated.
/// TEST ANCHOR ONLY — sign an invocation as a software holder derived from a
/// 32-byte seed, exactly as persist's `Identity::from_seeds` derives the
/// final-genesis dry-run holders (Ed25519 from the seed, ML-DSA-65 from
/// `test_anchor_mldsa_seed(seed)`), so the signature verifies against the
/// roster that ceremony seated. Fenced twice: the feature AND
/// `CIRIS_TESTING_MODE=true`, like `/v1/accord/final-genesis/sign`.
#[cfg(feature = "test-anchor")]
async fn test_holder_sign_invocation(
    holder_key_id: Option<&str>,
    seed_b64: &str,
    invocation: &Invocation,
) -> Result<ThresholdSignature, Response> {
    // 0.6 rev 12: the software test-anchor holder derived its ML-DSA-65 seed
    // with persist's `genesis::test_anchor_mldsa_seed`, and signed
    // `Invocation::canonical_bytes`; persist 62 deleted both. Refused by name.
    let _ = (holder_key_id, seed_b64, invocation);
    Err(crate::auth::refusal::refuse(
        StatusCode::NOT_IMPLEMENTED,
        "accord.test_holder_not_in_06",
        "The software test-anchor holder's substrate (test_anchor_mldsa_seed) is gone in 0.6.",
    ))
}


#[cfg(not(feature = "pkcs11"))]
async fn hardware_sign_invocation(
    _holder_key_id: &str,
    _usb_path: &str,
    _pkcs11: &crate::accord_provision::ProvisionPkcs11,
    _invocation: &Invocation,
) -> Result<ThresholdSignature, Response> {
    Err(err(
        StatusCode::NOT_IMPLEMENTED,
        "hardware-signing an accord invocation needs the `pkcs11` feature (the holder's YubiKey + \
         USB-wrapped ML-DSA signer). Supply a pre-produced `signature`, or rebuild with \
         `--features pkcs11` on a host with the token attached.",
    ))
}








// ─── Announce (single-holder notify) + halt-status + surfaced events ──────────









// ─── Accord message handling (replicate → maybe-halt) — CC 4.2.1 / §9.2.1 ─────





// ─── Family membership change: supersede / reconstitute (CC 4.2 §9 / runbook §10) ─
//
// The recovery + governance write path, authorized by the CURRENT 2/3 roster. ONE
// primitive covers replace-a-seat (same N), recover-from-spare, expand/shrink N, and
// the threshold change those force (3→5 ⇒ quorum:2/3→3/5). The flow mirrors genesis
// (envelope → quorum-signed → apply), but the authority is the CURRENT roster, and
// persist (CIRISPersist#249 G3/G3.5, composing verify v6.9.0 `verify_membership_change`)
// enforces ≥M valid prior-roster hybrid cosignatures + the `supersedes` anti-replay
// binding + one-seat key-distinctness IN THE SUBSTRATE before applying as a new version.







// ─── Trust Root — canonical-server ops (accord-authorized) ───────────────────
//
// A1/B1/C1 manage the canonical mesh from the Trust Root card. The quorum for
// EVERY canonical op is resolved in ONE place ([`canonical_op_quorum_m`]) from the
// LIVE roster + the op class — never hard-coded. So as the founder set grows the
// same ops scale: structural ops already read the family's entrenched `quorum:M/N`
// (via [`family_quorum_m`]); operational ops are a single-holder bootstrap
// today, and moving them to m-of-n is a one-line change in that one function.







/// The accord router — merge onto the read-API listener. [`router`] uses the inert
/// [`AccordHalt::disabled`] (no disk latch / peers / exit); `compose.rs` wires the
/// live halt config via [`router_with_halt`].
pub fn router(engine: Arc<Engine>) -> Router {
    router_with_halt(engine, AccordHalt::disabled())
}

/// The accord router with an explicit [`AccordHalt`] (the prod entry — disk latch
/// under `home`, replication to `peers`, process-exit on a verified halt).
pub fn router_with_halt(engine: Arc<Engine>, halt: AccordHalt) -> Router {
    // 0.6 (persist 62.0.3): the halt READ (#924: the halt in force and the
    // disk latch, in 0.5's shape) and the accord row door (POST
    // /v1/accord/rows: invocations and lifecycle rows, routed by persist's
    // `halt::put_accord_row`). Rows from peers reach the same doors through
    // persist's replicated door. The live node (a home) also checkpoints the
    // fuse. 0.5's message and release routes stay unported.
    if halt.home.is_some() {
        crate::accord_halt_status::spawn_fuse_checkpoint(Arc::clone(&engine), std::time::Duration::from_secs(60));
    }
    tracing::info!("0.6: accord halt-status and the accord row door mounted");
    crate::accord_halt_status::router(engine, halt.home)
}

