//! Portable mesh genesis (`FSD/MESH_GENESIS.md`) — produce + attach a
//! self-verifying bundle carrying **the trust root and ≥1 `infra:serve` node**.
//!
//! # Why this exists
//!
//! A trust root alone is inert: it can vouch, but nothing can serve or receive.
//! The genesis object therefore guarantees a **minimum viable mesh** — a root you
//! can trust *and* a node that can actually serve you. That invariant is enforced
//! at PRODUCE time: [`produce_genesis`] refuses to emit a bundle whose serve set is
//! empty, so the CIRISPersist#480 failure (a baked seed shipping `roles: []`, which
//! darks the whole trace plane) cannot be reproduced as a portable artifact. Today
//! [`produce_genesis_from_baked`] REFUSES for exactly that reason — the refusal is
//! the invariant working, not a bug.
//!
//! # Self-verifying
//!
//! [`verify_bundle`] checks the bundle against ITSELF, offline: every serve node's
//! scrub roots to a holder carried in the same bundle, and every serve node carries
//! an `infra:serve` role. A tampered or hand-assembled genesis fails these checks —
//! the object is trustworthy because it proves its own rooting, not because of where
//! it came from. Safe to move over any channel (file, QR, USB).
//!
//! The cryptographic anchor is the **holder records** (signed) plus each serve
//! node's scrub to them; `family_key_id` is a grouping identifier, not authority.
//!
//! # What it is NOT
//!
//! Public records + attestations only — **never a seed or secret byte**. Attaching
//! seeds the RECORDS; it deliberately does not write the user's
//! `delegates_to(user → root)` trust edge, which is the user's own signed,
//! deletable, nuclear-revocable act (`FSD/TRUST_ROOT_CAPABILITY_GATE.md` §1). The
//! operator *chooses* a trust root; a bundle never assigns one.

use crate::attestation_reads::AllAttestations as _;
use crate::gone::persist::federation::envelope::paths;
use crate::gone::persist::federation::trust_root::{
    pre_rotation_commitment, ACCORD_HEARTBEAT_DIMENSION, CHARTER_PRE_ROTATION_FIELD,
    INFRA_ATTEST_SCOPE, INFRA_SERVE_SCOPE,
};
use crate::gone::persist::federation::types::delegation_scope::INFRA_SERVE;
use crate::gone::persist::federation::types::{attestation_type, Attestation, SignedAttestation};
use crate::gone::persist::federation::{FederationDirectory, SignedKeyRecord};
use serde::Serialize;
use sha2::Digest as _;

/// Wire version of the genesis bundle. Bump on any breaking shape change.
///
/// **v2** (the seed ceremony) adds the *delegation plane*: a v1 bundle carried
/// only key records, so attaching it produced keys with **no authority** — no
/// charter meant `trust_root_valid` stayed false and the capability gate stayed
/// shut. v2 carries the charter + grants that make the root an actual root, and
/// the m-of-n holder authorizations that prove a quorum minted it.
pub const GENESIS_VERSION: u32 = 2;

// ── ONE bundle type, ONE digest. ────────────────────────────────────────────
//
// persist v23.0.0 owns `GenesisBundle`, `GenesisAuthorization` and
// `authorization_digest` — its doc credits "producer's construction (CIRISServer
// mesh_genesis)", i.e. it adopted the shape we produced. We re-export rather than
// redeclare.
//
// This is not tidiness. A duplicated bundle type is two field lists that must
// agree, and a duplicated `authorization_digest` is worse: the m-of-n holder
// signatures are taken OVER that digest, so two implementations drifting by a
// byte silently invalidates a ceremony's quorum. That is the same
// two-things-that-must-agree class as CIRISPersist#541 (preserve set vs verified
// set) and #547 (advertised hash vs indexed hash), and the cure is the same —
// have one.
pub use crate::gone::persist::federation::genesis::bundle::authorization_digest;
pub use crate::gone::persist::federation::genesis::{GenesisAuthorization, GenesisBundle};

#[derive(Debug)]
pub enum GenesisError {
    /// The invariant: a genesis without a serve node is a dark mesh.
    NoServeNode,
    /// A serve node does not carry `infra:serve` (it cannot receive traces).
    ServeNodeUnblessed(String),
    /// A serve node's scrub does not root to any holder carried in this bundle.
    ServeNodeUnrooted(String),
    NoHolders,
    Directory(String),
    /// No self-referential charter — the bundle is keys without authority.
    NoCharter,
    /// The charter is malformed (wrong shape, scope below the root minimum, or a
    /// missing/ill-formed pre-rotation commitment).
    CharterInvalid(String),
    /// A serve node has no `infra:serve` grant from the charter root.
    ServeNodeUngranted(String),
    /// Fewer holder authorizations than the family's entrenched M.
    QuorumNotMet {
        have: usize,
        needed: usize,
    },
    /// An authorization is not from a holder the bundle carries, is a duplicate,
    /// or its signature does not verify over the bundle digest.
    AuthorizationInvalid(String),
}

impl std::fmt::Display for GenesisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCharter => write!(
                f,
                "genesis carries no trust-root charter: attaching it would seed keys \
                 with no authority (trust_root_valid stays false and the capability \
                 gate stays shut)"
            ),
            Self::CharterInvalid(d) => write!(f, "trust-root charter invalid: {d}"),
            Self::ServeNodeUngranted(k) => write!(
                f,
                "serve node {k} carries no infra:serve grant from the charter root — \
                 the capability would not root to the trust root"
            ),
            Self::QuorumNotMet { have, needed } => write!(
                f,
                "genesis authorized by {have} holder(s), the family's entrenched \
                 quorum needs {needed}"
            ),
            Self::AuthorizationInvalid(d) => write!(f, "holder authorization invalid: {d}"),
            Self::NoServeNode => write!(
                f,
                "genesis has no infra:serve-blessed serve node — attaching it would \
                 produce a DARK mesh (nothing could receive traces). Bless a canonical \
                 with infra:serve first (CIRISPersist#480)"
            ),
            Self::ServeNodeUnblessed(k) => {
                write!(f, "serve node {k} does not carry the infra:serve role")
            }
            Self::ServeNodeUnrooted(k) => write!(
                f,
                "serve node {k} scrub does not root to any accord holder in this bundle \
                 (not self-verifying)"
            ),
            Self::NoHolders => write!(f, "genesis carries no accord holders (no anchor)"),
            Self::Directory(e) => write!(f, "directory: {e}"),
        }
    }
}

impl std::error::Error for GenesisError {}

/// Does this record carry `infra:serve`? Checks the **attested** surface first.
///
/// Verify materializes `ScrubTarget.roles` (materialized into `capability_roles`) into the scrub-signed
/// `registration_envelope` (v10.5.0 — "attested by this scrub"), so THAT is where an
/// accord-conferred capability actually lives. persist does not yet lift those into
/// the top-level `KeyRecord.capability_roles` that `claims_role` reads (**CIRISPersist#486**),
/// which is why a bundle holder must read the envelope directly rather than trusting
/// `roles` — the top-level field is empty by design from the producer.
///
/// The `identity_type` set and top-level `roles` are also honored, so this stays
/// correct once #486 lands and for records that express the claim either way.
pub fn carries_infra_serve(rec: &SignedKeyRecord) -> bool {
    use crate::gone::persist::federation::types::identity_type;
    let attested_in_envelope = rec
        .record
        .registration_envelope
        .get("roles")
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.iter().any(|r| r.as_str() == Some(INFRA_SERVE)));

    attested_in_envelope
        || identity_type::set_contains(&rec.record.identity_type, INFRA_SERVE)
        || rec.record.capability_roles.iter().any(|r| r == INFRA_SERVE)
}

/// Does this record carry ONE named scope on the co-scrub plane?
///
/// Generalization of [`carries_infra_serve`], reading the same three surfaces.
pub fn carries_scope(rec: &SignedKeyRecord, scope: &str) -> bool {
    use crate::gone::persist::federation::types::identity_type;
    rec.record
        .registration_envelope
        .get("roles")
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.iter().any(|r| r.as_str() == Some(scope)))
        || identity_type::set_contains(&rec.record.identity_type, scope)
        || rec.record.capability_roles.iter().any(|r| r == scope)
}

/// **Enumerate** the scopes a record confers — the counterpart to
/// [`carries_scope`], which only ANSWERS about one.
///
/// A client cannot render what a node can do by probing: a 404 cannot distinguish
/// *not implemented* from *not permitted for this caller* from *wrong path*, so it
/// hides features an operator merely lacks a role for (CIRISServer#499). Absence
/// has to be a positive statement, and that needs the list.
///
/// # Why it must read all three surfaces
///
/// [`carries_scope`] reads the scrub-signed `registration_envelope["roles"]`, the
/// `identity_type` set, AND `capability_roles`, because an accord-conferred
/// capability lives in the envelope while persist does not yet lift it into the
/// top-level field (CIRISPersist#486). An enumeration that read fewer surfaces
/// would return a list the gate disagrees with — reporting a capability as absent
/// while the server happily serves it, or the reverse. The agreement is pinned by
/// test rather than left to inspection.
///
/// # What counts as a scope
///
/// A NAMESPACED token (`infra:serve`, `registry:lookup`). The `identity_type` cell
/// is a set that also carries identity types — `canonical,node` — and those are
/// what a node IS, not what it may do. Reporting `node` as a capability would
/// invite a client to gate a feature on an identity.
///
/// This is the **conferred** half only. A locally-detected capability (free disk
/// enabling the lens store) is a different authority and must not be laundered
/// through the same list — conferring is the trust root's act, detecting is the
/// node's own.
///
/// Returned sorted and deduplicated so the wire form is stable across calls.
#[must_use]
pub fn conferred_scopes(rec: &SignedKeyRecord) -> Vec<String> {
    fn is_scope(t: &str) -> bool {
        t.contains(':') && !t.is_empty()
    }

    let mut out: Vec<String> = Vec::new();

    if let Some(a) = rec
        .record
        .registration_envelope
        .get("roles")
        .and_then(|v| v.as_array())
    {
        out.extend(
            a.iter()
                .filter_map(|r| r.as_str())
                .filter(|t| is_scope(t))
                .map(ToOwned::to_owned),
        );
    }
    out.extend(
        rec.record
            .identity_type
            .split(',')
            .map(str::trim)
            .filter(|t| is_scope(t))
            .map(ToOwned::to_owned),
    );
    out.extend(
        rec.record
            .capability_roles
            .iter()
            .filter(|t| is_scope(t))
            .cloned(),
    );

    out.sort();
    out.dedup();
    out
}

/// Does this record already confer EVERY scope a canonical needs?
///
/// The re-bless predicate. It must ask about the whole set, not one member:
/// through 0.5.141 the ceremony asked `carries_infra_serve`, so a record already
/// carrying `infra:serve` was treated as fully blessed and reused VERBATIM — and
/// because `roles` lives inside the scrub-SIGNED `registration_envelope`, the
/// three new scopes could never enter it. The delegation plane got all four
/// (it is minted fresh each ceremony) while the co-scrub plane silently kept
/// one. Exactly the axis split [`SERVE_NODE_SCOPES`] exists to prevent, caught
/// on the genesis_3 candidate by the both-planes gate.
pub fn carries_all_serve_scopes(rec: &SignedKeyRecord) -> bool {
    SERVE_NODE_SCOPES.iter().all(|s| carries_scope(rec, s))
}

// ─────────────────────────────────────────────────────────────────────────────
// The delegation plane: charter, grants, and the m-of-n authorization digest.
// ─────────────────────────────────────────────────────────────────────────────

/// Attestation id of the charter within a bundle (stable, content-independent —
/// the bundle carries exactly one).
pub const CHARTER_ATTESTATION_ID: &str = "genesis-charter";
/// Prefix for the per-serve-node capability grant ids.
///
/// Named `genesis-grant` and **not** `genesis-grant-serve`: the grant confers
/// [`SERVE_NODE_SCOPES`], which is more than `serve`. An id that names one of
/// the scopes it carries is the "one name, two things" trap — a reader greps
/// `-serve` and concludes serve is all it grants.
pub const GRANT_ATTESTATION_ID_PREFIX: &str = "genesis-grant";

/// The liveness row's attestation id — the FIFTH conjunct of `trust_root_valid`.
pub const LIFECYCLE_ATTESTATION_ID: &str = "genesis-lifecycle";

/// The scopes a genesis charter confers on the root. The accord's charter is its
/// domain ceiling: because delegation is attenuation-bound, nothing downstream can
/// ever hold more than this. `serve` + `attest` are the RC3 validity minimum
/// (CIRISPersist#488 — a root that cannot both serve and vouch is inert); `store`
/// and `transport` are what a mesh needs to carry data at all.
///
/// Deliberately ABSENT: `infra:network_presence` and the `hold_*_membership`
/// scopes. Those are owner-granted, never root-granted — a root that could confer
/// presence would make un-trust unsurvivable (revoking the root would unplug the
/// device from the network it needs to reach a replacement).
pub const CHARTER_SCOPES: &[&str] = &[
    INFRA_ATTEST_SCOPE,
    INFRA_SERVE_SCOPE,
    INFRA_STORE_SCOPE,
    INFRA_TRANSPORT_SCOPE,
];

/// `infra:store` — persist / store data as infrastructure.
pub const INFRA_STORE_SCOPE: &str = crate::gone::persist::federation::types::delegation_scope::INFRA_STORE;
/// `infra:transport` — relay / transport traffic as infrastructure.
pub const INFRA_TRANSPORT_SCOPE: &str =
    crate::gone::persist::federation::types::delegation_scope::INFRA_TRANSPORT;

/// The scopes a genesis grant confers on a **canonical serve node** — the
/// accord's own infrastructure, so it gets the full infra charter set.
///
/// Each is a DIFFERENT authority, and a canonical exercises all four at 1.0
/// (registry + node folded in):
///
/// | scope | what it authorizes |
/// |---|---|
/// | `infra:serve` | answer requests — trace ingest, the API, handing out manifests and cards. Edge's trace gate (`SERVE_CAPABILITY`) keys on exactly this. |
/// | `infra:attest` | **vouch.** The registry does not merely hand you a manifest, it attests the manifest is authentic. Serving bytes and standing behind them are separate authorities. |
/// | `infra:store` | hold bulk content on behalf of the mesh (Wikipedia and friends) — custody of data that is not the node's own attestations. |
/// | `infra:transport` | relay OTHER nodes' traffic. Load-bearing for a canonical specifically: it carries the `transport_hints` every new node dials, so it relays for peers that cannot reach each other directly. |
///
/// Equal to [`CHARTER_SCOPES`] today, and deliberately written as its own
/// constant rather than aliased: the charter is the accord's *ceiling* and this
/// is what one node is *granted*. They coincide for a canonical (accord-operated
/// infrastructure) and must not for a personal node, which gets `infra:serve`
/// alone. Fusing them would make "what may a root grant" and "what does this
/// node get" one name answering two questions.
///
/// Deliberately ABSENT, same reason as the charter: `infra:network_presence` and
/// the `hold_*_membership` scopes are owner-granted, never root-granted.
///
/// **Both conferral planes must carry this set.** The delegation plane reads the
/// grant's `scope` ([`grant_envelope`]); the co-scrub plane reads the key
/// record's `registration_envelope.roles` (`ScrubTarget.roles`, set in
/// `accord_provision`). Through 0.5.141 both carried `[infra:serve]` alone, so
/// `capability_roots_to_trusted_root(.., "infra:attest")` returned `None` and
/// `has_accord_conferred_role(.., "infra:attest")` returned `false` on the real
/// baked root — invisible because every test asked only for `infra:serve`.
pub const SERVE_NODE_SCOPES: &[&str] = &[
    INFRA_SERVE_SCOPE,
    INFRA_ATTEST_SCOPE,
    INFRA_STORE_SCOPE,
    INFRA_TRANSPORT_SCOPE,
];

/// concession). Rendered on the card for exactly that comparison.
pub fn fingerprint(bundle: &GenesisBundle) -> Result<String, GenesisError> {
    Err(GenesisError::Directory("mesh_genesis.fingerprint_awaits_persist: the 0.5 bundle digest (authorization_digest) is not in persist 62; the v62 lineage is read with edition2::genesis".into()))
}

/// Build the charter envelope for `root_key_id`, pre-committing to `successors`.
///
/// The successor set is the m-of-n recovery path: if the charter key is
/// compromised, only a key named here can rotate the charter, and persist binds
/// the successor set's hash to this commitment. Callers pass the OTHER seated
/// holders — never a hard-coded pair.
///
/// persist v53 (CC 3.2 T3, rc7): the commitment binds each successor's KEY
/// MATERIAL (`{key_id, both pubkeys}`), not its id, so callers pass the
/// successors' records.
pub fn charter_envelope(
    successors: &[crate::gone::persist::federation::trust_root::CommittedKey],
) -> Result<serde_json::Value, GenesisError> {
    let commitment = pre_rotation_commitment(successors)
        .map_err(|e| GenesisError::CharterInvalid(format!("pre-rotation commitment: {e}")))?;
    let ids: Vec<&str> = successors.iter().map(|k| k.key_id.as_str()).collect();
    Ok(serde_json::json!({
        (paths::DIMENSION): crate::gone::persist::federation::trust_root::TRUST_CHARTER_DIMENSION,
        (paths::REFERENCES_ATTESTATION_ID): CHARTER_ATTESTATION_ID,
        "scope": CHARTER_SCOPES,
        CHARTER_PRE_ROTATION_FIELD: commitment,
        "successor_key_ids": ids,
        // No witness directory (FSD/FINAL_GENESIS.md, ruling A-2): witnessed
        // mode is off. 0, never 1 (persist refuses a quorum of one).
        "witness_quorum": 0,
        "attach_window_secs": 604_800,
    }))
}

/// Build the capability grant envelope for one serve node — the DELEGATION
/// plane (edge trace-gate leg B: the capability that must root to a trusted
/// root).
///
/// Confers [`SERVE_NODE_SCOPES`], not `infra:serve` alone. The co-scrub plane
/// must confer the SAME set via `ScrubTarget.roles`; a node that resolves a
/// scope on one plane and not the other is the axis split this project keeps
/// paying for.
pub fn grant_envelope(serve_key_id: &str) -> serde_json::Value {
    serde_json::json!({
        (paths::DIMENSION): crate::gone::persist::federation::trust_root::TRUST_CONFERS_DIMENSION,
        (paths::REFERENCES_ATTESTATION_ID): format!("{GRANT_ATTESTATION_ID_PREFIX}:{serve_key_id}"),
        "scope": SERVE_NODE_SCOPES,
    })
}

/// Build the accord **heartbeat** envelope for the trust root.
///
/// The heartbeat is a LIVENESS SIGNAL, never a validity gate. `trust_root_valid`
/// is an AND over four things — `edge_exists`, `root_self_declares`,
/// `charter_has_recovery`, `!halt_latched` — and liveness is not among them.
/// persist reports it separately as a banded `drill_freshness`, so an old or
/// absent heartbeat degrades a displayed signal rather than invalidating a root.
/// That is what lets a seed be durable: valid until revoked, withdrawn or
/// superseded.
///
/// The row is a `scores` attestation ABOUT the root (`attested_key_id = root`)
/// carrying this dimension, and persist requires an `accord_holder` attester for
/// the `accord:*` namespace — so at genesis the root, itself a seated holder,
/// scores itself.
///
/// Mint it at ceremony time and re-mint it when a mesh wants a fresh drill
/// signal. Nothing breaks if you do not: consumers show the band as stale.
pub fn lifecycle_envelope() -> serde_json::Value {
    serde_json::json!({
        (paths::REFERENCES_ATTESTATION_ID): LIFECYCLE_ATTESTATION_ID,
        (paths::DIMENSION): ACCORD_HEARTBEAT_DIMENSION,
    })
}


/// The bundle's trust root — what a node writes its `trust:accepts` edge to.
///
/// v24.0.0 (CIRISPersist#557): this is the charter's **attested** subject, not
/// its attester. A family charter is `delegates_to(holder -> family)` carried in
/// the ABOUT set, so the root is the family id (`humanity-accord`) and the
/// signing holder is merely one seat of the roster that chartered it.
///
/// A solo 1-of-1 root remains legitimate and self-loops (`A1 -> A1`), so reading
/// `attested_key_id` is correct for BOTH arms — it is the attester only in the
/// degenerate case where they coincide.
pub fn charter_root_key_id(bundle: &GenesisBundle) -> Option<String> {
    charter_of(bundle).map(|c| c.attested_key_id.clone())
}

/// Does the bundle's charter carry its job label (`trust:charter:v1`)? Under
/// persist v53 (CC 3.2 T4a "bundle only") an unlabelled `delegates_to` is a
/// charter only inside the ONE pinned genesis bundle; a portable bundle whose
/// charter is unlabelled installs as no charter at all.
#[must_use]
pub fn bundle_charter_is_labelled(bundle: &GenesisBundle) -> bool {
    charter_of(bundle).is_some_and(|c| {
        c.attestation_envelope
            .get(paths::DIMENSION)
            .and_then(|v| v.as_str())
            == Some(crate::gone::persist::federation::trust_root::TRUST_CHARTER_DIMENSION)
    })
}




fn charter_of(bundle: &GenesisBundle) -> Option<&Attestation> {
    // 0.6 rev 17: the 0.5 bundle type carries no attestations in persist 62; no
    // charter is readable from it (the v62 charter is edition2::genesis's).
    let _ = bundle;
    None
}

/// Is this directory error "the row is already there", as opposed to a real
/// failure? Matched on the message because persist returns a stringly-typed
/// conflict here; a false negative degrades to the old fail-loud behaviour, which
/// is the safe direction.
fn is_already_exists(e: &impl std::fmt::Display) -> bool {
    let m = e.to_string();
    m.contains("already exists")
        || m.contains("conflicts with existing row")
        // sqlite / postgres surface a duplicate attestation_id this way
        || m.contains("UNIQUE constraint failed")
        || m.contains("duplicate key value")
}







/// What an attach actually did.
#[derive(Debug, Serialize)]
pub struct AttachReport {
    pub family_key_id: String,
    pub holders_seeded: usize,
    pub serve_nodes_seeded: usize,
    /// The charter + grants written — the delegation plane. Zero here would mean
    /// the attach seeded keys with no authority (the v1 defect).
    pub attestations_seeded: usize,
    /// The root the caller should now sign `delegates_to(user → root)` against —
    /// the key that CHARTERED itself, never the family grouping id.
    /// Attaching seeds the RECORDS; the trust edge is the user's own signed act.
    pub trust_root_key_id: String,
}

/// **Stage 1b** — write this node's `trust:accepts` edge to a bundle's trust root.
///
/// This is the node's OWN signed act, and the whole reason stage 1 is two steps.
/// It cannot ride in the bundle: the row's `attesting_key_id` is this node, whose
/// key does not exist when a seed is baked. Recognition can be shipped;
/// acceptance can only be signed.
///
/// It is **default trust, not consent** — the constitution already says a fresh
/// node trusts `ciris-canonical` — so boot performs it without asking. What makes
/// that safe is that it stays one deletable row:
///
/// > delete it → `trust_root_valid` false → the walk returns `None` → the serve
/// > gate withholds → agent capabilities gate off → manifests stop.
///
/// Every one of those is emergent. None is special-cased, and nothing may replace
/// this row with a universal rule, or un-trust stops being expressible.
///
/// Idempotent, and a no-op when this node IS the root (a self-loop charter already
/// says so, and `trust_root_valid` requires `root != user`).
///
/// Returns the accepted root's `key_id`, or `None` when there was nothing to
/// accept.
pub async fn accept_trust_root(
    engine: &crate::gone::persist::prelude::Engine,
    bundle: &GenesisBundle,
) -> Result<Option<String>, GenesisError> {
    use crate::gone::persist::federation::types::cohort_scope;
    use crate::gone::persist::federation::EmitAttestationInput;

    let Some(root) = charter_root_key_id(bundle) else {
        return Ok(None);
    };
    let node_key_id = engine
        .local_derived_key_id()
        .await
        .map_err(|e| GenesisError::Directory(format!("resolve node identity: {e}")))?;
    if node_key_id == root {
        return Ok(None);
    }
    if holds_labelled_acceptance(engine, &node_key_id, &root).await? {
        tracing::debug!(root, "trust root already accepted (labelled) — no-op");
        accept_trust_root_as_node_key(engine, &node_key_id, &root).await?;
        return Ok(Some(root));
    }

    // Trust the root for exactly what a root is for (infra:attest + infra:serve);
    // attenuation does the rest.
    let envelope = acceptance_envelope(engine, &node_key_id, &root).await?;
    let mut input = EmitAttestationInput::with_envelope(
        attestation_type::DELEGATES_TO,
        crate::attest::envelope_core(envelope)
            .map_err(|e| GenesisError::CharterInvalid(e.to_string()))?,
        // Federation-visible: the mesh must be able to verify this node's anchoring.
        cohort_scope::FEDERATION,
    );
    input.attested_key_id = Some(root.clone());
    if let Err(e) = engine.emit_attestation_self(input).await {
        let e = e.to_string();
        if is_head_not_yet_held(&e) {
            tracing::warn!(
                trust_root = %root,
                "trust root NOT YET ACCEPTED — this node does not hold the root's head yet; \
                 the acceptance is retried at the next boot or import"
            );
            return Ok(None);
        }
        return Err(GenesisError::Directory(format!("write trust:accepts: {e}")));
    }
    tracing::info!(
        node_key_id = %node_key_id,
        trust_root = %root,
        "trust root ACCEPTED — this node now accepts the root's authority. Delete this \
         attestation to un-trust (the capability cascade then fails closed on its own)."
    );
    accept_trust_root_as_node_key(engine, &node_key_id, &root).await?;
    Ok(Some(root))
}

/// **The NODE key's own acceptance on a split install** (CIRISServer#632).
///
/// [`accept_trust_root`] signs as the ENGINE key, which on an actor/node split
/// (CC 3.4.7.3 Clause A) is the ACTOR. Edge's serve gate (leg B, CIRISEdge#386)
/// asks for `delegates_to(local_key_id → root)` with `local_key_id` = the WIRE
/// identity, the node key — so a split agent withheld every trace row toward a
/// Rooted, consenting canonical: "recipient's `infra:serve` roots to no root this
/// node (local_key_id=<node>) trusts … (2) this node's own
/// `delegates_to(<node> → root)` trust edge" (production-shaped ladder,
/// 2026-09-24, persist v48.0.0 — the first run where the traces were offerable).
/// Same row shape as the engine's, signed by the held node signer; idempotent;
/// a no-op on an unsplit node (no held node signer, or it IS the engine key).
async fn accept_trust_root_as_node_key(
    engine: &crate::gone::persist::prelude::Engine,
    engine_key_id: &str,
    root: &str,
) -> Result<(), GenesisError> {
    use crate::gone::persist::federation::types::cohort_scope;

    let Some(node_signer) = crate::node_key::held_node_signer() else {
        return Ok(());
    };
    // The node key is registered under the signer's DERIVED id (the held pen is
    // built under its bare alias, so `key_id()` names nothing registered —
    // "ciris-node-bootstrap does not exist in federation_keys", caught by the
    // split gate). The row is attested AS that registered id, signed by the pen.
    let node_key_id = node_signer.derived_key_id();
    if node_key_id == engine_key_id || node_key_id == root {
        return Ok(());
    }
    if holds_labelled_acceptance(engine, &node_key_id, root).await? {
        return Ok(());
    }
    let envelope = acceptance_envelope(engine, &node_key_id, root).await?;
    let attestation_id = match crate::attest::emit(
        engine,
        crate::attest::KeySigner::LocalAs(node_signer.as_ref(), &node_key_id),
        crate::attest::Spec::new(
            attestation_type::DELEGATES_TO,
            cohort_scope::FEDERATION,
            envelope,
        )
        .attested_to(root),
    )
    .await
    {
        Ok(id) => id,
        Err(e) if is_head_not_yet_held(&format!("{e:#}")) => return Ok(()),
        Err(e) => {
            return Err(GenesisError::Directory(format!(
                "write the node key's trust:accepts: {e:#}"
            )))
        }
    };
    tracing::info!(
        node_key_id = %node_key_id,
        trust_root = %root,
        attestation_id = %attestation_id,
        "trust root ACCEPTED BY THE NODE KEY — the wire identity's own delegates_to(node → \
         root, infra:*); edge's serve gate (leg B) reads this key on a split install"
    );
    Ok(())
}

/// **UN-TRUST** — withdraw this node's `trust:accepts` edge for `root`
/// (CIRISServer#400).
///
/// The inverse of [`accept_trust_root`], and deliberately the ONLY thing it
/// undoes. The root's records are signed history and stay: this node's opinion of
/// them is not a reason to forget they exist. Afterwards the root is KNOWN and not
/// TRUSTED.
///
/// # This is the nuclear local act, and it is supposed to be
///
/// `accept_trust_root`'s own doc names the cascade: delete the row →
/// `trust_root_valid` false → the walk returns `None` → the serve gate withholds
/// → agent capabilities gate off → manifests stop. Every one of those is
/// emergent; none is special-cased. That is what keeps un-trust EXPRESSIBLE
/// rather than a special power, and it is why this withdraws a row instead of
/// setting a flag.
///
/// Emits a `withdraws` rather than deleting: the acceptance was a signed,
/// federation-visible claim, so retracting it is also a signed claim. A silent
/// row deletion would leave peers holding an acceptance this node no longer makes.
///
/// Returns `false` when there was nothing to withdraw (no live acceptance) —
/// distinct from an error, because "already un-trusted" is a success.
/// **The OWNER's acceptance** of every root in force on this node: one
/// `trust:accepts:v1` edge per root lineage (`sub` = the lineage's
/// `family_key_id`), naming the newest bundle in force as its attached head,
/// placed at `self` and signed with the owner's own key (CC 3.2: a node's
/// reader counts its owner's acceptance edges; the node's own are read only
/// while the owner has signed none).
///
/// Idempotent: a root the owner already holds a live edge for is skipped.
/// Each write is read back by the reader's own read before it is reported.
///
/// Returns the roots newly accepted this call.
pub async fn accept_trust_roots_as_owner(
    engine: &crate::gone::persist::prelude::Engine,
    owner_signer: &crate::gone::persist::prelude::LocalSigner,
    owner_key_id: &str,
) -> Result<Vec<String>, GenesisError> {
    use ciris_persist::ask::accord_root::live_acceptances;
    use ciris_persist::ask::produce::{accept_root, BindingScope};

    // Persist 62: the 0.5 attestation write is retired. The acceptance is an
    // edition-2 `trust:accepts:v1` edge, drafted by `produce::accept_root`,
    // signed by the owner's own key and put through the statement door.
    let pen = pen_of(owner_signer).await?;
    let dir = engine.federation_directory();
    let held = live_acceptances(dir.as_ref(), &pen.iss)
        .await
        .map_err(|e| GenesisError::Directory(format!("read the owner's acceptances: {e}")))?;
    let mut newly = Vec::new();
    for (root, tip) in roots_in_force(engine).await? {
        // One live edge per lineage: a later bundle of the lineage (an amend,
        // a re-seat, a recovery) needs no new edge.
        if held.iter().any(|a| a.root == root) {
            tracing::debug!(owner = %pen.iss, root = %root, "owner already accepts this root");
            continue;
        }
        let draft = accept_root(&pen, &root, Some(&tip), &[], now_ms(), &BindingScope::SelfScope)
            .map_err(|e| {
                GenesisError::Directory(format!("draft the owner's acceptance of {root}: {e}"))
            })?;
        let statement = sign_with(owner_signer, &draft).await?;
        engine
            .put_edition2_statement(&statement, None)
            .await
            .map_err(|e| {
                GenesisError::Directory(format!(
                    "the owner's acceptance of {root} was refused at this node's door: {e}"
                ))
            })?;
        // Read it back by the reader's own read: a row the door kept and the
        // reader does not count is not an acceptance.
        let landed = live_acceptances(dir.as_ref(), &pen.iss)
            .await
            .map_err(|e| {
                GenesisError::Directory(format!("read back the owner's acceptance of {root}: {e}"))
            })?
            .iter()
            .any(|a| a.root == root);
        if !landed {
            return Err(GenesisError::Directory(format!(
                "the owner's acceptance of {root} was put and is not held live"
            )));
        }
        tracing::info!(
            owner = %pen.iss,
            owner_key_id = %owner_key_id,
            trust_root = %root,
            bundle = %hex::encode(tip),
            "trust root ACCEPTED BY THE OWNER — a trust:accepts:v1 edge naming the bundle in \
             force, signed by the owner's key. Withdraw it to un-trust."
        );
        newly.push(root);
    }
    if !newly.is_empty() {
        crate::mesh_runtime::wake_store().await;
    }
    Ok(newly)
}

/// **The roots this node accepts**: the lineage name (`family_key_id`) of each
/// genesis bundle in force here. Persist imports the baked genesis at open and
/// a node reads at it; an imported root is in force once its bundle is held
/// Valid. Read for the owner's acceptance written with the pen in hand
/// ([`accept_trust_roots_as_owner`]) and for the request a node files when the
/// pen is not here (`crate::owner_requests`).
pub(crate) async fn roots_this_node_accepts(
    engine: &crate::gone::persist::prelude::Engine,
) -> Result<Vec<String>, GenesisError> {
    Ok(roots_in_force(engine).await?.into_iter().map(|(root, _)| root).collect())
}

/// Each root in force with the object id of its newest tip (what an
/// acceptance names as `attached_head_digest`, as persist's own
/// `Engine::accept_root` picks it).
pub(crate) async fn roots_in_force(
    engine: &crate::gone::persist::prelude::Engine,
) -> Result<Vec<(String, ciris_verify_core::edition2::Digest32)>, GenesisError> {
    let tips = ciris_persist::federation::edition2::genesis::bundles_in_force(
        engine.federation_directory().as_ref(),
    )
    .await
    .map_err(|e| GenesisError::Directory(format!("read the genesis in force: {e}")))?;
    let mut newest: std::collections::BTreeMap<String, (u64, ciris_verify_core::edition2::Digest32)> =
        std::collections::BTreeMap::new();
    for t in tips {
        match newest.get(&t.family_key_id) {
            Some((at, _)) if *at >= t.asserted_at => {}
            _ => {
                newest.insert(t.family_key_id.clone(), (t.asserted_at, t.object_id));
            }
        }
    }
    Ok(newest.into_iter().map(|(root, (_, tip))| (root, tip)).collect())
}

/// Does `owner` hold a live acceptance of `root`, by the read persist's node
/// reader counts?
pub(crate) async fn owner_accepts_root(
    engine: &crate::gone::persist::prelude::Engine,
    owner: &str,
    root: &str,
) -> Result<bool, GenesisError> {
    Ok(ciris_persist::ask::accord_root::live_acceptances(
        engine.federation_directory().as_ref(),
        owner,
    )
    .await
    .map_err(|e| GenesisError::Directory(format!("read {owner}'s acceptances: {e}")))?
    .iter()
    .any(|a| a.root == root))
}

/// Has `owner` EVER signed an acceptance of `root`, live or since withdrawn?
/// Read over the trust family's held rows. Persist's own scan
/// (`ask::accord_root::edges_scan`) computes the same fact and does not
/// export it. Persist 62.11 adds `accord_root::ever_accepted`; this is
/// replaced by that read at the 62.11 adopt. Keyed on the author key, as
/// persist's is: an edge signed under an earlier key of the owner does not
/// show under a rotated one.
pub(crate) async fn owner_ever_accepted_root(
    engine: &crate::gone::persist::prelude::Engine,
    owner: &str,
    root: &str,
) -> Result<bool, GenesisError> {
    use ciris_persist::ask::rows::{self, Loaded};
    const ACCEPTS: &str = "trust:accepts:v1";
    let dir = engine.federation_directory();
    let family = ciris_persist::federation::edition2::emit::family_of_dimension(ACCEPTS)
        .ok_or_else(|| GenesisError::Directory(format!("no family for {ACCEPTS}")))?;
    let ids = rows::rows_by_family(dir.as_ref(), &family)
        .await
        .map_err(|e| GenesisError::Directory(format!("read the trust family's rows: {e}")))?;
    let mut found = false;
    let mut waiting = 0usize;
    for id in ids {
        let loaded = rows::load_row(dir.as_ref(), &id)
            .await
            .map_err(|e| GenesisError::Directory(format!("load a trust row: {e}")))?;
        match loaded {
            Loaded::Row(row) => {
                let is_edge = row
                    .payload
                    .as_ref()
                    .and_then(|p| p.get_text("dimension"))
                    .and_then(ciris_verify_core::cde::Value::as_text)
                    == Some(ACCEPTS);
                if is_edge && row.sub == root && row.author.as_deref() == Some(owner) {
                    found = true;
                }
            }
            // A held row that cannot be presented yet may be the owner's
            // edge. Reading it as "never" would write a second edge and
            // re-trust a root the owner un-trusted, so this is no answer
            // (persist's scan waits the same way: `RootError::Waiting`).
            Loaded::Absent | Loaded::NotPresentable { .. } => waiting += 1,
            // An unproven statement is no one's edge; a signed object is no row.
            _ => {}
        }
    }
    if found {
        return Ok(true);
    }
    if waiting > 0 {
        return Err(GenesisError::Directory(format!(
            "{waiting} row(s) of the trust family are held and not presentable yet; \
             whether {owner} ever accepted {root} is not known until they are"
        )));
    }
    Ok(false)
}

/// **At boot and after a local claim**: the owner's acceptance of each root
/// in force, when one is missing and the owner's pen opens on this node. A
/// node claimed before this write existed has none; this writes it once.
/// Logged, never fatal. The pen is opened only when an acceptance is missing.
pub async fn accept_roots_as_owner_here(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
) {
    let node = match crate::node_key::this_node_id(engine).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "owner root acceptance: this node's id could not be read — skipped");
            return;
        }
    };
    let dir = engine.federation_directory();
    let owner = match crate::auth::ownership::owner_of(dir.as_ref(), &node).await {
        Ok(Some(o)) => o,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(error = %e, "owner root acceptance: the owner reading failed — skipped");
            return;
        }
    };
    let roots = match roots_in_force(engine).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "owner root acceptance: the genesis in force could not be read — skipped");
            return;
        }
    };
    // Only a root the owner has NEVER signed an acceptance of. An owner who
    // withdrew theirs un-trusted the root; a boot must not write it back.
    let mut missing = Vec::new();
    for (root, _) in &roots {
        match owner_ever_accepted_root(engine, &owner, root).await {
            Ok(true) => {}
            Ok(false) => missing.push(root.clone()),
            Err(e) => {
                tracing::warn!(error = %e, root = %root, "owner root acceptance: the owner's edges could not be read — skipped");
                return;
            }
        }
    }
    if missing.is_empty() {
        tracing::debug!(owner = %owner, "owner root acceptance: the owner has signed one (live or withdrawn) for every root in force");
        return;
    }
    let capsule = match crate::owner_signer_capsule::for_owned_node(engine, &node).await {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(
                owner = %owner, roots = ?missing, refusal = ?e,
                "owner root acceptance: missing, and the owner's pen does not open on this node — \
                 it is written on a node of the owner's that holds the pen"
            );
            return;
        }
    };
    match accept_trust_roots_as_owner(engine, capsule.local_signer(), capsule.key_id()).await {
        Ok(newly) => tracing::info!(owner = %owner, roots = ?newly, "owner root acceptance: written with the owner's pen on this node"),
        Err(e) => tracing::warn!(
            owner = %owner, roots = ?missing, error = %e,
            "owner root acceptance FAILED (non-fatal; the next boot retries)"
        ),
    }
}

/// The pen of a composite signer: its key's thumbprint and identity reference.
async fn pen_of(
    signer: &crate::gone::persist::prelude::LocalSigner,
) -> Result<ciris_persist::ask::produce::Pen, GenesisError> {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| GenesisError::Directory(format!("the signer's composite key: {e}")))?;
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    Ok(ciris_persist::ask::produce::Pen {
        kid,
        iss: ciris_verify_core::edition2::identity_ref(&kid),
    })
}

/// Sign a draft into a statement with `signer`.
async fn sign_with(
    signer: &crate::gone::persist::prelude::LocalSigner,
    draft: &ciris_persist::federation::edition2::emit::Draft,
) -> Result<Vec<u8>, GenesisError> {
    let sig = signer
        .sign_composite(&draft.sig_structure)
        .await
        .map_err(|e| GenesisError::Directory(format!("sign: {e}")))?;
    Ok(draft.assemble(sig))
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// **A node's allegiance facts** — the signed rows a peer's Rooted walk reads
/// about THIS node (CIRISEdge#659 §5.3), carried by the node itself
/// (CIRISServer#632, CIRISEdge#671):
///
/// * `key_records` — this node's own key records and its owner's (the peer must
///   hold the signers before it can admit anything they signed);
/// * `rows` — every live FEDERATION-tier `delegates_to` authored by one of those
///   identities whose `attested_key_id` is one of them or a root they accept:
///   the owner-binding(s) `owner → node`, the node's `node → R` and the
///   owner's `owner → R` acceptances. Nothing this node holds ABOUT OTHERS.
///
/// "Recognition can be shipped; acceptance can only be signed" — these are all
/// signed, all self-published, and a receiver verifies each at persist's
/// admission doors. Handing them over the read API is the first-contact design
/// (the node CARRIES its owner's rows), and it exists because edge v30.3.0's
/// consent send-set gate withholds them from any peer the node has not
/// consented to (CIRISEdge#671) — production's canonical consents to nobody.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AllegianceFacts {
    #[serde(default)]
    pub key_records: Vec<crate::gone::persist::federation::SignedKeyRecord>,
    #[serde(default)]
    pub rows: Vec<crate::gone::persist::federation::SignedAttestation>,
}

/// Caps on what a node will SERVE and what it will ADOPT — a node has a handful
/// of identities and a handful of roots; anything larger is not allegiance.
pub const ALLEGIANCE_MAX_KEY_RECORDS: usize = 8;
pub const ALLEGIANCE_MAX_ROWS: usize = 32;

/// Assemble this node's [`AllegianceFacts`] from its own directory.
pub async fn allegiance_facts(
    engine: &crate::gone::persist::prelude::Engine,
) -> Result<AllegianceFacts, GenesisError> {
    use crate::gone::persist::federation::types::attestation_tier;

    let engine_key = engine
        .local_derived_key_id()
        .await
        .map_err(|e| GenesisError::Directory(format!("resolve node identity: {e}")))?;
    let dir = engine.federation_directory();
    let now = chrono::Utc::now();
    // The identities: every key this node IS, plus its owner (if claimed).
    let mut identities: Vec<String> = crate::peer::own_keys_of_this_node(&engine_key);
    for k in identities.clone() {
        if let Ok(Some(owner)) =
            crate::auth::ownership::owner_of(dir.as_ref(), &k).await
        {
            if !identities.contains(&owner) {
                identities.push(owner);
            }
        }
    }
    // The roots any of them accepts.
    let mut roots: Vec<String> = Vec::new();
    for k in &identities {
        if let Ok(rs) =
            crate::gone::persist::federation::trust_root::trusted_roots_of(dir.as_ref(), k, now).await
        {
            for r in rs {
                if !roots.contains(&r) {
                    roots.push(r);
                }
            }
        }
    }
    let mut facts = AllegianceFacts::default();
    for k in &identities {
        if facts.key_records.len() >= ALLEGIANCE_MAX_KEY_RECORDS {
            break;
        }
        if let Ok(Some(rec)) = dir.lookup_public_key(k).await {
            facts
                .key_records
                .push(crate::gone::persist::federation::SignedKeyRecord { record: rec });
        }
    }
    for k in &identities {
        let rows = dir
            .attestations_by_all(k)
            .await
            .map_err(|e| GenesisError::Directory(format!("list_attestations_by({k}): {e}")))?;
        for a in rows {
            if facts.rows.len() >= ALLEGIANCE_MAX_ROWS {
                break;
            }
            let names_us_or_a_root =
                identities.contains(&a.attested_key_id) || roots.contains(&a.attested_key_id);
            // Federation TIER is the walk's own filter (`counts_in_capability_walk`);
            // a federation-tier row is by construction a replicating one.
            if a.attestation_type == attestation_type::DELEGATES_TO
                && a.tier == attestation_tier::FEDERATION
                && names_us_or_a_root
            {
                facts
                    .rows
                    .push(crate::gone::persist::federation::SignedAttestation { attestation: a });
            }
        }
    }
    Ok(facts)
}

/// What [`adopt_allegiance_facts`] did, by name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllegianceAdopted {
    pub keys_registered: usize,
    pub keys_already_held: usize,
    pub rows_inserted: usize,
    pub rows_already_held: usize,
    /// `(id, reason)` — persist refused it. A refusal is a verdict about the
    /// row, never a failure of the carry; named so the operator can read it.
    pub refused: Vec<(String, String)>,
}

/// Admit a peer's [`AllegianceFacts`] into THIS directory, through the same
/// persist doors the genesis install uses (`put_public_key`, `put_attestation`
/// — each verifies the row it admits; a tampered or unsigned row is refused
/// there, not trusted here). Keys first (the signers), then rows.
///
/// Nothing here confers anything on this node or on the peer: an allegiance
/// row is STANDING (CIRISEdge#659 ruling 4), read only by the Rooted walk, and
/// only meaningful against a root this node already pins and finds valid.
pub async fn adopt_allegiance_facts(
    engine: &crate::gone::persist::prelude::Engine,
    facts: &AllegianceFacts,
) -> Result<AllegianceAdopted, GenesisError> {
    use crate::gone::persist::federation::AttestationOutcome;
    let dir = engine.federation_directory();
    let mut out = AllegianceAdopted::default();
    for rec in facts.key_records.iter().take(ALLEGIANCE_MAX_KEY_RECORDS) {
        let id = rec.record.key_id.clone();
        // A key already held is never replaced (persist refuses a different
        // record; an identical one is an idempotent no-op) — say "held", so a
        // re-carry reads as nothing-new rather than as a registration.
        match dir.lookup_public_key(&id).await {
            Ok(Some(_)) => {
                out.keys_already_held += 1;
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                out.refused.push((id, format!("lookup: {e}")));
                continue;
            }
        }
        match dir.put_public_key(rec.clone()).await {
            Ok(()) => {
                out.keys_registered += 1;
                crate::compose::release_parked_on(&id, "allegiance key import");
            }
            Err(e) if is_already_exists(&e) => out.keys_already_held += 1,
            Err(e) => out.refused.push((id, e.to_string())),
        }
    }
    for row in facts.rows.iter().take(ALLEGIANCE_MAX_ROWS) {
        let id = row.attestation.attestation_id.clone();
        match dir.put_attestation(row.clone()).await {
            Ok(AttestationOutcome::Inserted) => out.rows_inserted += 1,
            Ok(AttestationOutcome::AlreadyHeld) => out.rows_already_held += 1,
            Ok(other) => out.refused.push((id, format!("{other:?}"))),
            Err(e) if is_already_exists(&e) => out.rows_already_held += 1,
            Err(e) => out.refused.push((id, e.to_string())),
        }
    }
    Ok(out)
}

/// Fetch a peer's allegiance facts from its read API and adopt them.
/// `base_url` is the peer's read-API base (`http://host:4243`). Bounded body,
/// bounded counts; every outcome logged by the caller.
pub async fn carry_allegiance_from(
    engine: &crate::gone::persist::prelude::Engine,
    client: &reqwest::Client,
    base_url: &str,
) -> Result<AllegianceAdopted, String> {
    const MAX_BYTES: usize = 1024 * 1024;
    let url = format!(
        "{}/v1/federation/allegiance",
        base_url.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{url}: HTTP {}", resp.status()));
    }
    if resp
        .content_length()
        .is_some_and(|l| l as usize > MAX_BYTES)
    {
        return Err(format!(
            "{url}: body larger than {MAX_BYTES} bytes — not allegiance"
        ));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("{url}: read body: {e}"))?;
    if bytes.len() > MAX_BYTES {
        return Err(format!(
            "{url}: body larger than {MAX_BYTES} bytes — not allegiance"
        ));
    }
    #[derive(serde::Deserialize)]
    struct Wire {
        allegiance: AllegianceFacts,
    }
    let wire: Wire = serde_json::from_slice(&bytes).map_err(|e| format!("{url}: parse: {e}"))?;
    adopt_allegiance_facts(engine, &wire.allegiance)
        .await
        .map_err(|e| format!("{url}: adopt: {e}"))
}

/// Carry allegiance facts from every canonical this node can name a read URL
/// for (`federation.canonical_read_urls`, else the baked hints' `:4243`), for
/// the canonicals in `targets` (empty = all). Non-fatal by construction: each
/// canonical logs its own outcome.
pub async fn carry_allegiance_from_canonicals(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    targets: &[String],
) {
    let roster = match crate::canonical_reads::canonical_reads(engine).await {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %e, "allegiance carry: no canonical read roster — skipped");
            return;
        }
    };
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    else {
        tracing::warn!("allegiance carry: could not build an HTTP client — skipped");
        return;
    };
    for read in roster
        .reads
        .iter()
        .filter(|r| targets.is_empty() || targets.contains(&r.key_id))
    {
        match carry_allegiance_from(engine, &client, &read.url).await {
            Ok(adopted) if adopted.rows_inserted > 0 || adopted.keys_registered > 0 => {
                tracing::info!(
                    canonical = %read.key_id,
                    url = %read.url,
                    keys_registered = adopted.keys_registered,
                    rows_inserted = adopted.rows_inserted,
                    rows_already_held = adopted.rows_already_held,
                    refused = ?adopted.refused,
                    "allegiance carried from the canonical — its owner-binding and root \
                     acceptance(s) are now held here; the Rooted walk can read them (CIRISEdge#671)"
                )
            }
            Ok(adopted) => tracing::info!(
                canonical = %read.key_id,
                url = %read.url,
                rows_already_held = adopted.rows_already_held,
                refused = ?adopted.refused,
                "allegiance carry: nothing new from the canonical"
            ),
            Err(e) => tracing::warn!(
                canonical = %read.key_id,
                url = %read.url,
                error = %e,
                "allegiance carry FAILED for this canonical (non-fatal; retried on the next prime)"
            ),
        }
    }
}

pub async fn withdraw_trust_acceptance(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    root: &str,
) -> Result<bool, GenesisError> {
    use ciris_persist::ask::accord_root::live_acceptances;
    use ciris_persist::ask::produce::accept_root_withdraw;

    // Persist 62: each live `trust:accepts:v1` edge is retired by a `withdraws`
    // its own author signs (`produce::accept_root_withdraw`). Every key held
    // on this node withdraws its own: the owner's (the edge the node's reader
    // counts), the node key's on a split home, and the engine's.
    let dir = engine.federation_directory();
    let node = crate::node_key::this_node_id(engine)
        .await
        .map_err(|e| GenesisError::Directory(format!("resolve node identity: {e}")))?;
    let capsule = crate::owner_signer_capsule::for_owned_node(engine, &node).await.ok();
    let node_signer = crate::node_key::held_node_signer();
    let mut hands: Vec<(&str, &crate::gone::persist::prelude::LocalSigner)> = Vec::new();
    if let Some(c) = capsule.as_ref() {
        hands.push(("owner", c.local_signer()));
    }
    if let Some(n) = node_signer.as_deref() {
        hands.push(("node", n));
    }
    match engine.composite_signer("trust_root_withdraw") {
        Ok(s) => hands.push(("engine", s)),
        Err(e) => tracing::warn!(error = %e, "trust acceptance: the engine's own key cannot sign here"),
    }

    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut withdrawn: Vec<(String, String)> = Vec::new();
    for (who, signer) in hands {
        let pen = pen_of(signer).await?;
        if !seen.insert(pen.iss.clone()) {
            continue;
        }
        let live = live_acceptances(dir.as_ref(), &pen.iss)
            .await
            .map_err(|e| GenesisError::Directory(format!("read the {who} key's acceptances: {e}")))?;
        let mut any = false;
        for a in live.iter().filter(|a| a.root == root) {
            let draft = accept_root_withdraw(&pen, &a.statement, now_ms()).map_err(|e| {
                GenesisError::Directory(format!("draft the {who} key's withdrawal: {e}"))
            })?;
            let statement = sign_with(signer, &draft).await?;
            engine
                .put_edition2_statement(&statement, None)
                .await
                .map_err(|e| {
                    GenesisError::Directory(format!(
                        "the {who} key's withdrawal was refused at this node's door: {e}"
                    ))
                })?;
            withdrawn.push((who.to_owned(), a.row_id.hex()));
            any = true;
        }
        // Read it back: the edge must no longer be live.
        if any
            && live_acceptances(dir.as_ref(), &pen.iss)
                .await
                .map_err(|e| {
                    GenesisError::Directory(format!("read back the {who} key's acceptances: {e}"))
                })?
                .iter()
                .any(|a| a.root == root)
        {
            return Err(GenesisError::Directory(format!(
                "the {who} key's withdrawal of {root} was put and its acceptance is still live"
            )));
        }
    }

    // The node's reader counts its OWNER's edges. An owner's live acceptance
    // that no pen here can withdraw leaves the root trusted: say so.
    if let Ok(Some(owner)) = crate::auth::ownership::owner_of(dir.as_ref(), &node).await {
        if !seen.contains(&owner) && owner_accepts_root(engine, &owner, root).await? {
            return Err(GenesisError::Directory(format!(
                "the owner's acceptance of {root} is live and the owner's pen does not open on \
                 this node; withdraw it on a node of the owner's that holds the pen"
            )));
        }
    }

    if withdrawn.is_empty() {
        tracing::info!(
            root = %root,
            "no live trust:accepts edge for this root — nothing to withdraw (already un-trusted)"
        );
        return Ok(false);
    }
    crate::mesh_runtime::wake_store().await;
    tracing::warn!(
        trust_root = %root, withdrawn = ?withdrawn,
        "TRUST ROOT UN-TRUSTED — acceptance withdrawn by every key held here that signed one."
    );
    Ok(true)
}

/// Has this node already accepted `root`? Idempotency for [`accept_trust_root`].
/// Does `node_key_id` already hold a LIVE, FEDERATION-tier acceptance of
/// `root` — the row persist's `trusted_roots_of` (leg 1 of `trust_root_valid`,
/// the reader edge's Rooted walk uses) actually counts?
///
/// This used to be "any `delegates_to` by the node naming the root, at any
/// scope, in any dimension". The production-shaped ladder (CIRISServer#632,
/// 2026-09-24) found the harness canonical with ONE such row — a `self`-scoped
/// self-plane `delegates_to(canonical → root)` written at boot — and this
/// predicate read it as "already accepted", so the federation-tier
/// `trust:accepts` edge was never written, `trusted_roots_of(canonical)` was
/// empty, and the canonical Rooted nobody while its boot log said "trust root
/// entrenched". The idempotency predicate must be the reader's own predicate,
/// or a row the walk ignores masks the row the walk needs.
/// **The ONE acceptance-edge envelope** every writer emits (persist v53,
/// CC 3.2 T4a "bundle only"): `dimension: trust:accepts:v1`, the scope a root
/// is accepted for, and the `attached_head_digest` of the head this node
/// attaches on (persist's `attach_head_for`; omitted for a key root). Since
/// v53 a `delegates_to` toward a root WITHOUT the label confers no acceptance
/// once it leaves the node that wrote it, so no writer builds its own.
pub(crate) async fn acceptance_envelope(
    engine: &crate::gone::persist::prelude::Engine,
    author_key_id: &str,
    root: &str,
) -> Result<serde_json::Value, GenesisError> {
    let mut envelope = engine
        .trust_acceptance_envelope(root, &[INFRA_ATTEST_SCOPE, INFRA_SERVE_SCOPE])
        .await
        .map_err(|e| GenesisError::Directory(format!("acceptance envelope for {root}: {e}")))?;
    envelope[paths::REFERENCES_ATTESTATION_ID] =
        serde_json::Value::String(format!("trust-edge:{author_key_id}:{root}"));
    Ok(envelope)
}

/// Is a write of an acceptance edge refused only because the root's head is
/// not held yet? That is "accept later" (the next boot or import retries),
/// never a boot failure.
pub(crate) fn is_head_not_yet_held(e: &str) -> bool {
    e.contains("trust_root_head_unnamed") || e.contains("TrustRootHeadUnnamed")
}

/// Does `author` hold a LIVE, LABELLED acceptance of `root`? An edge written
/// before v53 (unlabelled) is honoured on the node that held it at upgrade
/// (persist V167) but read as no acceptance by a fresh peer it replicates to,
/// so it is re-authored once in the labelled form. Liveness is persist's
/// (`trusted_roots_of`); the label is read off the author's own rows.
pub(crate) async fn holds_labelled_acceptance(
    engine: &crate::gone::persist::prelude::Engine,
    author_key_id: &str,
    root: &str,
) -> Result<bool, GenesisError> {
    if !node_trusts_root(engine, author_key_id, root).await? {
        return Ok(false);
    }
    let rows = engine
        .federation_directory()
        .attestations_by_all(author_key_id)
        .await
        .map_err(|e| {
            GenesisError::Directory(format!("list_attestations_by({author_key_id}): {e}"))
        })?;
    Ok(rows.iter().any(|a| {
        a.attestation_type == attestation_type::DELEGATES_TO
            && a.attested_key_id == root
            && a.attestation_envelope
                .get(paths::DIMENSION)
                .and_then(|v| v.as_str())
                == Some(crate::gone::persist::federation::trust_root::TRUST_ACCEPTS_DIMENSION)
    }))
}

async fn node_trusts_root(
    engine: &crate::gone::persist::prelude::Engine,
    node_key_id: &str,
    root: &str,
) -> Result<bool, GenesisError> {
    let roots = crate::gone::persist::federation::trust_root::trusted_roots_of(
        engine.federation_directory().as_ref(),
        node_key_id,
        chrono::Utc::now(),
    )
    .await
    .map_err(|e| GenesisError::Directory(format!("trusted_roots_of({node_key_id}): {e}")))?;
    Ok(roots.iter().any(|r| r == root))
}

/// **The operator-facing "this node has no trust root" banner** (CIRISServer#400).
///
/// Printed at boot when [`Engine::genesis_posture`] is not entrenched. Says the
/// two things an operator can DO — import a portable root, or create one by
/// running a ceremony — because "stage 1 FAILED" told them neither.
///
/// A node without a root is not broken. It runs, it reports, and it can host its
/// own genesis ceremony; every root-requiring gate refuses until it is rooted.
/// Absence of a root is not absence of a rule.
///
/// Raw stderr as well as tracing, for the same reason the claim-PIN banner is:
/// on the embedded topology the file sink can be dark at compose, and this is
/// the one message that explains why the node is serving nothing.
pub fn announce_no_trust_root(detail: &str) {
    tracing::warn!(
        "\n\
         ╔══════════════════════════════════════════════════════════════════════╗\n\
         ║  NO TRUST ROOT CONFIGURED — import one, or create one.               ║\n\
         ║                                                                      ║\n\
         ║  This node runs and reports, but every root-requiring gate refuses   ║\n\
         ║  and no trace:* row is served until it is rooted.                     ║\n\
         ║                                                                      ║\n\
         ║  IMPORT  a portable trust root you already hold:                     ║\n\
         ║          POST /v1/trust-root/import                                  ║\n\
         ║  CREATE  a new one by running the genesis ceremony:                  ║\n\
         ║          the Accord card → Found accord (2-of-3 holders)             ║\n\
         ║  LIST    what is installed:  GET    /v1/trust-root                   ║\n\
         ║  DELETE  an installed root:  DELETE /v1/trust-root/{{key_id}}          ║\n\
         ╚══════════════════════════════════════════════════════════════════════╝\n\
         posture: {detail}"
    );
    eprintln!("[ciris-server] NO TRUST ROOT CONFIGURED — import or create one ({detail})");
}

/// **Stage 1** — install the BAKED trust root and accept it. Called at boot.
///
/// The full happy-path stage 1 (`FSD/GENESIS_TO_SCORE.md`): a node ships with the
/// baked bundle, installs its records, and accepts its root. After this
/// `trust_root_valid` holds and the serve gate can resolve.
///
/// A bundle with no charter is a clean, LOUD skip rather than an error: persist
/// ships a bundle-shaped seed that is empty until a ceremony fills it, and a node
/// booting against an unminted mesh is a legitimate state — it simply cannot serve
/// traces yet, and should say so once at boot rather than fail 200 frames later.
pub async fn install_baked_trust_root(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
) -> Result<(), GenesisError> {
    // 0.6: persist v62 imports the baked genesis itself at open
    // (`Engine::with_signer` → `import_baked_genesis_at_boot`), through its
    // import door. The server installs nothing.
    let _ = engine;
    tracing::info!("0.6: baked genesis is imported by persist at open (Engine::with_signer)");
    Ok(())
}



// ── the v2 delegation-plane invariants ───────────────────────────────────────
//
// These run against hand-built bundles (no hardware): the point is the REFUSALS.
// The signing half is exercised end-to-end by `tests/trust_root_qa.rs`, which mints a
// portable root in software and drives both trace-gate legs.

