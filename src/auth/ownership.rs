//! Node ownership = the **RESPONSIBLE-PARTY** model (CC 4.4.3.5 + CC 3.2 +
//! CC 1.13.5).
//!
//! A fabric node is `node`-role and **MUST NOT have agency** ("infrastructure
//! must not have agency", CC 1.13.5). So "ownership" is NOT the AGENT's
//! joint-agency partnership — it is a **responsible party**: the owning
//! `user`-role identity emits
//!
//! ```text
//! delegates_to(user → node, delegated_scope: [infra:*])
//! ```
//!
//! with **infra scopes ONLY** (`infra:network_presence`, membership standing,
//! …). This binds the node's identity + group-membership standing UNDER the
//! user's authority, with NO agency. (Contrast: the AGENT's joint-agency
//! partnership uses `agency:*` scopes + `consent:partnership_grant/accept` —
//! that stays in the agent, NOT here.)
//!
//! ## The wire-checkable invariant (CC 4.4.3.5)
//!
//! A `delegates_to` whose attested key is a `node`-only identity MUST carry
//! **only** `infra:*` scopes; a verifier MUST **reject** any `agency:*` (or
//! other non-infra) scope on a node-key delegation. [`scopes_are_infra_only`]
//! is that verifier — it makes "no agency for infra" cryptographic.
//!
//! ## Server-side + substrate alignment (substrate v9.0.0)
//!
//! persist v9.0.0 (CIRISPersist#235/#236 closed) now SHIPS the federation-identity
//! vocabulary this module pioneered server-side:
//!
//! - `federation::types::identity_type::NODE` (`"node"`) — the canonical role
//!   token. [`build_self_key_record`](crate::compose) registers it directly.
//! - `federation::admission::scopes_are_infra_only(&HashSet<String>)` — semantics
//!   persist documents as EXACT to ours. Our [`scopes_are_infra_only`] now
//!   **composes** it (keeping the `&[String]` caller shape).
//! - `federation::types::identity_type::set_contains` — composed by our
//!   [`identity_type_contains`].
//! - `federation::admission::check_node_agency_admission` — the reject-agency-on-
//!   node gate, wired into `put_attestation` on all backends. Our producer-side
//!   refusal ([`build_owner_binding_envelope`] gates `scopes_are_infra_only`
//!   first) now composes the SAME predicate, so the server-side gate and the
//!   substrate admission gate cannot disagree.
//!
//! What stays server-side (a STRICTER, return-richer wrapper over the substrate):
//!
//! - [`is_steward_bound`] returns the granter `key_id` (callers bind ROOT to the
//!   responsible user) AND requires the owner-binding edge to be `infra:*`-only
//!   (the CC 1.13.5 read-time gate). persist's general
//!   `federation::admission::is_steward_bound` is scope-agnostic and returns only
//!   `bool` — it is the substrate-internal predicate the v9.0.0 community-
//!   membership gate composes; ours is the node-ownership wrapper the auth
//!   subsystem needs, so it is KEPT (it composes the substrate's leaf predicates
//!   but is not replaced by the substrate's bool form).
//!
//! ## The owner-binding is GENUINELY USER-SIGNED (1-phase, SUBSTRATE-NATIVE)
//!
//! The owner-binding asserts that an accountable human is responsible for the
//! node, so the binding MUST carry the **user's own signature**, not a
//! node-attested-on-behalf one. Because the claiming party is **itself a node**
//! running the full substrate (JCS + hybrid signing), the canonicalization +
//! signing happen IN THE SUBSTRATE ON BOTH ENDS — never in the app. The claim is
//! therefore **1-phase**:
//!
//! - **Claiming side** (the responsible user's LOCAL node):
//!   [`build_signed_owner_binding`] builds the `delegates_to(user → node,
//!   infra:*)` envelope ([`build_owner_binding_envelope`]),
//!   JCS-canonicalizes it ([`canonicalize_owner_binding_envelope`]), HYBRID-SIGNS
//!   the canonical bytes with the **responsible user's** signer (NOT the node's
//!   steward signer), and packages the result as a self-describing
//!   [`SignedOwnerBinding`] (envelope + the user's two signatures + the user's
//!   `key_id` + pubkeys). The app drives this; the local node does all crypto.
//!
//! - **Receiving side** (the node being claimed): `POST /v1/setup/root` accepts
//!   that complete [`SignedOwnerBinding`] and [`apply_signed_owner_binding`]
//!   validates it (node = this node, scopes infra-only, purpose
//!   `responsible_for`, attesting key is the claiming user), re-canonicalizes the
//!   envelope to re-derive the exact signed bytes, verifies the user's hybrid
//!   signature over them against the user's SUPPLIED pubkeys (Strict), registers
//!   the user's key (`identity_type "user"`), then [`persist_user_signed_owner_binding`]
//!   stores the `SignedAttestation` whose `scrub_*` fields hold the USER's
//!   `key_id` + signatures. [`is_steward_bound`] then reads a USER-signed edge.
//!
//! [`emit_steward_binding`] is the one-shot user-signed emit (it takes the user's
//! `LocalSigner` directly: attester == signer, the v9.0.0-conformant shape) for
//! internal emit sites that already hold the user's signer; the CLAIM path uses
//! the 1-phase [`build_signed_owner_binding`] / [`apply_signed_owner_binding`].

use crate::attestation_reads::AllAttestations as _;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use crate::gone::persist::federation::envelope::paths;
use crate::gone::persist::federation::types::{
    algorithm, attestation_type, cohort_scope, identity_type, Attestation, KeyRecord,
    SignedKeyRecord,
};
use crate::gone::persist::prelude::{verify_hybrid, Engine, HybridPolicy, LocalSigner};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ─── The CC 4.4.3.5 reserved two-prefix scope split ─────────────────────────

/// The server-class scope prefix — the ONLY class a `node`-role delegate may
/// carry. A `delegates_to(user → node)` binding is conformant iff every scope
/// starts with this prefix.
pub const INFRA_SCOPE_PREFIX: &str = "infra:";

/// The brain-only scope prefix — `agency:*` is FORBIDDEN on a pure `node`-role
/// delegate (CC 1.13.5). A verifier MUST reject it on a node-key delegation.
pub use crate::gone::persist::federation::types::delegation_scope::AGENCY_PREFIX as AGENCY_SCOPE_PREFIX;

/// `infra:hold_community_membership` — occupy a member seat on **community**
/// rosters under the owner's standing. Membership is STANDING, not judgment:
/// steward/moderator/founder roles are bestowed on the MEMBER (the user/agent)
/// and are never node-holdable (CC 1.13.5 / CC 4.4.3.4.3 conformance rule).
///
/// RC3 crystal-vocabulary hard cut (`FSD/TRUST_ROOT_CAPABILITY_GATE.md`): this
/// token and the family twin RETIRE both `infra:membership` (server legacy)
/// and `infra:join_communities` (CC RC2 / persist) — which, being exact-string
/// matched, never even matched EACH OTHER on the wire. No aliases; pre-fleet,
/// no backwards compat.
///
/// DRY (the split-surface audit, 2026-07-23): these are RE-EXPORTS of persist's
/// `delegation_scope` constants, not local literals. Redeclared copies drift —
/// verify's copy of this very vocabulary fell a whole RC behind (CIRISVerify#217)
/// while the shared-import vocabularies (attestation_type / cohort_scope /
/// identity_type) produced zero drift findings. One source; imports don't drift.
pub use crate::gone::persist::federation::types::delegation_scope::INFRA_HOLD_COMMUNITY_MEMBERSHIP;
/// `infra:hold_family_membership` — occupy a member seat on **family** rosters
/// under the owner's standing. Split from the community twin because family and
/// community are distinct CEG objects in different sensitivity classes — an
/// owner can give a node community standing while keeping it out of the family.
pub use crate::gone::persist::federation::types::delegation_scope::INFRA_HOLD_FAMILY_MEMBERSHIP;
/// `infra:network_presence` — announce/resolve the node's reachability (the
/// CC 3.3.6.2 `transport_destination`) under the owner's authority.
pub use crate::gone::persist::federation::types::delegation_scope::INFRA_NETWORK_PRESENCE;
/// `infra:serve` — serve reads / relay / store / transport (the serve-only
/// floor an unowned node is limited to).
pub use crate::gone::persist::federation::types::delegation_scope::INFRA_SERVE;

/// **Now, truncated to microseconds** (persist v31.0.0, CIRISPersist#598).
///
/// `Utc::now()` carries nanoseconds. Postgres `TIMESTAMPTZ` stores microseconds,
/// so a nanosecond-precision instant is not merely rounded on the way in — it
/// changes the ANSWER: persist's own words, *"the same op sequence would be a
/// strict order on sqlite/memory and a TIE on postgres."*
///
/// That is a fold deciding differently depending on which backend a node runs.
/// The producer truncates so both backends see the same instant, and persist
/// refuses sub-microsecond values rather than silently accepting a value it
/// cannot round-trip.
///
/// Every timestamp this module puts on a signed row goes through here. One
/// call site left on `Utc::now()` reintroduces the divergence for exactly the
/// rows that site writes, and it would fail only on postgres — which is the
/// deployment least likely to be the one you tested.
fn now_micros() -> chrono::DateTime<chrono::Utc> {
    use chrono::SubsecRound as _;
    chrono::Utc::now().trunc_subsecs(6)
}

/// The canonical owner-binding scope set: identity + membership standing
/// (community + family seats) + serve, all infra-class, in sorted (canonical)
/// order. This is what [`emit_steward_binding`] stamps when the caller does not
/// narrow it (tighten-only: the owner may drop the family seat, etc.).
pub const OWNER_BINDING_INFRA_SCOPES: &[&str] = &[
    INFRA_HOLD_COMMUNITY_MEMBERSHIP,
    INFRA_HOLD_FAMILY_MEMBERSHIP,
    INFRA_NETWORK_PRESENCE,
    INFRA_SERVE,
];

/// The legacy unprefixed agency kinds (the pre-split Self-at-login act-on-behalf
/// vocabulary). On a node-key delegation these are agency and MUST be rejected
/// just as `agency:*` is — they are the unprefixed equivalents (CC 4.4.3.5).
/// Retained as the documented rejected vocabulary; the reject itself is now the
/// single "every token starts with `infra:`" predicate (persist's
/// `scopes_are_infra_only`, which these kinds fail), so this list is no longer a
/// separate admission branch (matches the substrate's own rationale).
#[allow(dead_code)]
const LEGACY_AGENCY_KINDS: &[&str] = &[
    "act_on_behalf",
    "message_io",
    "reason",
    "decide",
    "sub_delegation",
];

/// `delegation_purpose` recorded on an owner-binding `delegates_to` — "this user
/// is the responsible party for this node" (the CC 3.2 owner-binding intent).
/// Sourced from the substrate so the wire contract can never drift: persist keys
/// its single-owner gate + `owner_of` on this exact pair (its docs pin these to
/// be byte-identical to ours).
pub const OWNER_BINDING_PURPOSE: &str = crate::gone::persist::federation::types::owner_binding::PURPOSE;

/// `dimension` for the owner-binding `delegates_to` envelope. Versioned (`:v1`)
/// to satisfy the substrate's `require_version_segment` dimension gate. Sourced
/// from the substrate ([`owner_binding::DIMENSION`](ciris_persist::federation::types::owner_binding::DIMENSION))
/// — the exact string persist's `owner_of` / single-owner gate key on.
pub const DIMENSION_OWNER_BINDING: &str =
    crate::gone::persist::federation::types::owner_binding::DIMENSION;

// ─── The CC 1.13.5 verifier — infra-only scope gate ─────────────────────────

/// **The CC 1.13.5 verifier.** True iff EVERY scope is `infra:*` — i.e. the
/// scope set is conformant for a `node`-role delegate. Returns `false` (REJECT)
/// for:
///
/// - any `agency:*` scope (the brain-only class — forbidden on a node key),
/// - any legacy unprefixed agency kind (`act_on_behalf` / `message_io` /
///   `reason` / `decide` / `sub_delegation` — the pre-split agency vocabulary),
/// - any other non-`infra:` scope, and
/// - an **empty** scope set (a node binding must grant *some* infra scope; an
///   empty set is not an infra-only grant, it is no grant).
///
/// This makes "no agency for infra" cryptographic: a node-key `delegates_to`
/// literally cannot carry agency and still pass.
///
/// ## Substrate alignment (persist v9.0.0, CIRISPersist#236)
///
/// persist v9.0.0 now publishes `federation::admission::scopes_are_infra_only`
/// (`&HashSet<String> -> bool`) with semantics persist documents as EXACT to
/// ours (accept `infra:*`, reject `agency:*` + legacy agency kinds + empty +
/// other — the legacy-agency and other-prefix cases are subsumed by the single
/// "every token starts with `infra:`" predicate). We **compose** it rather than
/// duplicate the rule: this wrapper keeps our `&[String]` signature (the shape
/// our callers + the JCS scope array use) and trims each token before delegating
/// to the substrate predicate. The infra:*/agency:* split (CC 1.13.5) thus stays
/// enforced server-side AND is now the same predicate the substrate's
/// `check_node_agency_admission` gate applies at `put_attestation`.
pub fn scopes_are_infra_only(scopes: &[String]) -> bool {
    let set: std::collections::HashSet<String> =
        scopes.iter().map(|s| s.trim().to_owned()).collect();
    crate::gone::persist::federation::admission::scopes_are_infra_only(&set)
}

// ─── identity_type set membership (CC 3.4.7.1) ──────────────────────────────

/// True iff the stored free-form `identity_type` string (CC 3.4.7.1 — a SET,
/// stored as one text column on this substrate) contains the `role` token.
///
/// The substrate stores `identity_type` as a single exact-match column, so a
/// "set" is encoded as whitespace/comma-separated tokens.
///
/// ## Substrate alignment (persist v9.0.0)
///
/// persist v9.0.0 publishes `federation::types::identity_type::set_contains`
/// (the canonical §7.0.1 set membership the substrate's own node-agency +
/// owner-binding gates use). We **compose** it so producer + verifier parse the
/// set identically (e.g. the duplicate-token `"node,node"` robustness from
/// SecReview F1).
pub fn identity_type_contains(identity_type: &str, role: &str) -> bool {
    crate::gone::persist::federation::types::identity_type::set_contains(identity_type, role)
}

/// The scope set declared by a `delegates_to` envelope's `scope` field (bare
/// string OR array — the two wire shapes the substrate walk accepts). Used by
/// the WRITE-side validation gate ([`apply_signed_owner_binding`] /
/// [`build_owner_binding_envelope`]) to enforce CC 1.13.5 (`infra:*`-only) at
/// emit time; the READ-side owner-binding check defers entirely to the
/// substrate's [`Engine::steward_bindings_of`] (#249 Cut B).
fn scope_set_of(envelope: &serde_json::Value) -> Vec<String> {
    match envelope.get("scope") {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

// ─── Build + canonicalize the owner-binding envelope (the bytes the USER signs) ─

/// Build the CC 3.2 owner-binding `delegates_to(responsible_user → node)`
/// envelope (user → node, infra-only) — the `serde_json::Value` that is JCS-
/// canonicalized into the bytes the responsible party signs.
///
/// **Refuses to build an agency binding.** [`scopes_are_infra_only`] is asserted
/// FIRST; an `agency:*` (or legacy agency) scope is rejected before the envelope
/// is shaped — the CC 1.13.5 invariant on the *producer* side. The scope set is
/// sorted + deduped so the JCS bytes are deterministic for a given (user, node,
/// scope-set).
///
/// # This is the DIMENSION BODY, not the whole envelope
///
/// It carries what an owner-binding MEANS. It does not carry `asserted_at`, the
/// row id, or the typed-column mirror — those are stamped by
/// [`crate::attest::Emit::stamp`] on the way to the signature, because every one
/// of them must agree with a column and only the substrate knows the whole list.
///
/// It used to take `asserted_at` as a parameter, and that parameter was the
/// defect: whoever called this chose the instant, and whoever built the row chose
/// another one. persist v31 refuses the divergence (CIRISPersist#598), rightly —
/// a column no signature covers is a replay knob. The instant is now sampled
/// exactly once, inside the stamp, before the bytes exist.
///
/// The `scope` array is the shape the substrate delegation walk's
/// scope-containment predicate reads; `attesting_key_id` is the user (so the
/// walk resolves the user → node edge); `attested_key_id` is the node.
pub fn build_owner_binding_envelope(
    responsible_user_key_id: &str,
    node_key_id: &str,
    infra_scopes: &[String],
) -> Result<serde_json::Value, OwnershipError> {
    // CC 1.13.5: refuse to build an agency binding — the producer-side gate.
    if !scopes_are_infra_only(infra_scopes) {
        return Err(OwnershipError::AgencyScopeRefused);
    }
    // Canonical (sorted) scope set for deterministic JCS bytes.
    let mut scopes: Vec<String> = infra_scopes.to_vec();
    scopes.sort();
    scopes.dedup();

    Ok(serde_json::json!({
        "kind": "delegates_to",
        (paths::DIMENSION): DIMENSION_OWNER_BINDING,
        "attesting_key_id": responsible_user_key_id,
        "node_key_id": node_key_id,
        "delegation_purpose": OWNER_BINDING_PURPOSE,
        "scope": scopes,
    }))
}

/// JCS-canonicalize an owner-binding envelope into the exact bytes the user
/// signs (and the server re-derives in phase 2). This is the SAME
/// `ceg_produce_canonicalize` the attestation sign-path uses, so the client
/// never needs JCS: it signs the server-provided canonical bytes verbatim.
pub fn canonicalize_owner_binding_envelope(
    envelope: &serde_json::Value,
) -> Result<Vec<u8>, OwnershipError> {
    crate::gone::persist::verify::canonical::ceg_produce_canonicalize(envelope)
        .map_err(|e| OwnershipError::Canonicalize(e.to_string()))
}

// ─── Assemble + persist a USER-SIGNED owner-binding (phase 2) ────────────────

/// Assemble a [`SignedAttestation`] from a user-built `delegates_to` envelope
/// PLUS the responsible party's OWN hybrid signatures over its canonical bytes,
/// and persist it via `put_attestation` — so the stored owner-binding is
/// GENUINELY USER-SIGNED ([`is_steward_bound`] then reads a user-signed edge).
///
/// This is the principled fix for the prior node-attested-on-behalf binding:
/// the `scrub_*` fields carry the USER's `key_id` + the user's Ed25519 + ML-DSA-65
/// signatures (not the node engine's), so the responsible party cryptographically
/// asserts their own ownership. The caller MUST have already (a) re-canonicalized
/// the envelope to the same bytes the user signed, and (b) verified the user's
/// hybrid signature over those bytes against the user's registered pubkeys.
///
/// persist v9.0.0 (CC 5.3.2.4.3.1) NOW re-verifies the federation-tier hybrid
/// scrub signature at the `put_attestation` admission gate: it canonicalizes
/// `attestation_envelope` via `ceg_produce_canonicalize`, cross-checks
/// `SHA-256(canonical) == original_content_hash`, and Strict-`verify_hybrid`s
/// both halves against `scrub_key_id`'s registered pubkey. This path satisfies
/// that gate — the user signs `canonicalize_owner_binding_envelope(envelope)`
/// (the SAME `ceg_produce_canonicalize`) with `LocalSigner::sign_hybrid` (the
/// bound ML-DSA form), `original_content_hash = SHA-256(canonical)`, and
/// `scrub_key_id` = the user, whose hybrid pubkeys phase 1 registers. So the
/// user MUST be registered before this call (phase 1 registers them). Returns the
/// persisted attestation id.
///
/// ## cohort_scope is CHECKED here, not chosen here (CIRISPersist#643)
///
/// `cohort_scope` used to be pure row metadata this function stamped from the
/// claim — the receiving node deciding how widely the owner's ownership claim
/// would be published, with the owner's signature saying nothing about it.
/// persist v31 binds it into the signed mirror, so it now arrives already stated
/// by the owner and the `cohort_scope` argument becomes a CHECK: it must equal
/// what the owner signed, or the binding is refused. A receiver that silently
/// preferred its own value would be re-publishing someone else's claim to an
/// audience they never agreed to, and would in any case mint a row every peer
/// refuses.
///
/// The tier stays `federation` — the row is genuinely hybrid-signed and must keep
/// passing (and benefiting from) the federation-tier ingest re-verify; `local`
/// tier would BOTH skip that re-verify AND mean "private to the producing
/// occurrence", defeating the §10.1.4 self-replication this design needs. A
/// `self`-scoped binding self-replicates to the owner's other
/// `identity_occurrences` and is structurally invisible to the federation
/// (cohort `self`/`family` ⇒ no `holds_bytes`).
#[allow(clippy::too_many_arguments)]
pub async fn persist_user_signed_owner_binding(
    engine: &Engine,
    envelope: serde_json::Value,
    responsible_user_key_id: &str,
    node_key_id: &str,
    cohort_scope: &str,
    user_ed25519_sig_b64: &str,
    user_ml_dsa_65_sig_b64: &str,
) -> Result<String, OwnershipError> {
    // ── Re-open the row the owner signed ──────────────────────────────────────
    //
    // Every column comes back out of the signed envelope; nothing is re-decided
    // here. This function used to hand-roll a 21-field `Attestation` beside the
    // envelope and require the two to agree — the CIRISServer#402 class, and the
    // reason first-run claim broke four separate ways on v31.
    //
    // Adoption TRANSPORTS a claim; it does not test one. The binding check inside
    // `assemble` is tautological on an adopted row (the columns were read out of
    // the mirror), so the two real defences are the ones below and the caller's
    // signature verification — see [`crate::attest`].
    let adopted = crate::attest::Emit::adopt(&envelope)
        .map_err(|e| OwnershipError::Validation(e.to_string()))?;

    // ── Check the signed claims against what THIS node independently knows ────
    //
    // These are the checks that are NOT tautological: each compares a field the
    // owner signed against a fact this node holds on its own account. Without
    // them a perfectly-valid binding for a different node, a different owner, or
    // a wider audience would be adopted here purely because its signature checks
    // out.
    let mirror_says = |field: &str, signed: &str, ours: &str| {
        OwnershipError::Validation(format!(
            "owner-binding `{field}` is {signed:?} in the envelope the owner SIGNED, but this \
             node is applying it as {ours:?}. Refused rather than reconciled: the signed value is \
             the owner's statement and the local value is this node's, and silently preferring \
             either one is how a claim gets applied to something its owner never agreed to \
             (CIRISPersist#643)"
        ))
    };
    if adopted.attesting_key_id() != responsible_user_key_id {
        return Err(mirror_says(
            "attesting_key_id",
            adopted.attesting_key_id(),
            responsible_user_key_id,
        ));
    }
    if adopted.attested_key_id() != node_key_id {
        return Err(mirror_says(
            "attested_key_id",
            adopted.attested_key_id(),
            node_key_id,
        ));
    }
    if adopted.cohort_scope() != cohort_scope {
        return Err(mirror_says(
            "cohort_scope",
            adopted.cohort_scope(),
            cohort_scope,
        ));
    }
    if adopted.attestation_type() != attestation_type::DELEGATES_TO {
        return Err(mirror_says(
            "attestation_type",
            adopted.attestation_type(),
            attestation_type::DELEGATES_TO,
        ));
    }
    // The node must be able to revoke the binding that names it. A row conferring
    // authority over this node with this node absent from `subject_key_ids` is
    // authority nobody here can ever withdraw.
    if !adopted.subject_key_ids().iter().any(|k| k == node_key_id) {
        return Err(OwnershipError::Validation(format!(
            "owner-binding `subject_key_ids` {:?} does not name this node ({node_key_id}). \
             `subject_key_ids` is what grants revocation authority, so a binding that confers \
             authority over this node without naming it as a subject is authority this node can \
             never withdraw",
            adopted.subject_key_ids(),
        )));
    }

    // ── Assemble from the owner's OWN signature halves + store ────────────────
    let row = adopted
        .assemble_from_b64(user_ed25519_sig_b64, user_ml_dsa_65_sig_b64)
        .map_err(|e| OwnershipError::Validation(e.to_string()))?;
    let attestation_id = crate::attest::put(engine, row)
        .await
        .map_err(|e| OwnershipError::Persist(e.to_string()))?;

    tracing::info!(
        responsible_user = %responsible_user_key_id,
        node_key_id = %node_key_id,
        attestation_id = %attestation_id,
        cohort_scope = %cohort_scope,
        "persisted USER-SIGNED owner-binding delegates_to(user → node, infra:*) — \
         responsible party asserts own ownership (CC 3.2 / CC 1.13.5)"
    );
    Ok(attestation_id)
}

// ─── SUBSTRATE-NATIVE 1-phase owner-binding (build on the claiming node, ─────
//     apply on the node being claimed) ──────────────────────────────────────

/// A COMPLETE, already-owner-signed owner binding: the wire object the
/// claiming node hands the node being claimed in the `POST /v1/setup/root`
/// body (field `owner_binding`).
///
/// 0.6 (persist v62): the binding is ONE `ceg-row/2` row of the ownership
/// family (`delegates_to`, dimension `ownership:responsible_party:node:v1`,
/// `delegation_purpose = owner_binding`), drafted by persist
/// (`Engine::owner_binding_draft`) and signed with the person's composite key.
/// The earlier JSON envelope and its JCS hybrid signatures are gone. The
/// object carries:
///
/// - `attesting_key_id` — the person's identity-ref (`iss` of both statements);
/// - `key_record_statement_hex` — the person's self-signed `key:record`
///   (`COSE_Sign1`, hex), the founding row of the person's self roster. The
///   node being claimed admits it first, so the owner's key is live there;
/// - `statement_hex` — the owner's statement of the binding (`COSE_Sign1`,
///   hex). The node being claimed adds its own statement
///   (`Engine::submit_owner_binding`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedOwnerBinding {
    /// The person's identity-ref (`urn:ietf:params:oauth:ckt:sha-256:…`).
    pub attesting_key_id: String,
    /// The person's self-signed `key:record` statement, hex.
    pub key_record_statement_hex: String,
    /// The owner's statement of the owner binding, hex.
    pub statement_hex: String,
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn unhex(what: &str, s: &str) -> Result<Vec<u8>, OwnershipError> {
    hex::decode(s.trim())
        .map_err(|e| OwnershipError::Validation(format!("{what} is not hex: {e}")))
}

/// The person's identity-ref and key thumbprint (hex), from their composite
/// signer.
pub async fn person_key_of(
    signer: &LocalSigner,
) -> Result<(String, String), OwnershipError> {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| OwnershipError::Sign(format!("the person's composite key: {e}")))?;
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    Ok((ciris_verify_core::edition2::identity_ref(&kid), hex::encode(kid)))
}

/// Whether `st` is `iref`'s OWN record: a `key:record` the key issued for
/// itself (`sub` = `author` = `iss` = `iref`).
fn is_own_key_record(st: &[u8], iref: &str) -> bool {
    match ciris_persist::ask::rows::decode_statement(st) {
        Ok(r) => r.family == "key:record" && r.sub == iref && r.iss == iref && r.author.as_deref() == Some(iref),
        Err(_) => false,
    }
}

/// The record `iref` issued for itself, when this store holds one. Where a
/// key holds more than one (two alike first records, or a renewal), the
/// EARLIEST by its signed instant, then by row id, so every node answers with
/// the same record: the key's original. A claim sends it, `GET
/// /v1/federation/key-record` serves it, and `identity key-record` writes it
/// beside a keyset, where it outlives any one node.
pub async fn held_own_key_record(engine: &Engine, iref: &str) -> Option<Vec<u8>> {
    let held = engine
        .federation_directory()
        .edition2_statements_about("key:record", iref)
        .await
        .ok()?;
    held.into_iter()
        .filter(|st| is_own_key_record(st, iref))
        .filter_map(|st| {
            let r = ciris_persist::ask::rows::decode_statement(&st).ok()?;
            Some(((r.asserted_at_ms, r.row_id.0), st))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, st)| st)
}

/// The person's identity reference from their signer.
///
/// # Errors
/// The signer's composite key cannot be read.
pub async fn person_iref(signer: &LocalSigner) -> Result<String, OwnershipError> {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| OwnershipError::Sign(format!("the person's composite key: {e}")))?;
    Ok(ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&key)))
}

/// **The person's own `key:record`, never minted here.** A person's first
/// record is made once, when their identity is created
/// ([`mint_genesis_key_record`], which only identity creation can call). Every
/// other act reuses it: the one this store holds, else the one carried beside
/// the key (`<alias>.key_record`, [`crate::identity::read_carried_key_record`])
/// or fetched from the node being claimed (`carried`), which is checked to be
/// this key's own record and put through the door.
///
/// Minting here is what made two first records of one key on 2026-12-18: the
/// claim CLI drafts in an empty in-memory store, found no record, and signed a
/// new one beside the person's existing record, and persist then read the
/// person's self roster as undecided on every node that held both.
///
/// # Errors
/// [`OwnershipError::NoKeyRecord`] when no record is held or carried; a
/// carried record that is not this key's own; the door's refusal.
pub async fn person_key_record(
    engine: &Engine,
    signer: &LocalSigner,
    carried: Option<&[u8]>,
) -> Result<(String, Vec<u8>), OwnershipError> {
    let iref = person_iref(signer).await?;
    if let Some(st) = held_own_key_record(engine, &iref).await {
        return Ok((iref, st));
    }
    let Some(st) = carried else {
        return Err(OwnershipError::NoKeyRecord(format!(
            "no key:record of {iref} is held here or carried with the key; a person's first record is \
             made only when their identity is created. Put it beside the key as <alias>.key_record \
             (`ciris-server identity key-record`), or claim a node that already holds it"
        )));
    };
    if !is_own_key_record(st, &iref) {
        return Err(OwnershipError::Validation(format!(
            "the carried key:record is not {iref}'s own record (sub, author and signer must all be the key)"
        )));
    }
    engine
        .put_edition2_statement(st, None)
        .await
        .map_err(|e| OwnershipError::Persist(format!("the person's key:record: {e}")))?;
    crate::mesh_runtime::wake_store().await;
    Ok((iref, st.to_vec()))
}

/// **Sign a person's FIRST `key:record`** (the founding row of their self
/// roster): persist drafts it (`ceremony::key_record_draft`, identity set
/// `user`, no end) and the person's key signs it. Nothing is stored here.
/// Only identity creation holds a [`crate::identity::GenesisMint`]
/// (`identity::mint_user_identity`, which writes the result beside the key as
/// `<alias>.key_record`), so no other path can make a second first record of
/// a key.
///
/// # Errors
/// The draft or the signature.
pub async fn sign_genesis_key_record(
    signer: &LocalSigner,
    _genesis: crate::identity::GenesisMint,
) -> Result<(String, Vec<u8>), OwnershipError> {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| OwnershipError::Sign(format!("the person's composite key: {e}")))?;
    let iref = ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&key));
    let draft = ciris_persist::ceremony::key_record_draft(&key, &["user"], now_ms(), None, None)
        .map_err(|e| OwnershipError::Validation(format!("the person's key:record draft: {e}")))?;
    let sig = signer
        .sign_composite(&draft.sig_structure)
        .await
        .map_err(|e| OwnershipError::Sign(e.to_string()))?;
    Ok((iref, draft.assemble(sig)))
}

/// The `cohort_scope` word a caller states → persist's [`BindingScope`]
/// (62.0.3). The id-bearing scopes have no owner-binding caller.
fn binding_scope_of(
    cohort_scope: &str,
) -> Result<ciris_persist::ask::produce::BindingScope<'static>, OwnershipError> {
    use ciris_persist::ask::produce::BindingScope as B;
    Ok(match cohort_scope {
        "self" => B::SelfScope,
        "federation" => B::Federation,
        "species" => B::Species,
        "biosphere" => B::Biosphere,
        other => {
            return Err(OwnershipError::Validation(format!(
                "owner binding: cohort_scope {other:?} is not one an owner binding is placed at here \
                 (self, federation, species, biosphere)"
            )))
        }
    })
}

/// **Claiming side.** The person's key record (held on `engine`, never
/// minted: [`person_key_record`]; a caller drafting in a scratch store puts
/// the record carried beside the key there first) and the owner's statement
/// of the binding of `node_key_id`:
/// persist drafts it (`Engine::owner_binding_draft`), the person's key signs
/// it. persist 62.0.3 places the binding where the caller says
/// (`cohort_scope`, REQUIRED: Verify refuses a binding that states none).
/// A scope that needs an id (`community`, `affiliations`, `family`) is
/// refused here: no caller binds a node to one.
///
/// # Errors
/// A non-`infra:*` scope list; the draft or signature.
pub async fn build_signed_owner_binding(
    engine: &Engine,
    user_signer: &LocalSigner,
    node_key_id: &str,
    infra_scopes: &[String],
    cohort_scope: &str,
) -> Result<SignedOwnerBinding, OwnershipError> {
    if !scopes_are_infra_only(infra_scopes) {
        return Err(OwnershipError::AgencyScopeRefused);
    }
    let at = binding_scope_of(cohort_scope)?;
    let (iref, key_record) = person_key_record(engine, user_signer, None).await?;
    let (_, kid_hex) = person_key_of(user_signer).await?;
    let mut scopes = infra_scopes.to_vec();
    scopes.sort();
    scopes.dedup();
    let draft = engine
        .owner_binding_draft(node_key_id, &scopes, &iref, &kid_hex, &at, None, now_ms())
        .await
        .map_err(|e| OwnershipError::Validation(format!("owner_binding_draft: {e}")))?;
    let sig = user_signer
        .sign_composite(&draft.sig_structure)
        .await
        .map_err(|e| OwnershipError::Sign(e.to_string()))?;
    Ok(SignedOwnerBinding {
        attesting_key_id: iref,
        key_record_statement_hex: hex::encode(key_record),
        statement_hex: hex::encode(draft.assemble(sig)),
    })
}

/// The outcome of [`apply_signed_owner_binding`]: the responsible user and the
/// persisted owner-binding row id, so the caller can bind ROOT to the user.
#[derive(Debug, Clone)]
pub struct AppliedOwnerBinding {
    /// The responsible user's identity-ref ROOT is bound to.
    pub responsible_user_key_id: String,
    /// The owner binding's row id (64 hex).
    pub attestation_id: String,
}

/// **Verify an owner binding without applying it**: the statement's shape
/// against THIS node (persist's pure `check_owner_binding_statement`: a
/// `delegates_to` of the ownership family about this node, authored by
/// `attesting_key_id`, at `federation`, `infra:*` scope only). The signature
/// is checked by the door at apply, against the key record it carries.
///
/// # Errors
/// [`OwnershipError::Validation`] naming what is wrong.
pub fn verify_signed_owner_binding(
    this_node_key_id: &str,
    _policy: HybridPolicy,
    binding: &SignedOwnerBinding,
) -> Result<(), OwnershipError> {
    let statement = unhex("owner_binding.statement_hex", &binding.statement_hex)?;
    unhex("owner_binding.key_record_statement_hex", &binding.key_record_statement_hex)?;
    ciris_persist::federation::self_at_login::check_owner_binding_statement(
        &statement,
        &binding.attesting_key_id,
        this_node_key_id,
        &[],
    )
    .map_err(|e| OwnershipError::Validation(e.to_string()))
}

/// **Receiving side (the node being claimed).** Admit the person's key record
/// (the door; a held one is not new), then the owner's statement of the
/// binding through `Engine::submit_owner_binding`, which adds THIS node's own
/// statement (iss = the row's `sub`). Persist presents the binding only once
/// it holds both; this reads it back (`Engine::node_owner_binding`) and
/// refuses unless it names the person.
///
/// # Errors
/// Shape ([`verify_signed_owner_binding`]); the door's refusals
/// ([`OwnershipError::Verify`] for a statement persist refuses).
pub async fn apply_signed_owner_binding(
    engine: &Engine,
    this_node_key_id: &str,
    _cohort_scope: &str,
    policy: HybridPolicy,
    binding: &SignedOwnerBinding,
) -> Result<AppliedOwnerBinding, OwnershipError> {
    verify_signed_owner_binding(this_node_key_id, policy, binding)?;
    // A NODE THAT READS AN OWNER TAKES A BINDING FROM THAT OWNER ONLY, and
    // this is asked before anything is written. A node can read an owner
    // while its claim route is still armed: a claim that seated the binding
    // and failed before the ROOT record (registry-us, 0.7.2 then 0.7.3,
    // 2026-12-19). Until 0.7.4 a claim there by ANOTHER key put that person's
    // key record and binding first, and only the read-back below refused it
    // ("persist names another owner"): the refusal was right and the rival
    // rows stayed. The same owner goes on: its binding is admitted again and
    // reads the same.
    if let Some(owner) = node_owner(engine, this_node_key_id).await.map_err(OwnershipError::Persist)? {
        if owner != binding.attesting_key_id {
            return Err(OwnershipError::OwnedByAnother {
                owner,
                claimant: binding.attesting_key_id.clone(),
            });
        }
    }
    let key_record = unhex("owner_binding.key_record_statement_hex", &binding.key_record_statement_hex)?;
    let statement = unhex("owner_binding.statement_hex", &binding.statement_hex)?;
    // The node's own voice is added only by an engine whose key IS the
    // binding's `sub` (persist `submit_owner_binding`). On a split home the
    // engine handed in is the agent's; submit through the node-signed one.
    let node_engine = crate::node_key::node_engine(engine).map_err(OwnershipError::Persist)?;
    let engine = &node_engine;
    // The owner's record this node already holds stands; a second first
    // record of the same key is not admitted beside it (2026-12-18: a claim
    // that brought a freshly minted record left the owner's self roster
    // undecided on every node that held both). Only a record that is the
    // key's own is put, and only when none is held.
    if held_own_key_record(engine, &binding.attesting_key_id).await.is_some() {
        tracing::info!(owner = %binding.attesting_key_id, "claim: the owner's key:record is already held; the claim's copy is not admitted");
    } else if !is_own_key_record(&key_record, &binding.attesting_key_id) {
        return Err(OwnershipError::Validation(format!(
            "the claim's key:record is not {}'s own record",
            binding.attesting_key_id
        )));
    } else {
        engine
            .put_edition2_statement(&key_record, None)
            .await
            .map_err(|e| OwnershipError::Verify(format!("the owner's key:record: {e}")))?;
    }
    let out = engine
        .submit_owner_binding(&statement)
        .await
        .map_err(|e| OwnershipError::Verify(format!("submit_owner_binding: {e}")))?;
    crate::mesh_runtime::wake_store().await;
    if let ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome::Waiting {
        row_id,
        reason,
        detail,
    } = &out
    {
        // v62.0.0: a held row names the rows it lacks (`detail`, comma-
        // separated row ids; `reason` `waits_on_rows`). Surface them.
        let lacks: Vec<&str> = detail.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        tracing::warn!(row = %row_id, reason = %reason, lacks = ?lacks, "owner binding held, not seated");
        return Err(OwnershipError::Held {
            token: held_token_of(reason, detail),
            detail: format!(
                "the owner binding {row_id} is held, not seated ({reason}); it lacks {} row(s): [{}]",
                lacks.len(),
                lacks.join(", ")
            ),
        });
    }
    match node_owner(engine, this_node_key_id).await {
        Ok(Some(o)) if o == binding.attesting_key_id => {}
        other => {
            return Err(OwnershipError::Persist(format!(
                "the owner binding was seated but persist names another owner: {other:?}"
            )))
        }
    }
    tracing::info!(
        owner = %binding.attesting_key_id,
        node = %this_node_key_id,
        row_id = %out.row_id(),
        "owner binding held with both statements (owner's and node's)"
    );
    Ok(AppliedOwnerBinding {
        responsible_user_key_id: binding.attesting_key_id.clone(),
        attestation_id: out.row_id().to_owned(),
    })
}

/// How old a repeat claim's binding statement may be (CIRISServer#1043): the
/// command line drafts it at the moment it claims, so a statement older than
/// this was not made for this claim. A little skew ahead is allowed.
const REPEAT_CLAIM_MAX_AGE_MS: u64 = 15 * 60 * 1000;
const REPEAT_CLAIM_MAX_SKEW_MS: u64 = 5 * 60 * 1000;

/// **The owner's claim, sent again, finishes the first run and writes
/// nothing** (CIRISServer#1043).
///
/// A claim can seat the owner binding and fail before the node makes its
/// ROOT record; the owner's claim again finishes it. Until 0.7.7 that repeat
/// went through [`apply_signed_owner_binding`], and because the command line
/// drafts a new binding each run (a later `asserted_at`, another row), every
/// repeat left a second, permanent owner binding that said nothing new.
///
/// `Ok(None)`: the node reads no owner, so this is a first claim; apply it.
/// `Ok(Some(_))`: the node already reads the claimant as its owner, and the
/// claim's binding statement proves the claimant holds the owner's key: it
/// is about this node (shape, [`verify_signed_owner_binding`]), its signature
/// verifies under the owner's key record this node holds, and it is recent.
/// Nothing is written (no key record, no binding); the answer names the
/// owner binding the node already holds, as a first claim names its own.
///
/// # Errors
/// [`OwnershipError::OwnedByAnother`] for another person's claim (nothing
/// written, as [`apply_signed_owner_binding`] refuses it); the shape;
/// [`OwnershipError::Verify`] when the statement is not the owner's own
/// signature or is stale; a directory read.
pub async fn owners_repeat_claim(
    engine: &Engine,
    this_node_key_id: &str,
    policy: HybridPolicy,
    binding: &SignedOwnerBinding,
) -> Result<Option<AppliedOwnerBinding>, OwnershipError> {
    verify_signed_owner_binding(this_node_key_id, policy, binding)?;
    let Some(owner) = node_owner(engine, this_node_key_id).await.map_err(OwnershipError::Persist)? else {
        return Ok(None);
    };
    if owner != binding.attesting_key_id {
        return Err(OwnershipError::OwnedByAnother {
            owner,
            claimant: binding.attesting_key_id.clone(),
        });
    }
    // The owner's key, from the record this node holds (never the copy the
    // claim brings: that is what is being proved).
    let record = held_own_key_record(engine, &owner).await.ok_or_else(|| {
        OwnershipError::Verify(format!(
            "this node reads {owner} as its owner and holds no key record of theirs to check the claim against"
        ))
    })?;
    let key = ciris_persist::ask::rows::decode_statement(&record)
        .ok()
        .and_then(|r| ciris_verify_core::edition2::keys::check_key_record(&r.payload).ok())
        .map(|rec| rec.key)
        .ok_or_else(|| OwnershipError::Verify(format!("the held key record of {owner} does not read")))?;
    let statement = unhex("owner_binding.statement_hex", &binding.statement_hex)?;
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(ciris_verify_core::edition2::thumbprint(&key), key);
    let row = match ciris_verify_core::edition2::verify_row_statement(&statement, &keys) {
        ciris_verify_core::edition2::Verdict::Valid(row) => row,
        ciris_verify_core::edition2::Verdict::Invalid(i) => {
            return Err(OwnershipError::Verify(format!(
                "the repeat claim's owner binding is not the owner's signature: {i:?}"
            )))
        }
        ciris_verify_core::edition2::Verdict::Waiting { .. } => {
            return Err(OwnershipError::Verify(format!(
                "the repeat claim's owner binding is not signed by the key of {owner}'s record held here"
            )))
        }
    };
    if row.iss != owner || row.sub != this_node_key_id {
        return Err(OwnershipError::Verify(format!(
            "the repeat claim's owner binding is by {} about {}, not by {owner} about this node",
            row.iss, row.sub
        )));
    }
    let now = now_ms();
    if row.asserted_at.saturating_add(REPEAT_CLAIM_MAX_AGE_MS) < now
        || row.asserted_at > now.saturating_add(REPEAT_CLAIM_MAX_SKEW_MS)
    {
        return Err(OwnershipError::Verify(format!(
            "the repeat claim's owner binding was signed at {} ms, not within {} minutes of now: \
             claim again from the owner's key",
            row.asserted_at,
            REPEAT_CLAIM_MAX_AGE_MS / 60_000
        )));
    }
    // The owner binding the node holds: the owner's own statement about this
    // node in the ownership family (an in-room binding is a room's delivery
    // row, not the node's owner), the earliest, so every repeat names the same.
    let family = ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY);
    let held = engine
        .federation_directory()
        .edition2_statements_about(&family, this_node_key_id)
        .await
        .map_err(|e| OwnershipError::Persist(format!("read the owner bindings of {this_node_key_id}: {e}")))?;
    let attestation_id = held
        .iter()
        .filter(|st| crate::room_binding::in_room_binding_of(st).is_none())
        .filter_map(|st| ciris_persist::ask::rows::decode_statement(st).ok())
        .filter(|r| r.iss == owner && r.author.as_deref() == Some(owner.as_str()))
        .map(|r| (r.asserted_at_ms, r.row_id))
        .min()
        .map(|(_, id)| id.hex())
        .ok_or_else(|| {
            OwnershipError::Persist(format!(
                "this node reads {owner} as its owner and holds no owner binding of theirs to name"
            ))
        })?;
    tracing::info!(
        owner = %owner,
        node = %this_node_key_id,
        owner_binding = %attestation_id,
        "claim: the owner's repeat claim verifies against the owner's held key record; nothing written \
         (the first run's owner binding stands)"
    );
    Ok(Some(AppliedOwnerBinding {
        responsible_user_key_id: owner,
        attestation_id,
    }))
}

/// **The owner of this node also owns the agent that runs on it** (split
/// home). Persist 62.0.5 reads an agent's owner from the ownership rows about
/// the AGENT key itself (`ask::consent`), and a claim binds only the node
/// key. So with the owner's pen open, the owner states the binding of the
/// agent key (same producer and scopes as the node's, at `self`), and the
/// AGENT's engine adds its voice (`submit_owner_binding` voices exactly when
/// the engine's key is the statement's `sub`).
///
/// Refused unless `owner_signer` is a key of the person who owns this node: the
/// person's own, or the key of a device of theirs.
/// `Ok(false)`: nothing owed (no split, or the agent is already owned).
///
/// # Errors
/// Not the node's owner; the draft, the signature, or the door.
pub async fn ensure_agent_owned(
    agent_engine: &Engine,
    owner_signer: &LocalSigner,
) -> Result<bool, OwnershipError> {
    let node = crate::node_key::this_node_id(agent_engine)
        .await
        .map_err(|e| OwnershipError::Persist(e.to_string()))?;
    bind_agent(agent_engine, &node, owner_signer).await.map(|row| row.is_some())
}

/// [`ensure_agent_owned`] on the node `node`: the row that binds the agent,
/// where one was written.
///
/// # Errors
/// As [`ensure_agent_owned`].
pub(crate) async fn bind_agent(
    agent_engine: &Engine,
    node: &str,
    owner_signer: &LocalSigner,
) -> Result<Option<String>, OwnershipError> {
    let agent = agent_engine
        .local_derived_key_id()
        .await
        .map_err(|e| OwnershipError::Persist(format!("the agent's key id: {e}")))?;
    if agent == node {
        return Ok(None);
    }
    let dir = agent_engine.federation_directory();
    if node_owner(agent_engine, &agent).await.map_err(OwnershipError::Persist)?.is_some() {
        return Ok(None);
    }
    let owner = node_owner(agent_engine, node)
        .await
        .map_err(OwnershipError::Persist)?
        .ok_or_else(|| OwnershipError::Validation("this node has no owner: claim it first".into()))?;
    // A device added later signs as its person, with its own key.
    let (kid, iss) = ciris_persist::federation::edition2::produce::signer_pen(dir.as_ref(), owner_signer, false)
        .await
        .map_err(|e| OwnershipError::Sign(format!("who the key signs as: {e}")))?;
    if !crate::auth::verify::signer_is_owner(agent_engine, &iss, &owner).await {
        return Err(OwnershipError::Validation(format!(
            "{iss} is not a key of {owner}, the owner of this node: only the node's owner \
             states the ownership of its agent"
        )));
    }
    let statement = agent_binding_statement(agent_engine, owner_signer, (kid, &iss), &agent).await?;
    take_agent_binding(agent_engine, &agent, &statement).await.map(Some)
}

/// The owner's word that `agent` is theirs: an owner binding of its key at
/// `self`, signed with `owner_signer` under the pen `(kid, iss)`. Nothing is
/// stored: it counts once the agent's engine has added its own word
/// ([`take_agent_binding`]).
///
/// # Errors
/// The draft or the signature.
pub(crate) async fn agent_binding_statement(
    engine: &Engine,
    owner_signer: &LocalSigner,
    (kid, iss): ([u8; 32], &str),
    agent: &str,
) -> Result<Vec<u8>, OwnershipError> {
    let scopes: Vec<String> = OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    let draft = engine
        .owner_binding_draft(
            agent,
            &scopes,
            iss,
            &hex::encode(kid),
            &binding_scope_of(cohort_scope::SELF)?,
            None,
            now_ms(),
        )
        .await
        .map_err(|e| OwnershipError::Validation(format!("owner_binding_draft (agent key): {e}")))?;
    let sig = owner_signer
        .sign_composite(&draft.sig_structure)
        .await
        .map_err(|e| OwnershipError::Sign(e.to_string()))?;
    Ok(draft.assemble(sig))
}

/// Put the owner's binding of `agent`, the key `agent_engine` signs with, and
/// the agent's own word beside it. The row, once it counts.
///
/// # Errors
/// The door's refusal; [`OwnershipError::Held`] for a row that is kept and does
/// not count.
pub(crate) async fn take_agent_binding(
    agent_engine: &Engine,
    agent: &str,
    statement: &[u8],
) -> Result<String, OwnershipError> {
    use ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome;
    let out = agent_engine
        .submit_owner_binding(statement)
        .await
        .map_err(|e| OwnershipError::Verify(format!("submit_owner_binding (agent key): {e}")))?;
    crate::mesh_runtime::wake_store().await;
    if let VoiceOutcome::Waiting { row_id, reason, detail } = &out {
        return Err(OwnershipError::Held {
            token: held_token_of(reason, detail),
            detail: format!("the owner binding {row_id} of the agent key is held, not seated ({reason}): {detail}"),
        });
    }
    let owner = node_owner(agent_engine, agent).await.map_err(OwnershipError::Persist)?;
    let row = out.row_id().to_string();
    tracing::info!(owner = owner.as_deref().unwrap_or("nobody"), agent = %agent, row_id = %row, "the node's owner owns its agent (owner binding of the agent key, voiced by the agent)");
    Ok(row)
}

/// v62.0.0: **who owns `node`**, the kernel's owner reading
/// (`ask::seats::owner_reading`) over the node's held owner-binding rows
/// (`rows_about_in_family` over the ownership family). Persist retired
/// `node_owner_binding` (`Unsupported`) in 62.0. `None`: no live owner.
///
/// # Errors
/// A directory read, or the reading waits on rows not held (named).
pub async fn node_owner(engine: &Engine, node: &str) -> Result<Option<String>, String> {
    let read = node_owner_in(engine.federation_directory().as_ref(), node).await;
    // Only for THIS node's own key: what it last confirmed about itself.
    if crate::node_key::wire_identity() != Some(node) {
        return read;
    }
    match read {
        Ok(owner) => {
            last_confirmed_owner::remember(node, owner.as_deref());
            Ok(owner)
        }
        // "Waiting" is not an answer. Persist's reading waits for the whole
        // node while any row in the owner's lane is held without its author's
        // statement (CIRISPersist#1315), and that row need not be about this
        // node at all: a device added by code read its owner, then refused a
        // batch of the owner's rows, held one in a single voice, and read as
        // unowned from then on, every owner route 403 (Client 12-06). The
        // owner this node last confirmed stands until the reading answers
        // again; `is_steward_bound` still checks revocations.
        Err(e) if is_wait(&e) => match last_confirmed_owner::get(node) {
            Some(o) => {
                if last_confirmed_owner::warn_now() {
                    tracing::warn!(node = %node, owner = %o, error = %e,
                        "owner reading: waiting; the owner last confirmed on this node stands (said at most once a minute)");
                }
                Ok(Some(o))
            }
            None => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// [`node_owner`] over a directory. The 0.6 answer to persist's retired
/// `admission::owner_of` (Unsupported on 62): same arguments and error type,
/// so every 0.5 caller moves without changing shape.
///
/// # Errors
/// As [`node_owner`], as `federation::Error::Backend`.
pub async fn owner_of<D>(dir: &D, node: &str) -> Result<Option<String>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    node_owner_in(dir, node).await.map_err(crate::gone::persist::federation::Error::Backend)
}

/// Every node `person` owns, by the 0.6 owner reading: the ownership rows
/// `person` signed, each node they are about, kept when that node's owner
/// reading names `person`. Replaces persist's retired
/// `admission::nodes_owned_by` (Unsupported on 62).
///
/// An AGENT of theirs is no node ([`agents_owned_by`]): its key has no route, no
/// link and no rooms. Listed here it was "another device" of its owner's: a
/// first device waited an hour for its chats.
///
/// # Errors
/// A directory read, as `federation::Error::Backend`.
pub async fn nodes_owned_by<D>(dir: &D, person: &str) -> Result<Vec<String>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    owned_by(dir, person, Some(false)).await
}

/// Every agent key `person` owns (CC 3.3.6), by the same reading: one for each
/// home an agent of theirs runs in. Which of them are one agent
/// [`crate::agent_places::agents_of`] says.
///
/// # Errors
/// As [`nodes_owned_by`].
pub async fn agents_owned_by<D>(dir: &D, person: &str) -> Result<Vec<String>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    owned_by(dir, person, Some(true)).await
}

/// Every key `person` owns: their nodes and their agents.
///
/// # Errors
/// As [`nodes_owned_by`].
pub async fn keys_owned_by<D>(dir: &D, person: &str) -> Result<Vec<String>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    owned_by(dir, person, None).await
}

/// The keys `person` owns: their agents, their nodes, or both (`None`).
async fn owned_by<D>(
    dir: &D,
    person: &str,
    agents: Option<bool>,
) -> Result<Vec<String>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    use crate::gone::persist::federation::Error as FedError;
    let subs = owner_binding_candidates(dir, person).await?;
    let mut out = Vec::new();
    for key in subs {
        // Without a key's record this node cannot tell what it is, nor that it
        // took part in the binding, and the owner reading of it waits. That
        // failed the whole list: on a device just added, the binding of an agent
        // on another device comes before the agent's key record. Such a key is
        // in no list until its record is here.
        let Some(is_agent) = agent_or_node(dir, &key).await? else {
            continue;
        };
        if agents.is_some_and(|wanted| wanted != is_agent) {
            continue;
        }
        if node_owner_in(dir, &key).await.map_err(FedError::Backend)?.as_deref() == Some(person) {
            out.push(key);
        }
    }
    Ok(out)
}

/// Whether `key`'s record says it is an agent's and not a node's. A key whose
/// record is not held is not known to be one.
///
/// # Errors
/// A directory read.
pub async fn is_agent_key<D>(dir: &D, key: &str) -> Result<bool, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    Ok(agent_or_node(dir, key).await?.unwrap_or(false))
}

/// The same; `None` where the key's record is not held.
async fn agent_or_node<D>(dir: &D, key: &str) -> Result<Option<bool>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    let record = dir.lookup_public_key(key).await?;
    Ok(record.map(|r| {
        let types = identity_type::parse_set(&r.identity_type);
        types.contains(&identity_type::AGENT) && !types.contains(&identity_type::NODE)
    }))
}

/// Whether the error of an owner reading ([`node_owner`], [`owner_of`]) says
/// that rows it needs are still to come, and not that it failed.
pub(crate) fn is_wait(error: &str) -> bool {
    error.contains("owner_reading: waiting on")
}

/// The nodes and agents a held owner binding in `person`'s name NAMES,
/// whichever of their keys signed it: candidates only. Whether `person` owns
/// one is persist's reading ([`nodes_owned_by`]), which can wait on a row this
/// node does not hold yet; a caller that must go and get that row (by linking
/// to the node) starts from these.
///
/// # Errors
/// The directory read failed.
pub async fn owner_binding_candidates<D>(
    dir: &D,
    person: &str,
) -> Result<std::collections::BTreeSet<String>, crate::gone::persist::federation::Error>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    use crate::gone::persist::federation::Error as FedError;
    let family = ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY);
    // By the store's index of who wrote what in a family. Until 0.7.7 this
    // read a scan of the whole store, strangers' public rows included: every
    // row read and decoded at the first ask after a start, and the scan
    // carried forward at every change, for a person's handful of bindings.
    // Then it read what the person's FIRST key signed, and a binding a further
    // device of theirs signs in their name (an agent's, on a device added by
    // code: `bind_agent`) was in no list.
    let signed = dir.edition2_rows_authored_in_family(&family, person).await?;
    let heads = ciris_persist::ask::rows::heads(dir, &signed)
        .await
        .map_err(|e| FedError::Backend(format!("heads: {e}")))?;
    Ok(heads.values().filter(|h| h.family == family).map(|h| h.sub.clone()).collect())
}

async fn node_owner_in<D>(dir: &D, node: &str) -> Result<Option<String>, String>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY);
    let ids = ciris_persist::ask::rows::rows_about_in_family(dir, &family, node)
        .await
        .map_err(|e| format!("rows_about_in_family(ownership): {e}"))?;
    // 0.6 rev 10: a room key's IN-ROOM owner binding of this node (placed in
    // a community) is the room's delivery row, not the node's owner: it is
    // left out of the owner reading, which would otherwise see two owners.
    //
    // A row this node holds NO statement of is left out too. It is not
    // evidence of an owner (there is no signature to read), and persist's
    // reading answers "waiting" for the whole node while one is in the set:
    // a device added by code held its owner binding, then a device row
    // addressed to one of the person's contacts arrived without its author's
    // statement, and the device read as unowned from then on, every owner
    // route 403 (Client 12-06). When the statement arrives the row is read.
    // The same holds for a row held only in a voice that is not its author's.
    let mut owned = Vec::with_capacity(ids.len());
    for id in ids {
        let voices = dir.edition2_voices(&id).await.unwrap_or_default();
        let Some(first) = voices.first() else { continue };
        if crate::room_binding::in_room_binding_of(first).is_some() {
            continue;
        }
        // CIRISServer#1092: a binding a reset of this home ended is no owner
        // here, from the moment the reset signed its end: it may come back
        // over the mesh before the end concludes at the door, and the node
        // must not read as owned meanwhile.
        if crate::owner_binding_ends::is_ended(&id) {
            continue;
        }
        // Held in a voice that is not its author's (the node's own second
        // voice, say, while the author's statement can't be fetched because
        // its node is away): persist presents a row by the statement whose
        // `iss` is the row's author, and has none to present.
        let rows: Vec<_> = voices
            .iter()
            .filter_map(|st| ciris_persist::ask::rows::decode_statement(st).ok())
            .collect();
        let author = rows.iter().find_map(|r| r.author.clone());
        if let Some(a) = author {
            if !rows.iter().any(|r| r.iss == a) {
                continue;
            }
        }
        owned.push(id);
    }
    let ids = owned;
    if ids.is_empty() {
        return Ok(None);
    }
    // Every request of the owner asks who owns this node, and the reading
    // gathers and concludes the owner's whole key lane. It is a function of
    // the held statements, of the bindings asked about and of this device's
    // own keys: read again when one of those changed, and never otherwise.
    static KEPT: std::sync::LazyLock<crate::shared_read::KeptReadings<Option<String>>> =
        std::sync::LazyLock::new(crate::shared_read::KeptReadings::default);
    let own = crate::rooms::own_keys();
    let of = format!("{node} {} {own:?}", ids.iter().map(|i| i.hex()).collect::<Vec<_>>().join(","));
    let whom = node.to_owned();
    let read = async {
        let read = |over: Vec<ciris_persist::federation::edition2::names::RowId>| {
            let (whom, own) = (&whom, own.as_ref());
            async move {
                ciris_persist::ask::seats::owner_reading(dir, whom, &over, ciris_persist::ask::seats::Reader::of_keys(own))
                    .await
                    .map(|r| r.owner)
                    .map_err(|e| format!("owner_reading: {e}"))
            }
        };
        let waits = match read(ids.clone()).await {
            Err(e) => e,
            owner => return owner,
        };
        // A binding only its author signed waits for the node's voice, for ever
        // where the node never gives it: claiming a node from one's own device
        // leaves such a second one here. Once its author ENDED it there is nothing
        // to wait for, and it no longer keeps the others from being read. Without
        // this one released server emptied the person's whole list of devices, on
        // the device that released it (2026-12-28).
        let ended = ended_by_their_author(dir, whom.as_str(), &family).await;
        let over: Vec<_> = ids.iter().copied().filter(|id| !ended.contains(id)).collect();
        match over.len() {
            0 => Ok(None),
            n if n < ids.len() => read(over).await,
            _ => Err(waits),
        }
    };
    KEPT.get(dir, &of, read).await
}

/// The bindings of `node` that their own author ended, as this store's rows say
/// it: named as the target of a withdrawal, or as the head of a revocation of the
/// node's key, by whoever authored the binding.
async fn ended_by_their_author<D>(dir: &D, node: &str, family: &str) -> std::collections::BTreeSet<ciris_persist::federation::edition2::names::RowId>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    use ciris_persist::ask::rows::decode_statement;
    let mut held = dir.edition2_statements_about(family, node).await.unwrap_or_default();
    held.extend(dir.edition2_statements_about("key:revocation", node).await.unwrap_or_default());
    let rows: Vec<_> = held.iter().filter_map(|st| decode_statement(st).ok()).collect();
    let author_of: std::collections::BTreeMap<_, _> =
        rows.iter().filter(|r| r.row_type == "delegates_to").filter_map(|r| Some((r.row_id, r.author.clone()?))).collect();
    let mut out = std::collections::BTreeSet::new();
    for r in &rows {
        let role = match (r.row_type.as_str(), r.family.as_str()) {
            ("withdraws", _) => "target",
            (_, "key:revocation") => "head",
            _ => continue,
        };
        for n in r.names.iter().filter(|n| n.role == role) {
            if r.author.is_some() && author_of.get(&n.row) == r.author.as_ref() {
                out.insert(n.row);
            }
        }
    }
    out
}

/// Persist's owner reading of `node` over exactly `bindings`, with nothing
/// left out here (CIRISServer#1092: whether the ends a reset signed have
/// concluded at the door, `owner_binding_ends::concluded`).
///
/// # Errors
/// The reading fails or waits (named).
pub async fn owner_reading_of<D>(
    dir: &D,
    node: &str,
    bindings: &[ciris_persist::federation::edition2::names::RowId],
) -> Result<Option<String>, String>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    if bindings.is_empty() {
        return Ok(None);
    }
    let reading = ciris_persist::ask::seats::owner_reading(dir, &node.to_owned(), bindings, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref()))
        .await
        .map_err(|e| format!("owner_reading: {e}"))?;
    Ok(reading.owner)
}

/// The ownership family's template (persist's `ownership:*` rows).
pub const OWNERSHIP_FAMILY: &str = "ownership:{relation}:{target_kind}:{version}";

/// What [`rebind_owner_key_record`] found and did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKeyRecordState {
    /// The owner's key record is held.
    Bound,
    /// It was not; this call made it (the owner's pen is on this host).
    Rebound,
    /// It was not, and making it was refused (reason carried).
    Unbound { refusal: String },
    /// No record for the owner on this node, and the pen is another key.
    Absent,
}

/// 0.6: the owner's `key:record` on this node. The v39 "unbound registration"
/// heal is gone with the v39 record; what is left is the record being held.
/// Held ⇒ `Bound`; not held ⇒ `Unbound` (the record arrives by replication,
/// or is put from the file carried beside the key; a first record is never
/// minted here: [`person_key_record`]); another key ⇒ `Absent`.
///
/// # Errors
/// The pen's key cannot be read.
pub async fn rebind_owner_key_record(
    engine: &Engine,
    owner_signer: &LocalSigner,
    owner_key_id: &str,
) -> Result<OwnerKeyRecordState, OwnershipError> {
    let held = engine
        .federation_directory()
        .edition2_statements_about("key:record", owner_key_id)
        .await
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if held {
        return Ok(OwnerKeyRecordState::Bound);
    }
    let (iref, _) = person_key_of(owner_signer).await?;
    if iref != owner_key_id {
        return Ok(OwnerKeyRecordState::Absent);
    }
    match person_key_record(engine, owner_signer, None).await {
        Ok(_) => Ok(OwnerKeyRecordState::Rebound),
        Err(e) => Ok(OwnerKeyRecordState::Unbound {
            refusal: e.to_string(),
        }),
    }
}

// ─── Emit the owner-binding (user → node, infra:*) — user-signed ─────────────

/// Emit the CC 3.2 owner-binding: a `delegates_to(responsible_user → node)`
/// attestation carrying ONLY `infra:*` scopes, **signed by the responsible
/// user's own key** (`user_signer`).
///
/// **Refuses to emit agency to a node.** [`scopes_are_infra_only`] is asserted
/// FIRST (via [`build_owner_binding_envelope`]); an `agency:*` (or legacy
/// agency) scope is rejected before any sign / persist.
///
/// ## v9.0.0 conformance — the attester MUST be the signer
///
/// persist v9.0.0's federation-tier ingest gate (CC 5.3.2.4.3.1) verifies the
/// row's hybrid signature against **`attesting_key_id`**'s registered pubkeys
/// (NOT `scrub_key_id`). An owner-binding's `attesting_key_id` is, by the CC 3.2
/// model, the responsible USER (the `delegates_to` granter the walk resolves), so
/// the row MUST be signed by the user's key. The pre-v9.0.0 "node-attested-on-
/// behalf" form (node signs, user claimed as attester) is now structurally
/// rejected by the gate — there is no conformant federation-tier owner-binding
/// without the user's own signature. `user_signer.key_id()` MUST therefore equal
/// `responsible_user_key_id`, and the user MUST be registered with this signer's
/// hybrid pubkeys. This is the same single-signer shape
/// [`build_signed_owner_binding`] / [`persist_user_signed_owner_binding`] use for
/// the 1-phase CLAIM; this entry point is for internal emit sites that hold the
/// user's `LocalSigner` directly.
pub async fn emit_steward_binding(
    engine: &Engine,
    user_signer: &LocalSigner,
    node_key_id: &str,
    infra_scopes: &[String],
) -> Result<String, OwnershipError> {
    let responsible_user_key_id = user_signer.key_id().to_string();

    // Through the ONE door (CIRISServer#402). This used to hand-roll a 21-field
    // row beside the envelope; see [`crate::attest`] for why every such site is
    // an instance of the same defect rather than a set of small ones.
    //
    // NOTE (DRY audit): `Engine::emit_attestation` is NOT a drop-in here. It
    // attributes the row to `signer.derived_key_id()`, whereas this flow passes a
    // USER signer whose `key_id()` is ALREADY the registered (derived) federation
    // id — so it would DOUBLE-derive (`<id>-<fp>-<fp>`) and the `attesting_key_id`
    // FK to `federation_keys` would fail. `crate::attest::emit` uses
    // `signer.key_id()` verbatim, which is the contract `register_user_key` /
    // `build_signed_owner_binding` / `is_steward_bound` key on end to end.
    let attestation_id = crate::attest::emit(
        engine,
        crate::attest::KeySigner::Local(user_signer),
        crate::attest::Spec::new(
            attestation_type::DELEGATES_TO,
            cohort_scope::FEDERATION,
            build_owner_binding_envelope(&responsible_user_key_id, node_key_id, infra_scopes)?,
        )
        .about(node_key_id)
        // The claim's and the announce's binding alike (0.5.247).
        .expiring(crate::identity_ttl::valid_until()),
    )
    .await
    .map_err(|e| OwnershipError::Persist(e.to_string()))?;

    tracing::info!(
        responsible_user = %responsible_user_key_id,
        node_key_id = %node_key_id,
        attestation_id = %attestation_id,
        "emitted USER-SIGNED owner-binding delegates_to(user → node, infra:*)"
    );
    Ok(attestation_id)
}

/// **Emit a signed, federation-tier CEG attestation.** Canonicalize the envelope
/// (`ceg_produce_canonicalize`) → hybrid-sign with `signer` → build the
/// federation-tier [`Attestation`] row (attester == signer == `scrub_key_id`, the
/// shape the v9.0.0 ingest gate verifies against the signer's REGISTERED key) →
/// `put_attestation`. Returns the `attestation_id`.
///
/// NOTE (DRY audit): persist v13.2.0 exposes `Engine::emit_attestation(signer,
/// input)`, but it is NOT a drop-in here. It attributes the row to
/// `signer.derived_key_id()` (= `derive_key_id(signer.key_id(), pubkey)`); this
/// emit path is called with signers whose `key_id()` is ALREADY the registered
/// (derived) federation id, so the substrate primitive would DOUBLE-derive it and
/// the `attesting_key_id` FK would fail. `signer.key_id()` MUST be the signer's
/// registered (derived) key_id; the attester is bound to it verbatim.
pub async fn emit_signed_attestation(
    engine: &Engine,
    signer: &LocalSigner,
    attestation_type: &str,
    // ONE parameter, not two (CIRISServer#402). `attested_key_id` (what the
    // delegation walk joins on) and `subject_key_ids` (what lets that subject
    // revoke) used to be passed separately, and every one of the four callers
    // passed `vec![attested_key_id]` — two arguments for one fact, with a silent
    // failure mode if they ever drifted: a row conferring authority nobody can
    // withdraw. `Spec::about` sets both, so drifting is no longer expressible.
    subject_key_id: &str,
    envelope: serde_json::Value,
    // The edge's absolute expiry (CC 2.4.1.2 `delegation_valid_until`). `Some` makes
    // the attestation self-expiring: `steward_bindings_of` folds edge expiry, so a
    // lapsed delegation stops conferring authority WITHOUT a `withdraws` and survives
    // restarts (unlike the in-memory grant TTL). `None` = never expires (the prior
    // hardcoded behavior — correct for non-time-bounded rows like `scores`/`withdraws`).
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<String, OwnershipError> {
    // Through the ONE door (CIRISServer#402) — see [`crate::attest`]. The
    // `signer.key_id()` (not `derived_key_id()`) contract is the whole reason
    // this helper exists rather than `Engine::emit_attestation`; it is documented
    // above and carried by `crate::attest::emit`.
    let out = crate::attest::emit(
        engine,
        crate::attest::KeySigner::Local(signer),
        crate::attest::Spec::new(attestation_type, cohort_scope::FEDERATION, envelope)
            .expiring(expires_at)
            // `attested_key_id` and `subject_key_ids` are set together and to the
            // same key: the first is what the delegation walk joins on, the
            // second is what lets that subject later revoke.
            .about(subject_key_id),
    )
    .await
    .map_err(|e| OwnershipError::Persist(e.to_string()));
    if out.is_ok() {
        crate::compose::wrote_rows("ownership: a signed attestation written");
    }
    out
}

// ─── Read the owner-binding (is the node owned?) ────────────────────────────

/// Return the responsible user's `key_id` iff `node_key_id` is owner-bound — a
/// **LIVE, unrevoked** `delegates_to(user → node_key_id)` whose granter is a
/// registered `user`-role identity (CC 3.2: ownership roots in an accountable
/// human, never a bare node). Returns `None` for an UNOWNED node (the
/// serve-only floor applies).
///
/// ## Collapsed onto the substrate (CIRISPersist#249 Cut B)
///
/// This was a hand-rolled inbound-edge walk over `list_attestations_for` +
/// `lookup_public_key` + a local `delegation_revoked`. v9.3.0 exposes the
/// purpose-built reader [`Engine::steward_bindings_of`], which enumerates the
/// same three clauses our walk tested (own user-key / occurrence-of-a-user /
/// live `delegates_to(U → k)`), with edge expiry **and** the §11.10
/// `withdraws`/`recants` edge-retraction bucketing folded in. We return the
/// first anchor it yields.
///
/// ### Why dropping the read-time `infra:*` re-check is safe
///
/// Our hand-roll re-checked CC 1.13.5 (`scopes_are_infra_only`) at READ time so
/// an agency-bearing edge wouldn't confer ownership. That check is now
/// **redundant**: persist's CC 4.4.3.4.3 node-agency gate runs at WRITE time
/// (`put_attestation` rejects a non-`infra:*` `delegates_to` to a node-only
/// key), so any `delegates_to(U → node)` that EXISTS already carried only
/// `infra:*` scope. The write gate is the load-bearing one; re-deriving it on
/// every read was duplicate work. (`owner_of` also omits the granter
/// `valid_until` liveness check our walk did — edge expiry + retraction are the
/// canonical liveness signals in the §11.10 model.)
///
/// ## Single-owner `self` boundary (CIRISServer#162 / CIRISConstitution#23, persist v13)
///
/// persist v13 exposes [`admission::owner_of`] — the dimension-precise ownership
/// projection (owner-binding edges only, a subset of `steward_bindings_of`) that
/// resolves *the* single responsible owner (CC 1.13.3.3 / CC 3.2). We use it
/// instead of `steward_bindings_of(..).next()`: a node with **more than one**
/// distinct live owner returns [`Error::AmbiguousNodeOwner`], which we treat as
/// **fail-closed** (→ `None`, an unresolvable `self` boundary is not ownership)
/// rather than silently picking one off a sorted set. The single-owner admission
/// gate (`NodeAlreadyOwned`) makes the ambiguous state unreachable going forward;
/// this read is the fail-closed backstop for any legacy multi-owner row.
///
/// ## `revoked_after` (CIRISServer#355 / CIRISPersist#570 ask 4)
///
/// `owner_of` folds liveness, retraction, expiry and role — it does NOT fold
/// the revocation plane, and it cannot: it returns a bare granter key_id with
/// no row and no instant, so there is nothing left to date against a bound.
/// The bound is checked HERE, where the node's inbound edges are reachable, by
/// [`owner_binding_stands`].
pub async fn is_steward_bound(engine: &Engine, node_key_id: &str) -> Option<String> {
    // 0.6 (persist 62.0): the counted owner, the kernel's owner reading
    // (`node_owner`; persist retired `Engine::node_owner_binding`).
    let owner = match node_owner(engine, node_key_id).await {
        Ok(b) => b?,
        Err(e) => {
            // Ambiguous / unresolvable single owner ⇒ no `self` boundary. Fail closed.
            tracing::warn!(
                node = %node_key_id,
                error = %e,
                "owner reading: unresolvable single owner — treating node as unowned (fail closed)"
            );
            return None;
        }
    };
    if owner_binding_stands(engine, node_key_id, &owner).await {
        Some(owner)
    } else {
        None
    }
}

/// The owner each node key was last CONFIRMED to have by persist's owner
/// reading, kept in memory and in `<home>/owner_last_confirmed.json` so it
/// holds across a restart. Written only when the answer changes. Used only
/// when the reading answers "waiting" ([`is_steward_bound`]).
mod last_confirmed_owner {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Instant;

    const FILE: &str = "owner_last_confirmed.json";
    static MAP: Mutex<Option<BTreeMap<String, String>>> = Mutex::new(None);
    static WARNED: Mutex<Option<Instant>> = Mutex::new(None);

    fn path() -> Option<std::path::PathBuf> {
        crate::halt_gate::home().map(|h| h.join(FILE))
    }

    fn with<R>(f: impl FnOnce(&mut BTreeMap<String, String>) -> R) -> R {
        let mut g = MAP.lock().unwrap_or_else(|p| p.into_inner());
        let m = g.get_or_insert_with(|| {
            path()
                .and_then(|p| std::fs::read(p).ok())
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        });
        f(m)
    }

    pub(super) fn get(node: &str) -> Option<String> {
        with(|m| m.get(node).cloned())
    }

    pub(super) fn remember(node: &str, owner: Option<&str>) {
        let changed = with(|m| match owner {
            Some(o) if m.get(node).map(String::as_str) == Some(o) => None,
            Some(o) => {
                m.insert(node.to_owned(), o.to_owned());
                Some(m.clone())
            }
            None => m.remove(node).map(|_| m.clone()),
        });
        if let (Some(m), Some(p)) = (changed, path()) {
            if let Ok(bytes) = serde_json::to_vec(&m) {
                let tmp = p.with_extension("json.tmp");
                if std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, &p)).is_err() {
                    tracing::debug!(path = %p.display(), "last confirmed owner not written");
                }
            }
        }
    }

    pub(super) fn warn_now() -> bool {
        let mut g = WARNED.lock().unwrap_or_else(|p| p.into_inner());
        let due = g.is_none_or(|t| t.elapsed().as_secs() >= 60);
        if due {
            *g = Some(Instant::now());
        }
        due
    }
}

/// Does the owner-binding that made `node_key_id` owned still stand, given the
/// revocations this node holds against `owner` (CIRISServer#355)?
///
/// # Why the cheap path comes first
///
/// `is_steward_bound` runs on every owner-gated request (`auth::gate`'s
/// `may_join_resolved` / `require_owner_bound`, the bootstrap, the memory API,
/// the mesh relay). A key with NO revocations against it — every key, on every
/// healthy node — costs exactly one targeted indexed lookup here and stops. The
/// second read (the node's inbound edges, to date the binding) happens only
/// once a revocation actually exists, which is the moment its cost is worth
/// paying.
///
/// # Fail-closed, in both of the two ways this can go wrong
///
/// A backend failure on either read ⇒ `false`. An owner that `owner_of`
/// resolved but whose owner-binding edge cannot be found ⇒ `false`: if the
/// binding cannot be DATED it cannot be shown to predate the bound, and
/// "unmeasurable" must not read as "fine" (the same choice
/// [`crate::key_standing::UNDATED_STATEMENT_AT`] makes one level down).
///
/// # Any surviving edge is enough
///
/// An owner may hold several live owner-binding rows (a refresh authors a new
/// one). The relation stands if ANY of them was signed at or before the bound —
/// the ownership was established before the compromise, and that is exactly the
/// case `revoked_after` exists to preserve.
async fn owner_binding_stands(engine: &Engine, node_key_id: &str, owner: &str) -> bool {
    use crate::gone::persist::federation::admission::is_owner_binding_envelope;
    use crate::gone::persist::federation::types::attestation_type;

    let held = match crate::key_standing::HeldRevocations::for_keys(engine, [owner.to_owned()])
        .await
    {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(
                node = %node_key_id,
                owner = %owner,
                error = %e,
                "revoked_after: could not read revocations for the owner — treating the node as \
                 unowned (fail closed)"
            );
            return false;
        }
    };
    if held.is_empty() {
        return true;
    }

    let rows = match engine
        .federation_directory()
        .attestations_to_all(node_key_id)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(
                node = %node_key_id,
                owner = %owner,
                error = %e,
                "revoked_after: the owner is revoked and this node's owner-binding edges could \
                 not be read to date it — treating the node as unowned (fail closed)"
            );
            return false;
        }
    };

    // `is_owner_binding_envelope` is persist's own predicate — the one
    // `owner_of` and the single-owner admission gate both key on. Re-deriving
    // "what an owner-binding IS" here would put this check and the resolver on
    // two definitions of one relation.
    let owner_keys = owner_signing_keys(engine, owner).await;
    let now = now_micros();
    let bindings: Vec<&Attestation> = rows
        .iter()
        .filter(|a| {
            owner_keys.contains(&a.attesting_key_id)
                && a.attestation_type == attestation_type::DELEGATES_TO
                && is_owner_binding_envelope(&a.attestation_envelope)
        })
        .collect();

    if bindings.is_empty() {
        tracing::warn!(
            node = %node_key_id,
            owner = %owner,
            "revoked_after: the owner is revoked and no owner-binding edge is readable to date \
             against the bound — treating the node as unowned (fail closed)"
        );
        return false;
    }

    if let Some(surviving) = bindings.iter().find(|a| !held.suspects(a, now)) {
        tracing::debug!(
            node = %node_key_id,
            owner = %owner,
            attestation_id = %surviving.attestation_id,
            "revoked_after: the owner's key is revoked, but this owner-binding was signed at or \
             before the history bound — ownership stands"
        );
        return true;
    }

    for a in &bindings {
        crate::key_standing::warn_suspect("auth::ownership", a, &held.statement_standing(a, now));
    }
    false
}

/// **CEG projection — "nodes owned by this fed ID".** The inverse of
/// [`is_steward_bound`]: every node key_id `owner_user_key_id` owner-binds. The
/// owner-bindings ARE the graph, so the list is a projection over them (no
/// client-side parallel store). By construction it returns the local node once
/// it has been self-claimed (the claim persists exactly that `delegates_to`).
///
/// ## Collapsed onto the substrate (CIRISPersist#249 Cut B)
///
/// persist exposes no "delegations BY a key" reader (only the inbound
/// [`Engine::delegations_to`] / [`Engine::steward_bindings_of`]), so we still scan
/// the user's OUTGOING `delegates_to` edges (`list_attestations_by`) to find
/// candidate recipients — but the liveness / revocation / user-role / infra
/// logic is no longer hand-walked: each candidate is **confirmed** through
/// [`Engine::steward_bindings_of`] (which folds all of that in). The recipient is
/// the edge's `attested_key_id` — persist's canonical recipient field, which the
/// §11.10 retraction bucketing and `steward_bindings_of` both key on — NOT an
/// `envelope["node_key_id"]` field (so this stays correct under either the
/// hand-rolled or the `owner_bind` `delegates_to` envelope shape).
pub async fn nodes_stewarded_by(engine: &Engine, steward_user_key_id: &str) -> Vec<String> {
    // CIRISPersist#299: persist 11 exposes the outbound steward-binding reader as a
    // first-class substrate call — "list the nodes I steward" is now ONE read with
    // read-after-write correctness owned by persist, not a hand-rolled edge scan.
    // 0.6: persist 62's `nodes_stewarded_by` is Unsupported; a person's
    // nodes are the nodes whose owner reading names them.
    nodes_owned_by(engine.federation_directory().as_ref(), steward_user_key_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(person = %steward_user_key_id, error = %e, "the nodes this person owns could not be read");
            Vec::new()
        })
        .into_iter()
        // persist 11's reader includes the steward's own identity (a user is
        // is_steward_bound — self-sovereign); a steward does not *steward
        // themselves*, so exclude self from the "wards I steward" projection
        // that drives the node switcher.
        .filter(|k| k != steward_user_key_id)
        .collect()
}

// ─── Promote the owner-binding self → FEDERATION (CIRISServer#125 opt-in) ─────

/// The outcome of [`promote_owner_binding_to_federation`].
#[derive(Debug, Clone)]
pub struct PromotedOwnerBinding {
    /// The responsible owner whose binding is now (or already was) federation-scoped.
    pub responsible_user_key_id: String,
    /// The newly-persisted FEDERATION-cohort owner-binding attestation id, or `None`
    /// when a federation-cohort binding already existed (idempotent no-op).
    pub attestation_id: Option<String>,
}

/// Whether the owner binding `statement` is `owner`'s own word: a node that has
/// got another owner since does not use one kept from before.
#[must_use]
pub fn binding_is_by(statement: &[u8], owner: &str) -> bool {
    ciris_persist::ask::rows::decode_statement(statement).is_ok_and(|s| s.iss == owner)
}

/// Announce a node that was added to its owner by another device of theirs: with
/// the public binding which that device signed at the join and this node kept
/// ([`crate::rooms::RoomsHost::keep_announcement`]). This node adds its own voice.
///
/// # Errors
/// The owner's key record is not held; the door's.
pub async fn announce_by_kept_binding(engine: &Engine, node_key_id: &str, statement: &[u8]) -> Result<PromotedOwnerBinding, OwnershipError> {
    let owner = ciris_persist::ask::rows::decode_statement(statement)
        .map_err(|e| OwnershipError::Validation(format!("the kept binding does not read: {e}")))?
        .iss;
    let record = engine
        .federation_directory()
        .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, &owner)
        .await
        .map_err(|e| OwnershipError::Validation(format!("the owner's key record: {e}")))?
        .into_iter()
        .next()
        .ok_or_else(|| OwnershipError::Validation("the owner's key record is not held here".into()))?;
    let binding = SignedOwnerBinding {
        attesting_key_id: owner.clone(),
        key_record_statement_hex: hex::encode(record),
        statement_hex: hex::encode(statement),
    };
    let applied = apply_signed_owner_binding(engine, node_key_id, cohort_scope::FEDERATION, HybridPolicy, &binding).await?;
    tracing::info!(node_key_id, attestation_id = %applied.attestation_id, "announce: the public binding kept since this device was added is in force now");
    crate::mesh_runtime::republish_own_route_after_announce(node_key_id).await;
    Ok(PromotedOwnerBinding { responsible_user_key_id: owner, attestation_id: Some(applied.attestation_id) })
}

/// Is this node's owner-binding visible to the FEDERATION, or private?
///
/// The answer decides what the node can do, and nothing else in the product says
/// so out loud. Keys and bindings are created at setup completion, always;
/// ANNOUNCING is the separate step (opt-out in the wizard) that widens the
/// responsible-party binding from `cohort_scope: self` to `federation`.
///
/// A node that has not announced is **P2P-only**, and that is a real, supported
/// mode rather than a broken one — but it has a consequence no chat route used to
/// mention: a peer resolves "who owns this node" with persist's `owner_of`, which
/// reads its OWN rows, and a `self`-scoped binding is withheld from every peer by
/// the CC 5.2 audience gate (a peer is by definition not one of the owner's own
/// nodes). So the far side can dial us and still refuse everything we send,
/// including the MLS KeyPackage that would key a room.
///
/// `false` here is therefore the difference between "this conversation is
/// converging" and "this conversation cannot complete over the directory", and
/// the chat surface says which.
pub async fn owner_binding_is_federation_scoped(engine: &Engine, node_key_id: &str) -> bool {
    let Ok(rows) = engine
        .federation_directory()
        .attestations_to_all(node_key_id)
        .await
    else {
        // Unknown is not "private": a directory read failure must not be
        // reported to a user as a privacy setting they need to change.
        return true;
    };
    rows.iter().any(|a| {
        a.attestation_type == attestation_type::DELEGATES_TO
            && a.cohort_scope == cohort_scope::FEDERATION
            && a.attestation_envelope
                .get("delegation_purpose")
                .and_then(|v| v.as_str())
                == Some(OWNER_BINDING_PURPOSE)
    })
}

/// **Promote this node's owner-binding self → FEDERATION (CIRISServer#125 — the
/// "announce yourself to the federation" opt-in).**
///
/// The default owner-binding is persisted `cohort_scope: self` (full self/family +
/// local node-admin use, structurally invisible to the federation). Announcing to
/// the federation is the owner's explicit opt-in; it WIDENS the responsible-party
/// owner-binding to `cohort_scope: federation` (public accountability) so the node
/// counts as a federation participant.
///
/// ## Mechanism — a FRESH `delegates_to` at federation scope, not a widening
///
/// The owner signs a new owner-binding at `cohort_scope: federation`
/// ([`emit_steward_binding`]); the `self` original stays in place as a true
/// statement about a narrower audience. This is deliberately NOT persist's
/// `widen_audience` (a `supersedes` the actor signs at the wider scope), and
/// the reason is a reader, not a writer: `owner_of` — the walk every peer
/// makes to place a node in a community audience — folds `delegates_to` rows
/// only (`live_delegation_granters`), and a peer never holds the `self` prior,
/// so a `supersedes` widening of the binding would resolve this node to NO
/// owner everywhere but here. Edge's own runner mints its bindings as
/// `delegates_to` at federation scope for the same reason. The cost is that
/// persist's consent sweep keeps listing the `self` copy as a widening
/// candidate; `replication_reconcile` names that case and does not warn on it
/// (CIRISPersist#807).
///
/// # Why this needs the owner's signer (CIRISPersist#643)
///
/// It did not use to. The promote re-persisted the owner's EXISTING envelope and
/// their original signatures under a wider `cohort_scope`, on the reasoning that
/// the cohort was pure row metadata outside the signed bytes — so the already-
/// proven signature re-verified and no user signer was needed.
///
/// That reasoning was the defect, and persist v31 removed its premise.
/// `cohort_scope` is now inside the signed typed-column mirror, which means the
/// old promote is not merely refused, it is INCOHERENT: it asked the owner's
/// signature to vouch for an audience the owner never stated. A node could widen
/// its owner's ownership claim from `self` to the whole federation without the
/// owner's key being present, and the resulting row carried the owner's signature
/// while saying something the owner had not signed.
///
/// So promotion is now what it always should have been: **the owner making a
/// wider claim**, signed at the moment they make it. The signer must be the
/// SAME owner already bound — a node that can reach *a* signer must not be able
/// to promote with it.
///
/// Idempotent: a no-op (returns `attestation_id: None`) when a federation-cohort
/// owner-binding for (owner → node) already exists. Errors if the node is not yet
/// owner-bound (you cannot announce an ownership you do not hold).
pub async fn promote_owner_binding_to_federation(
    engine: &Engine,
    owner_signer: &LocalSigner,
    node_key_id: &str,
) -> Result<PromotedOwnerBinding, OwnershipError> {
    // The node MUST already be owned (you cannot announce an ownership you
    // do not hold).
    let owner = match node_owner(engine, node_key_id).await.map_err(OwnershipError::Persist)? {
        Some(o) => o,
        None => {
            // Why the reading has no owner (persist's asks, 12-12): for each
            // owner binding of the node, the row's load variant, each
            // statement's proof (no memo), and persist's owner reading over
            // them; then the same again 2 s later, after an unrelated write
            // has had time to land (agent 3.0.7 staged QA: a split-home node
            // read as unowned a second after a good claim, and stayed so).
            for pass in 0..2u8 {
                if pass == 1 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                let dir = engine.federation_directory();
                let ids = ciris_persist::ask::rows::rows_about_in_family(
                    dir.as_ref(),
                    &ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY),
                    &node_key_id.to_owned(),
                )
                .await
                .unwrap_or_default();
                for id in &ids {
                    let variant = match ciris_persist::ask::rows::load_row(dir.as_ref(), id).await {
                        Ok(ciris_persist::ask::rows::Loaded::Row(_)) => "Row".to_owned(),
                        Ok(ciris_persist::ask::rows::Loaded::Unproven { .. }) => "Unproven".to_owned(),
                        Ok(ciris_persist::ask::rows::Loaded::NotPresentable { error, .. }) => format!("NotPresentable({error:?})"),
                        Ok(ciris_persist::ask::rows::Loaded::Absent) => "Absent".to_owned(),
                        Ok(ciris_persist::ask::rows::Loaded::Object { .. }) => "Object".to_owned(),
                        Err(e) => format!("error: {e}"),
                    };
                    let why = engine.voice_readings(&id.0).await;
                    tracing::warn!(pass, node = %node_key_id, row = %id.hex(), load = %variant, voices = ?why,
                        "announce: the node reads as unowned; one of its owner bindings");
                }
                let reading = ciris_persist::ask::seats::owner_reading(dir.as_ref(), &node_key_id.to_owned(), &ids, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await;
                match reading {
                    Ok(r) => tracing::warn!(pass, node = %node_key_id, owner = ?r.owner, live = ?r.live.iter().map(|x| x.hex()).collect::<Vec<_>>(),
                        nodes_of = ?r.nodes_of, "announce: persist's owner reading over those bindings"),
                    Err(e) => tracing::warn!(pass, node = %node_key_id, error = %e, "announce: persist's owner reading did not answer"),
                }
            }
            return Err(OwnershipError::Validation(
                "node is not owner-bound — claim ownership before announcing it to the federation".into(),
            ));
        }
    };

    // Already federation-scoped ⇒ nothing to widen, and no signer is used.
    // Checked BEFORE the signer: a device that joined a person by the
    // add-device code is announced by the person's other device, and the
    // signer this home resolves may be a key it held before the join, which
    // is not the person's. Refusing there turned a no-op into a 409.
    if owner_binding_is_announced(engine, node_key_id, &owner).await? {
        tracing::info!(
            responsible_user = %owner,
            node_key_id = %node_key_id,
            "promote owner-binding: already federation-scoped (idempotent no-op)"
        );
        return Ok(PromotedOwnerBinding {
            responsible_user_key_id: owner,
            attestation_id: None,
        });
    }

    // …and the key doing the promoting MUST be that owner's: the signer's own
    // identity reference (0.6: the thumbprint of its composite key, never the
    // signer's label), or another key of the same person's roster.
    let (signer_ref, _) = person_key_of(owner_signer).await?;
    if !crate::auth::verify::signer_is_owner(engine, &signer_ref, &owner).await {
        return Err(OwnershipError::Validation(format!(
            "promote refused: this node is owner-bound to {owner}, but the promotion would be \
             signed by {signer_ref}, which is not a key of that person. Widening the audience \
             of an ownership claim is the owner's act"
        )));
    }

    // A NEW binding, freshly signed by the owner at `federation` (persist 62
    // `owner_binding_draft`), put through the same door as the claim: the
    // node adds its own voice. The `self` binding stays as it is.
    let scopes: Vec<String> = OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    let binding = build_signed_owner_binding(
        engine,
        owner_signer,
        node_key_id,
        &scopes,
        cohort_scope::FEDERATION,
    )
    .await?;
    let applied = apply_signed_owner_binding(
        engine,
        node_key_id,
        cohort_scope::FEDERATION,
        HybridPolicy,
        &binding,
    )
    .await?;

    tracing::info!(
        responsible_user = %owner,
        node_key_id = %node_key_id,
        attestation_id = %applied.attestation_id,
        "promoted owner-binding to cohort_scope=federation (owner re-signed at the wider audience)"
    );
    // The route published before this announce states `self`; republish it
    // now that the federation binding is held (persist 62.0.3).
    crate::mesh_runtime::republish_own_route_after_announce(node_key_id).await;
    Ok(PromotedOwnerBinding {
        responsible_user_key_id: owner,
        attestation_id: Some(applied.attestation_id),
    })
}

/// The cohort each held owner binding of `node_key_id` by `owner` (or a key
/// of the same person) is placed at: the ownership family's rows about the
/// node (persist 62 `rows_about_in_family`), in-room bindings left out.
///
/// # Errors
/// The directory read failed.
pub async fn owner_binding_scopes(
    engine: &Engine,
    node_key_id: &str,
    owner: &str,
) -> Result<Vec<String>, OwnershipError> {
    let dir = engine.federation_directory();
    let family = ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY);
    let ids = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), &family, node_key_id)
        .await
        .map_err(|e| OwnershipError::Persist(format!("rows_about_in_family(ownership): {e}")))?;
    let mut out = Vec::new();
    for id in ids {
        let Some(st) = dir
            .edition2_voices(&id)
            .await
            .map_err(|e| OwnershipError::Persist(e.to_string()))?
            .into_iter()
            .next()
        else {
            continue;
        };
        if crate::room_binding::in_room_binding_of(&st).is_some() {
            continue;
        }
        let Ok(row) = ciris_persist::ask::rows::decode_statement(&st) else {
            continue;
        };
        let author = row.author.clone().unwrap_or_else(|| row.iss.clone());
        if author != owner && !crate::auth::verify::signer_is_owner(engine, &author, owner).await {
            continue;
        }
        if let Some(c) = row.payload.get_text("cohort_scope").and_then(|v| v.as_text()) {
            out.push(c.to_owned());
        }
    }
    Ok(out)
}

/// **Has `owner` announced `node_key_id`?** Its owner-binding stands at
/// `federation` (CC 5.4.6: a person's public roster is exactly their
/// federation-scoped bindings), whatever narrower rows stand beside it.
///
/// # Errors
/// The directory read failed.
pub async fn owner_binding_is_announced(
    engine: &Engine,
    node_key_id: &str,
    owner: &str,
) -> Result<bool, OwnershipError> {
    Ok(owner_binding_scopes(engine, node_key_id, owner)
        .await?
        .iter()
        .any(|c| c == cohort_scope::FEDERATION))
}

/// Errors [`emit_steward_binding`] can surface.
#[derive(Debug)]
pub enum OwnershipError {
    /// The supplied scope set carried a non-`infra:*` (agency / legacy-agency)
    /// scope — refused (CC 1.13.5: a node delegation cannot carry agency).
    AgencyScopeRefused,
    /// Canonicalization of the binding envelope failed.
    Canonicalize(String),
    /// Hybrid-signing the binding failed.
    Sign(String),
    /// Persisting the binding (`put_attestation`) failed.
    Persist(String),
    /// The supplied owner-binding failed structural validation (wrong node,
    /// purpose, mismatched attesting key, …).
    Validation(String),
    /// The user's hybrid signature over the owner-binding canonical bytes did
    /// not verify against the supplied pubkeys.
    Verify(String),
    /// No `key:record` of the person is held here or carried with their key,
    /// and only identity creation mints one ([`person_key_record`]).
    NoKeyRecord(String),
    /// Persist holds the binding and waits (`VoiceOutcome::Waiting`): a
    /// wait, not a fault. `token` is the flat reason a client shows
    /// ([`held_token`]).
    /// The node already reads an owner, and the binding is another
    /// person's: refused before any row of it is written.
    OwnedByAnother {
        /// The node's owner, by the owner reading.
        owner: String,
        /// The person the refused binding names.
        claimant: String,
    },
    Held {
        /// `auth.claim.waits_on_key_covering_record`, `auth.claim.waits_on_key_proof`,
        /// `auth.claim.waits_on_key`, `auth.claim.waits_on_rows` or `auth.claim.held`.
        token: &'static str,
        /// Persist's reason, row and what it lacks.
        detail: String,
    },
}

/// The flat token for a persist wait reason: `waits_on_key` (a statement
/// signed earlier than its signer's key record, or by a key not yet proven
/// of its issuer), `waits_on_rows` (rows it names are not held), else
/// `auth.claim.held`.
#[must_use]
pub fn held_token(reason: &str) -> &'static str {
    held_token_of(reason, "")
}

/// [`held_token`] with persist's detail: a key wait names WHICH key wait
/// (edge 80bab6d9's `store_port::persist::held_wait`, the same reading edge
/// gives its own held statements): `auth.claim.waits_on_key_covering_record`
/// (no record of the signer covers the statement's instant) or
/// `auth.claim.waits_on_key_proof` (the key is not yet proven of its issuer);
/// a key wait whose detail names neither stays `auth.claim.waits_on_key`.
#[must_use]
pub fn held_token_of(reason: &str, detail: &str) -> &'static str {
    use ciris_edge::store_port::persist::{held_wait, KEY_WAIT_COVERING_RECORD, KEY_WAIT_PROOF};
    use ciris_edge::store_port::WaitKind;
    match reason {
        "waits_on_key" => match held_wait(reason, detail) {
            WaitKind::Other(t) if &*t == KEY_WAIT_COVERING_RECORD => "auth.claim.waits_on_key_covering_record",
            WaitKind::Other(t) if &*t == KEY_WAIT_PROOF => "auth.claim.waits_on_key_proof",
            _ => "auth.claim.waits_on_key",
        },
        "waits_on_rows" => "auth.claim.waits_on_rows",
        // persist 62.0.5: the node's own voice is missing (the binding was
        // submitted through an engine whose key is not its `sub`).
        "waits_on_node_voice" => "auth.claim.waits_on_node_voice",
        _ => "auth.claim.held",
    }
}

impl std::fmt::Display for OwnershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnershipError::Held { token, detail } => write!(f, "{token}: {detail}"),
            OwnershipError::OwnedByAnother { owner, claimant } => write!(
                f,
                "this node already has an owner, {owner}; a claim by {claimant} is refused and nothing of it is kept"
            ),
            OwnershipError::AgencyScopeRefused => write!(
                f,
                "refused to emit owner-binding: a node delegation MUST carry only infra:* scopes \
                 (no agency:* / no legacy agency kinds) — CC 1.13.5"
            ),
            OwnershipError::Canonicalize(e) => write!(f, "canonicalize owner-binding: {e}"),
            OwnershipError::Sign(e) => write!(f, "hybrid-sign owner-binding: {e}"),
            OwnershipError::Persist(e) => write!(f, "persist owner-binding: {e}"),
            OwnershipError::Validation(e) => write!(f, "owner-binding validation: {e}"),
            OwnershipError::Verify(e) => write!(f, "owner-binding signature verify: {e}"),
            OwnershipError::NoKeyRecord(e) => write!(f, "the person's key:record: {e}"),
        }
    }
}
impl std::error::Error for OwnershipError {}

// ─── The announce BUNDLE — what federation discovery actually walks ──────────

/// One row of the identity bundle a peer walks to find this node.
///
/// Federation discovery (edge `contact::resolve`, CC 2.4.1.2) answers a fed-ID
/// by walking `owner key → owner-binding → node key`, and for an agent node
/// `→ owner→agent binding → agent key` as well. A pure fabric node therefore
/// needs THREE rows federation-visible and an agent node FIVE; a peer that holds
/// any fewer resolves the person to no node, or the node to no owner, and every
/// community-scoped row (KeyPackage, Welcome, message) is withheld at THEIR
/// side with "the recipient is not in the row's audience". That failure surfaces
/// three stages downstream of the announce, which is why the bundle is
/// enumerated and logged HERE, row by row, at the moment it is published.
#[derive(Debug, Clone, Serialize)]
pub struct AnnouncedRow {
    /// `owner_key` | `node_key` | `owner_binding` | `agent_key` | `agent_binding`.
    pub role: &'static str,
    pub key_id: String,
    /// The attestation carrying a binding row; `None` for key records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_id: Option<String>,
    /// The widest `cohort_scope` this node holds the row at; `None` for key
    /// records (the key plane carries no cohort scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cohort_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_type: Option<String>,
    /// Can a peer hold this row? Key records: registered here. Bindings:
    /// `cohort_scope: federation`.
    pub federation_visible: bool,
    /// What a peer needs it for, in one clause.
    pub needed_for: &'static str,
}

/// The bundle, with the count discovery expects for this node's shape.
#[derive(Debug, Clone, Serialize)]
pub struct AnnounceBundle {
    pub rows: Vec<AnnouncedRow>,
    /// 3 for a pure fabric node, 5 for a node with one agent, +2 per agent.
    pub expected: usize,
    /// Every expected row is federation-visible.
    pub federation_discoverable: bool,
}

/// Enumerate this node's announce bundle and log it row by row.
///
/// Read-only. Called after [`promote_owner_binding_to_federation`] so the
/// summary states the post-announce truth, and safe to call from any
/// diagnostic path — it changes nothing.
pub async fn announce_bundle(engine: &Engine, owner: &str, node_key_id: &str) -> AnnounceBundle {
    let dir = engine.federation_directory();
    let mut rows = Vec::new();

    let key_row = |role: &'static str,
                   key_id: &str,
                   rec: Option<KeyRecord>,
                   needed_for: &'static str| AnnouncedRow {
        role,
        key_id: key_id.to_string(),
        attestation_id: None,
        cohort_scope: None,
        identity_type: rec.as_ref().map(|r| r.identity_type.clone()),
        federation_visible: rec.is_some(),
        needed_for,
    };
    rows.push(key_row(
        "owner_key",
        owner,
        dir.lookup_public_key(owner).await.ok().flatten(),
        "a peer verifies the owner's signature on the binding and on every chat row",
    ));
    rows.push(key_row(
        "node_key",
        node_key_id,
        dir.lookup_public_key(node_key_id).await.ok().flatten(),
        "a peer roots the transport announce and admits this node's rows",
    ));

    // The owner→node binding: the widest scope held.
    let inbound = dir
        .attestations_to_all(node_key_id)
        .await
        .unwrap_or_default();
    let owner_keys = owner_signing_keys(engine, owner).await;
    let binding = widest_owner_binding(&inbound, &owner_keys);
    // 0.6: the owner binding is an edition-2 row, which the read above does
    // not list. Its placement is read where the rest of 0.6 reads it; without
    // this an announced node warned "announce INCOMPLETE" at every announce.
    let announced_e2 = owner_binding_is_announced(engine, node_key_id, owner).await.unwrap_or(false);
    rows.push(AnnouncedRow {
        role: "owner_binding",
        key_id: node_key_id.to_string(),
        attestation_id: binding.as_ref().map(|a| a.attestation_id.clone()),
        cohort_scope: binding
            .as_ref()
            .map(|a| a.cohort_scope.clone())
            .or_else(|| announced_e2.then(|| cohort_scope::FEDERATION.to_owned())),
        identity_type: None,
        federation_visible: announced_e2 || binding.as_ref().is_some_and(is_federation_placed),
        needed_for: "a peer walks node → owner (and fedID → nodes); without it this node is \
                     in no community audience",
    });

    // Agents: every `agent`-typed key the owner has bound, ONE row per key at
    // the WIDEST placement held (CIRISServer#541). Two things the first cut
    // got wrong, both measured on the shipped single-key agent shape:
    //   * the node key IS the agent key there, so the owner→node binding was
    //     counted again as an agent binding;
    //   * a widening leaves the `self` original live beside the federation
    //     copy, and counting per ROW counted the same agent once per placement
    //     — `expected` said 7, and the `self` copy's `federation_visible = false`
    //     flipped `federation_discoverable` on a node every peer could walk.
    // A peer never receives the `self` copy (CC 5.2), so the widest placement
    // is the only one that says anything about discoverability.
    // One spelling of "the widest placement" for the collapse below (the
    // cohort_scope emit-site audit, CIRISServer#38, counts every mention of the
    // federation constant; these are READS, and one read is enough).
    let at_widest = |scope: &str| scope == cohort_scope::FEDERATION;
    let mut agents_by_key: std::collections::BTreeMap<String, Attestation> =
        std::collections::BTreeMap::new();
    if let Ok(authored) = dir.attestations_by_all(owner).await {
        for a in authored
            .into_iter()
            .filter(|a| a.attestation_type == attestation_type::DELEGATES_TO)
            .filter(|a| a.attested_key_id != node_key_id)
        {
            let rec = dir
                .lookup_public_key(&a.attested_key_id)
                .await
                .ok()
                .flatten();
            if rec.as_ref().map(|r| r.identity_type.as_str()) != Some(identity_type::AGENT) {
                continue;
            }
            let wider = at_widest(&a.cohort_scope);
            match agents_by_key.get(&a.attested_key_id) {
                Some(held) if at_widest(&held.cohort_scope) && !wider => {}
                _ => {
                    agents_by_key.insert(a.attested_key_id.clone(), a);
                }
            }
        }
    }
    let agents = agents_by_key.len();
    for (agent_key, a) in &agents_by_key {
        let rec = dir.lookup_public_key(agent_key).await.ok().flatten();
        rows.push(AnnouncedRow {
            role: "agent_binding",
            key_id: agent_key.clone(),
            attestation_id: Some(a.attestation_id.clone()),
            cohort_scope: Some(a.cohort_scope.clone()),
            identity_type: None,
            federation_visible: at_widest(&a.cohort_scope),
            needed_for: "a peer walks agent → its responsible human (stewardship)",
        });
        rows.push(key_row(
            "agent_key",
            agent_key,
            rec,
            "a peer verifies the agent's signature on its trace rows",
        ));
    }

    let expected = 3 + 2 * agents;
    let federation_discoverable = rows.iter().all(|r| r.federation_visible);
    for r in &rows {
        tracing::info!(
            role = r.role,
            key_id = %r.key_id,
            attestation_id = r.attestation_id.as_deref().unwrap_or("-"),
            cohort_scope = r.cohort_scope.as_deref().unwrap_or("-"),
            federation_visible = r.federation_visible,
            needed_for = r.needed_for,
            "announce bundle row"
        );
    }
    if federation_discoverable {
        tracing::info!(
            owner = %owner,
            node_key_id = %node_key_id,
            rows = rows.len(),
            expected,
            agents,
            "announce COMPLETE — every row federation discovery walks is federation-visible: \
             a peer can resolve fedID → owner → node{} and place this node in a community \
             audience",
            if agents > 0 { " → agent" } else { "" }
        );
    } else {
        let missing: Vec<String> = rows
            .iter()
            .filter(|r| !r.federation_visible)
            .map(|r| format!("{}:{}", r.role, r.key_id))
            .collect();
        tracing::warn!(
            owner = %owner,
            node_key_id = %node_key_id,
            missing = ?missing,
            expected,
            "announce INCOMPLETE — federation discovery walks owner key → owner-binding → \
             node key (→ agent binding → agent key), and a peer holding any fewer resolves \
             this node to no owner: every community-scoped row for it is then withheld at \
             THEIR side (\"the recipient is not in the row's audience\"). A missing \
             owner_binding means the owner has not announced (POST /v1/federation/announce); \
             a missing key means the record was never registered here"
        );
    }
    AnnounceBundle {
        rows,
        expected,
        federation_discoverable,
    }
}

/// The owner-binding (owner → node) held at the WIDEST cohort scope, federation
/// preferred, from this node's inbound `delegates_to` rows.
/// **The keys that sign as `owner`** (CC 3.3.6.3, CIRISServer#793): the fedID's
/// own key and every LIVE roster key of it — a user-role occurrence key that
/// persist's `signer_acts_for` resolves to the fedID. A device added by
/// approval signs its owner-binding and its announce with its roster key, so
/// every read of "the owner's binding" must accept that key as the owner. A
/// node key is never a roster key (it may publish its own occurrence, it does
/// not sign as the person), so only user-role keys are taken.
pub(crate) async fn owner_signing_keys(
    engine: &Engine,
    owner: &str,
) -> std::collections::HashSet<String> {
    let mut keys = std::collections::HashSet::from([owner.to_owned()]);
    let dir = engine.federation_directory();
    let Ok(active) = dir.list_identity_occurrences_for(owner).await else {
        return keys;
    };
    for occ in active {
        let k = occ.occurrence_key_id;
        if keys.contains(&k) {
            continue;
        }
        let is_user = matches!(
            dir.lookup_public_key(&k).await,
            Ok(Some(rec)) if rec.identity_type == identity_type::USER
        );
        if is_user && crate::auth::verify::signer_acts_for(engine, &k, owner).await {
            keys.insert(k);
        }
    }
    keys
}

fn widest_owner_binding(
    inbound: &[Attestation],
    owner_keys: &std::collections::HashSet<String>,
) -> Option<Attestation> {
    let is_binding = |a: &&Attestation| {
        a.attestation_type == attestation_type::DELEGATES_TO
            && owner_keys.contains(&a.attesting_key_id)
            && a.attestation_envelope
                .get("delegation_purpose")
                .and_then(|v| v.as_str())
                == Some(OWNER_BINDING_PURPOSE)
    };
    inbound
        .iter()
        .filter(is_binding)
        .find(|a| is_federation_placed(a))
        .or_else(|| inbound.iter().find(is_binding))
        .cloned()
}

/// Is `row` placed at the WIDEST tier — the one a peer can hold? One spelling
/// for the reads here (the cohort_scope emit-site audit, CIRISServer#38, counts
/// every mention of the federation constant; these are reads).
fn is_federation_placed(row: &Attestation) -> bool {
    row.cohort_scope == cohort_scope::FEDERATION
}

/// **The nodes `owner` chose to announce** (CIRISServer#655 / #673): every node
/// this node knows `owner` owns whose owner-binding from `owner` is placed at
/// federation tier. Announce is PER NODE — each node's wizard asks, and
/// `POST /v1/federation/announce` widens the binding user → THAT node — so the
/// answer is a set, and a node the person did not announce is never in it,
/// whatever their other nodes chose. These are the devices people can contact
/// the person through (the lightnet view, CC 5.4.6). A released node drops out
/// (`nodes_owned_by` folds the owner's `withdraws`). Sorted.
///
/// Keys are as the BINDING names them; a caller matching them against keys it
/// holds for THIS node must fold over this node's own keys (a split install
/// binds the node key and signs occurrences as the actor).
///
/// # Errors
/// The directory could not be read.
pub async fn announced_nodes_of(engine: &Engine, owner: &str) -> Result<Vec<String>, String> {
    let dir = engine.federation_directory();
    let mut nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), owner)
        .await
        .map_err(|e| format!("nodes_owned_by({owner}): {e:#}"))?;
    let owner_keys = owner_signing_keys(engine, owner).await;
    // persist's `nodes_owned_by` seeks candidates among the rows the fedID's
    // OWN key signed. A device joined by approval announces itself with its
    // roster key (CC 3.3.6.3), and an outsider that never held the fedID-signed
    // `self` binding holds only that one — so the roster keys' bindings are
    // candidates too. `owner_of` already names a roster granter as its self
    // (persist v59 `self_of_at`), so the verdict below is unchanged.
    for k in owner_keys.iter().filter(|k| k.as_str() != owner) {
        // Only `delegates_to` rows can be bindings: a typed seek, not every
        // row the roster key ever signed (steward 2026-11-01, router rule).
        let rows = crate::attestation_reads::attestations_of_types(
            dir.as_ref(),
            k,
            true,
            &[attestation_type::DELEGATES_TO],
        )
        .await
        .map_err(|e| format!("delegates_to by({k}): {e:#}"))?;
        for row in rows {
            if row.attestation_type != attestation_type::DELEGATES_TO
                || row.attested_key_id.is_empty()
                || !crate::gone::persist::federation::admission::is_owner_binding_envelope(
                    &row.attestation_envelope,
                )
                || nodes.contains(&row.attested_key_id)
            {
                continue;
            }
            if let Ok(Some(o)) =
                crate::auth::ownership::owner_of(dir.as_ref(), &row.attested_key_id)
                    .await
            {
                if o == owner {
                    nodes.push(row.attested_key_id);
                }
            }
        }
    }
    nodes.sort();
    nodes.dedup();
    let mut announced = Vec::new();
    for node in nodes {
        // The binding's scope as persist 62 holds it (`owner_binding_scopes`).
        // The typed `delegates_to` seek this used before returns no edition-2
        // rows, so every node read as unannounced: a seat claimed at federation
        // scope logged NOT_ANNOUNCED at boot and `people/{id}/nodes` was empty.
        let at_federation = owner_binding_is_announced(engine, &node, owner)
            .await
            .map_err(|e| format!("owner binding scopes of {node}: {e:?}"))?;
        if at_federation {
            announced.push(node);
        }
    }
    Ok(announced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infra_only_accepts_infra_prefixed() {
        assert!(scopes_are_infra_only(&[
            INFRA_NETWORK_PRESENCE.to_string(),
            INFRA_HOLD_COMMUNITY_MEMBERSHIP.to_string(),
            INFRA_SERVE.to_string(),
        ]));
        assert!(scopes_are_infra_only(&["infra:store".to_string()]));
    }

    #[test]
    fn infra_only_rejects_agency_prefixed() {
        assert!(!scopes_are_infra_only(
            &["agency:act_on_behalf".to_string()]
        ));
        // Mixed: one agency scope poisons the whole set.
        assert!(!scopes_are_infra_only(&[
            INFRA_SERVE.to_string(),
            "agency:reason".to_string(),
        ]));
    }

    #[test]
    fn infra_only_rejects_legacy_agency_kinds() {
        // The pre-split unprefixed agency vocabulary is still agency on a node key.
        for k in [
            "act_on_behalf",
            "message_io",
            "reason",
            "decide",
            "sub_delegation",
        ] {
            assert!(
                !scopes_are_infra_only(&[k.to_string()]),
                "legacy agency kind {k} must be rejected on a node delegation"
            );
        }
    }

    #[test]
    fn infra_only_rejects_empty_and_other() {
        assert!(!scopes_are_infra_only(&[]));
        assert!(!scopes_are_infra_only(&["network_presence".to_string()])); // unprefixed
        assert!(!scopes_are_infra_only(&["read".to_string()]));
    }

    #[test]
    fn identity_type_set_membership() {
        // Now composes persist's `identity_type::set_contains` (CEG §7.0.1),
        // which is the COMMA-joined set form — the substrate canon. A single
        // token and a comma-joined set both resolve; whitespace is NOT a set
        // delimiter (that was our pre-alignment over-permissive parse).
        assert!(identity_type_contains("user", "user"));
        assert!(identity_type_contains("user,wise_authority", "user"));
        assert!(identity_type_contains(
            "user,wise_authority",
            "wise_authority"
        ));
        assert!(!identity_type_contains("node", "user"));
        assert!(!identity_type_contains("steward", "user"));
    }
}

/// **How `identity_ref` stands as a signer on this node now**: `None` when a
/// composite signature by it would be JUDGED here (its key record is held,
/// live and covers now), otherwise persist's refusal token
/// (`verify_unknown_key`, `verify_signer_revoked`, `verify_signer_not_covered`,
/// `verify_signer_waiting`, `verify_not_identity_ref`). Persist's own verify
/// is asked with a signature that cannot verify, so the answer is about the
/// key alone and is the same read an emergency command meets.
///
/// # Errors
/// The directory could not be read: not judged, never "unverifiable".
pub async fn signer_refusal(engine: &Engine, identity_ref: &str) -> Result<Option<&'static str>, String> {
    use ciris_persist::federation::edition2::composite_verify::{
        now_ms, verify_composite_via_directory, CompositeVerifyError,
    };
    let dir = engine.federation_directory();
    match verify_composite_via_directory(dir.as_ref(), b"", identity_ref, &[0u8; 3373], now_ms()).await {
        Ok(_) | Err(CompositeVerifyError::Invalid(_)) => Ok(None),
        Err(CompositeVerifyError::Directory(e)) => Err(format!("signer_refusal: {e}")),
        Err(e) => Ok(Some(e.token())),
    }
}
