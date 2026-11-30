//! **Offline-verifiable HUMANITY_ACCORD halt release** (CIRISServer#347, CC 4.2.1
//! / FSD `MESH_GOVERNANCE_AND_ADMIN_OPS.md` §3) — the tier-5 recovery path that
//! does not require the halted node to be running.
//!
//! # The defect this closes
//!
//! A tier-5 halt latches to disk and `exit(42)`s ([`crate::accord_halt`]). The
//! constitutional way back, [`crate::accord_reactivate`], needs the node's persist
//! `Engine` to read the LIVE family roster — which means the DB, the keystore, and
//! a host healthy enough to open both. Replication cannot deliver the un-halt at
//! all: replication is pull-based and a halted node pulls nothing. So recovery was
//! O(nodes) physical acts, and the FSD's §3 table now says so.
//!
//! That cost falls on the failure that is *most likely to actually happen* — **a
//! mistake, not an attack.** A kill switch whose false trip costs the same as a
//! real compromise is a kill switch operators hesitate to use, which is the worst
//! property a safety mechanism can have.
//!
//! # The shape
//!
//! A **release token** is an `accord:lifecycle:active` [`Invocation`] carrying
//! M-of-N accord cosignatures, whose `payload_sha256` is the digest of a
//! [`ReleaseBinding`] naming *exactly which latch on exactly which node* it ends.
//! The halt latch records that binding ([`HaltRecord::release_binding`]), so a
//! dark node's own latch file states what would lift it. Any transport works —
//! file drop, USB, QR, operator paste — because nothing is delivered *to* a
//! process; the bytes are read off disk by the boot gate.
//!
//! ## Offline-verifiable, and what that costs
//!
//! Verification touches **no network, no peer, no quorum, and no database**:
//!
//! | input | source |
//! |---|---|
//! | the accord family + its `quorum:M/N` | `humanity_accord_genesis()` — baked into the verify binary |
//! | the holders' hybrid public keys | `accord_holder_genesis_records()` — baked into the persist binary |
//! | what this token must release | the halt latch, in this node's `home` |
//! | the token | a file in this node's `home` |
//!
//! The price is that the authority is the **baked genesis family**, not the live
//! (possibly rotated / grown) one, because the live roster lives in the DB. This
//! is deliberate and it is not a weakening:
//!
//! - It is the *same class* of authority that can fire a halt — an accord quorum
//!   — never a single party, and never the operator.
//! - It is the authority [`crate::accord_reactivate`] *already* treats as the
//!   floor: that path's B2 review fix requires ≥1 signature resolved from the
//!   **pinned baked genesis**, precisely because the locally-readable roster "an
//!   operator with DB write could forge". Offline verification keeps the pinned
//!   half and drops the forgeable half. It does not invent a second rule.
//! - A family that has rotated past its founders still has
//!   [`crate::accord_reactivate`]: live M-of-N + ≥1 original. The two paths are
//!   the same ladder rung reached with different material, not two ladders.
//!
//! ## What the binding stops
//!
//! `payload_sha256` covers `{purpose, node_id, halt_invocation_id,
//! halt_payload_sha256, latch_id}`, and the signatures cover the whole invocation
//! including that digest. Therefore:
//!
//! - **another node** — a different `node_id` ⇒ a different digest ⇒ the
//!   signatures do not verify against the preimage this node reconstructs. A
//!   token is not a mesh-wide skeleton key.
//! - **another halt** — a different `invocation_id` / `payload_sha256` ⇒ refused.
//! - **a future halt on this node** — every latch mints a fresh CSPRNG `latch_id`,
//!   so a token cannot be stockpiled against a halt that has not happened. (This
//!   is stronger than `resumes_halt_id` alone, which pins the halt *id* but would
//!   still honour a re-latch of the same invocation.)
//! - **an earlier halt on this node** — same mechanism, other direction.
//! - **a tampered token** — any edit changes `canonical_bytes()`; the hybrid
//!   signatures fail. Any edit to the *binding block* is ignored outright: the
//!   expected digest is recomputed from the LATCH, never read from the token.
//!
//! ## What it deliberately does not stop
//!
//! An operator with filesystem write can still delete the latch. That was already
//! true (`load_halt_latch` reads the file's presence) and the halt never claimed
//! durability against a hostile local root — CC 4.2 puts the authority outside
//! the federation, not outside the disk. The property this module adds is
//! narrower and checkable: **nobody without an accord quorum can produce a
//! release the node will honour and log as authorized.**
//!
//! ## Composition, not re-implementation
//!
//! The signature preimage is [`Invocation::canonical_bytes`] (verify's encoder,
//! `LIFECYCLE_DOMAIN_PREFIX`-scoped so a halt signature can never be replayed
//! into it); the quorum check is [`verify_threshold_signatures`]; the roster and
//! `M` come from verify's own `accord_roster_from_family` /
//! `accord_quorum_from_family` over the baked genesis. This module composes **no**
//! signature preimage of its own — the last site that did was retired in #283
//! finding 3, and a second correct copy is still a copy that can only drift. The
//! only bytes assembled here are the release *payload*, canonicalized with
//! verify's [`jcs`] and hashed into the slot `payload_sha256` exists for.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use crate::gone::persist::federation::genesis::accord_holder_genesis_records;
use crate::gone::verify::accord_genesis::{
    accord_quorum_from_family, accord_roster_from_family, humanity_accord_genesis,
};
use crate::gone::verify::humanity_accord::{Invocation, InvocationKind};
use crate::gone::verify::jcs;
use crate::gone::verify::threshold::{
    verify_threshold_signatures, ThresholdMember, ThresholdSignature,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::accord_halt::{halt_latch_path, HaltRecord};

/// Domain tag inside the release payload. Distinct from every other payload this
/// node hashes, so a digest computed for another purpose can never coincide with
/// a release binding.
pub const RELEASE_BINDING_PURPOSE: &str = "ciris.accord.halt_release.v1";

/// The file an operator drops into the node `home` to present a release token.
/// Boot consumes it ([`crate::accord_halt::load_halt_latch`]); the
/// `ciris-server accord release --token <path>` CLI takes it from anywhere.
pub const RELEASE_TOKEN_FILE: &str = "HUMANITY_ACCORD_RELEASE.json";

/// Append-only JSONL journal of every release *attempt* — honoured and refused
/// alike. A release is a governance act and must be at least as auditable as the
/// halt that it ends.
pub const RELEASE_JOURNAL_FILE: &str = "HUMANITY_ACCORD_RELEASES.jsonl";

/// Cap on journal lines surfaced by [`read_release_journal`] (the file itself is
/// never truncated — a governance log that rotates itself is not a log).
const MAX_JOURNAL_LINES_READ: usize = 256;

/// Where the boot gate looks for a presented token.
#[must_use]
pub fn release_token_path(home: &Path) -> PathBuf {
    home.join(RELEASE_TOKEN_FILE)
}

/// Where honoured/refused releases are journaled.
#[must_use]
pub fn release_journal_path(home: &Path) -> PathBuf {
    home.join(RELEASE_JOURNAL_FILE)
}

/// **What a release token must be bound to** — derived from the halt latch, never
/// from the token. Its JCS digest is the `payload_sha256` the accord signs over.
///
/// Every field narrows the token: `node_id` to one node, `halt_invocation_id` +
/// `halt_payload_sha256` to one halt, `latch_id` to one *instance* of that halt
/// being latched here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBinding {
    /// The federation `key_id` of the node whose latch this releases.
    pub node_id: String,
    /// `invocation_id` of the `CONSTITUTIONAL` halt being ended.
    pub halt_invocation_id: String,
    /// `payload_sha256` of that halt invocation.
    pub halt_payload_sha256: String,
    /// CSPRNG id minted when THIS latch was written — the anti-replay-across-halts
    /// discriminator.
    pub latch_id: String,
}

impl ReleaseBinding {
    /// Read the binding a latched [`HaltRecord`] demands.
    ///
    /// # Errors
    ///
    /// Fails closed when the latch predates #347 (any of the three binding fields
    /// absent) — such a latch names nothing a token could be bound to, so no token
    /// may release it and the operator is sent to `accord reactivate`.
    pub fn from_halt_record(record: &HaltRecord) -> Result<Self> {
        let missing = |what: &str| -> anyhow::Error {
            anyhow::anyhow!(
                "this halt latch carries no {what}: it was written before the offline release \
                 token existed (CIRISServer#347), so there is nothing a token could bind to. \
                 Use `ciris-server accord reactivate --proof <lifecycle-active.json>` (which \
                 reads the live family from persist) to clear it."
            )
        };
        let node_id = record.node_id.clone().filter(|s| !s.is_empty());
        let halt_payload_sha256 = record.halt_payload_sha256.clone().filter(|s| !s.is_empty());
        let latch_id = record.latch_id.clone().filter(|s| !s.is_empty());
        Ok(Self {
            node_id: node_id.ok_or_else(|| missing("node_id"))?,
            halt_invocation_id: record.invocation_id.clone(),
            halt_payload_sha256: halt_payload_sha256
                .ok_or_else(|| missing("halt_payload_sha256"))?,
            latch_id: latch_id.ok_or_else(|| missing("latch_id"))?,
        })
    }

    /// The release payload, as the accord reads it. Carries [`RELEASE_BINDING_PURPOSE`]
    /// so the digest cannot collide with any other payload this node hashes.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "purpose": RELEASE_BINDING_PURPOSE,
            "node_id": self.node_id,
            "halt_invocation_id": self.halt_invocation_id,
            "halt_payload_sha256": self.halt_payload_sha256,
            "latch_id": self.latch_id,
        })
    }

    /// `sha256(JCS(payload))`, lowercase hex — the value a conformant release
    /// token carries in `invocation.payload_sha256`.
    ///
    /// JCS is verify's canonicalizer ([`jcs::canonicalize`]); this is a *payload*
    /// digest, not a signature preimage (the preimage is
    /// [`Invocation::canonical_bytes`]).
    ///
    /// # Errors
    ///
    /// [`anyhow::Error`] if JCS canonicalization faults.
    pub fn payload_sha256(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let bytes = jcs::canonicalize(&self.to_json())
            .map_err(|e| anyhow::anyhow!("canonicalize the release binding: {e}"))?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

/// The artifact an operator presents to a halted node.
///
/// Wire-compatible in spirit with [`crate::accord_reactivate::ReactivationProof`]
/// (an invocation + cosignatures); the difference is *where the authority comes
/// from* (baked genesis vs. live persist roster) and *what the invocation is bound
/// to* (a specific latch instance vs. only the halt id).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseToken {
    /// The `accord:lifecycle:active` invocation. Its `resumes_halt_id` MUST name
    /// the latched halt and its `payload_sha256` MUST equal the latch's binding
    /// digest.
    pub invocation: Invocation,
    /// ≥M accord-holder cosignatures over [`Invocation::canonical_bytes`].
    pub signatures: Vec<ThresholdSignature>,
    /// The binding in the clear, so a human can read what the token releases.
    /// **Advisory only** — verification recomputes the expected digest from the
    /// LATCH and compares against `invocation.payload_sha256`. Editing this block
    /// changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<Value>,
}

/// Who may authorize a release, and at what threshold.
#[derive(Debug, Clone)]
pub struct ReleaseAuthority {
    /// The seats whose cosignatures count.
    pub roster: Vec<ThresholdMember>,
    /// M — distinct valid hybrid cosignatures required.
    pub threshold: usize,
    /// Provenance of the two above, journaled with every release.
    pub source: String,
}

/// Provenance string for the production authority.
pub const AUTHORITY_SOURCE_BAKED: &str = "baked-humanity-accord-genesis";

/// **The offline authority**: the baked HUMANITY_ACCORD family genesis resolved
/// against the baked holder key records — verify's pinned family + persist's
/// pinned pubkeys, both compiled into this binary. No network, no DB, no peer.
///
/// The roster and `M` are read by verify's own resolvers, so the one-seat /
/// duplicate-pubkey / strict-majority gates apply here exactly as they do at
/// every other accord gate.
///
/// # Errors
///
/// Fails closed when the genesis is not baked, the pinned holder directory does
/// not resolve the family's members, or the declared quorum is not a strict
/// majority. No anchor ⇒ no release, never a partial one.
pub fn baked_release_authority() -> Result<ReleaseAuthority> {
    todo!("0.6 rev1: baked_release_authority used a substrate API that is gone ([E0423] expected function, found module accord_holder_genesis_records: not a function)")
}

/// What a verified release proved. Journaled verbatim.
#[derive(Debug, Clone, Serialize)]
pub struct ReleaseVerdict {
    /// `invocation_id` of the `lifecycle:active` that authorized this release.
    pub release_invocation_id: String,
    /// Count of distinct seats whose hybrid cosignature verified.
    pub valid_signers: usize,
    /// M required.
    pub threshold: usize,
    /// N — the resolved roster size.
    pub roster_size: usize,
    /// Where the roster + M came from ([`AUTHORITY_SOURCE_BAKED`] in prod).
    pub authority_source: String,
    /// The binding digest that was satisfied (recomputed from the latch).
    pub bound_payload_sha256: String,
    /// The latch instance released.
    pub latch_id: String,
    /// The node the binding named.
    pub node_id: String,
}

/// Verify a release token against a latched halt — the whole gate, offline.
///
/// Checks, in order (binding before signatures so a mis-addressed token reports
/// *that* rather than an opaque quorum failure):
///
/// 1. the latch carries a release binding at all (else: pre-#347 latch);
/// 2. the token is `accord:lifecycle:active` — the wire- and scope-isolated
///    resumption domain, so no `CONSTITUTIONAL` halt signature can be replayed
///    into it;
/// 3. `resumes_halt_id` names THIS latch's halt (CC 4.2.1.3). Together with (2)
///    this satisfies verify's structural resumption rule *a fortiori* — it is the
///    same rule pinned to one value, not a second copy of it;
/// 4. `payload_sha256` equals the digest recomputed **from the latch**;
/// 5. the token has not expired (see [`release_reference_time`] for the clock rule);
/// 6. ≥M distinct valid hybrid cosignatures from `authority` over
///    [`Invocation::canonical_bytes`].
///
/// # Errors
///
/// [`anyhow::Error`] naming the first failed check. Every failure is fail-closed:
/// the caller must leave the latch in place.
pub fn verify_release_token(
    record: &HaltRecord,
    token: &ReleaseToken,
    authority: &ReleaseAuthority,
    now_rfc3339: &str,
) -> Result<ReleaseVerdict> {
    todo!("0.6 rev1: verify_release_token used a substrate API that is gone ([E0609] no field invocation_kind on type humanity_accord::Invocation: unknown field)")
}

/// The instant expiry is judged against: `max(now, latched_at)` — the wall clock,
/// **floored** at the halt already on disk.
///
/// A halted node has been dark, possibly for months, possibly with a dead RTC, so
/// its clock is the least trustworthy input in the room. The floor is what makes
/// the expiry check mean something anyway:
///
/// - **backwards / stopped clock** (`now` < `latched_at`): without a floor, a
///   node reading 1970 would accept *any* token, including one whose window
///   closed before this latch existed — which cannot be a legitimate release for
///   it. The floor refuses that. It is never more lenient than the raw clock.
/// - **fast clock** (`now` > `latched_at`): the floor does nothing and the raw
///   clock governs, so a mis-set-into-the-future node fails closed and the
///   operator mints a fresh token. That is the safe direction, and it is cheap:
///   minting needs the quorum they already have.
///
/// The floor is defence in depth, not the anti-replay mechanism — `latch_id` is
/// (a token cannot be minted before the halt that produced its binding).
#[must_use]
pub fn release_reference_time(
    record: &HaltRecord,
    now_rfc3339: &str,
) -> chrono::DateTime<chrono::Utc> {
    let now = parse_rfc3339(now_rfc3339).unwrap_or_else(|_| chrono::Utc::now());
    match parse_rfc3339(&record.latched_at) {
        Ok(latched) if latched > now => latched,
        _ => now,
    }
}

fn parse_rfc3339(s: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    Ok(chrono::DateTime::parse_from_rfc3339(s)
        .with_context(|| format!("parse RFC-3339 instant {s:?}"))?
        .with_timezone(&chrono::Utc))
}

/// **Producer side** — the unsigned `lifecycle:active` invocation the accord seats
/// cosign to release a specific latch. Holds no keys: each holder signs
/// [`Invocation::canonical_bytes`] on their own device, exactly as for a halt.
///
/// Producer and verifier live in one module on purpose — the round-trip
/// ([`tests::round_trip_release_clears_the_latch`]) is the contract.
///
/// # Errors
///
/// [`anyhow::Error`] if the binding cannot be canonicalized.
pub fn build_release_invocation(
    binding: &ReleaseBinding,
    invocation_id: &str,
    nonce: &str,
    asserted_at: &str,
    valid_until: &str,
) -> Result<Invocation> {
    todo!("0.6 rev1: build_release_invocation used a substrate API that is gone ([E0599] no associated function or constant named LifecycleActive found for struct InvocationKind in the current scope: associated function o)")
}

/// The **release request** a dark node emits for the accord to sign: what the
/// latch demands, the exact invocation to cosign, and the byte string to sign.
///
/// This is what makes the token mintable at all — the halt latch alone states the
/// binding, and this turns it into a ceremony input. Pure function of the latch;
/// no keys, no DB, no network.
///
/// # Errors
///
/// [`anyhow::Error`] if the latch carries no binding or the baked authority does
/// not resolve.
pub fn build_release_request(record: &HaltRecord, ttl_hours: i64) -> Result<Value> {
    todo!("0.6 rev1: build_release_request used a substrate API that is gone ([E0599] no method named canonical_bytes found for struct humanity_accord::Invocation in the current scope: method not found in humanity_acco)")
}

/// CEG §0.5 canonical RFC-3339 (`YYYY-MM-DDTHH:MM:SS.sssZ`).
fn canonical_rfc3339(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Verify a token and, on success, clear the latch — **the whole release act**.
///
/// Ordering is chosen for the audit trail: the journal entry is written *before*
/// the latch is removed, so a release that verified is recorded even if the
/// removal then fails (and that failure gets its own line). Refusals are
/// journaled too — a rejected release attempt on a halted node is exactly the
/// event an incident review needs.
///
/// # Errors
///
/// [`anyhow::Error`] if verification fails (the latch is left in place) or if the
/// latch could not be removed after a verified release.
pub fn honor_release_token(
    home: &Path,
    record: &HaltRecord,
    token: &ReleaseToken,
    authority: &ReleaseAuthority,
    now_rfc3339: &str,
) -> Result<ReleaseVerdict> {
    let verdict = match verify_release_token(record, token, authority, now_rfc3339) {
        Ok(v) => v,
        Err(e) => {
            journal_rejection(home, record, token, now_rfc3339, &e.to_string());
            return Err(e);
        }
    };

    let entry = json!({
        "event": "accord_halt_release",
        "outcome": "honored",
        "released_at": now_rfc3339,
        "verdict": verdict,
        "halt_record": record,
        "release_token": token,
    });
    append_journal_line(home, &entry).context(
        "write the release audit journal (a release is a governance act and must leave a trace)",
    )?;

    let latch = halt_latch_path(home);
    if let Err(e) = std::fs::remove_file(&latch) {
        let _ = append_journal_line(
            home,
            &json!({
                "event": "accord_halt_release",
                "outcome": "latch_removal_failed",
                "released_at": now_rfc3339,
                "latch": latch.display().to_string(),
                "error": e.to_string(),
            }),
        );
        bail!(
            "the release token VERIFIED but the halt latch {} could not be removed: {e} — the \
             node stays down (fail-secure). The verified release is journaled.",
            latch.display()
        );
    }

    // Consume the presented token so a stale file does not re-trip the gate on
    // every boot. It is preserved verbatim in the journal.
    let _ = std::fs::remove_file(release_token_path(home));
    Ok(verdict)
}

/// Boot-gate entry point: a token file is present next to the latch — verify it
/// and clear the latch, or refuse with the reason.
///
/// Reads the latch body the caller already has (the gate reads it for its error
/// message), so the file is not read twice.
///
/// # Errors
///
/// [`anyhow::Error`] if the latch is unparseable, the token is unparseable, the
/// baked authority does not resolve, or verification fails.
pub fn consume_presented_release_token(home: &Path, latch_body: &str) -> Result<ReleaseVerdict> {
    let record: HaltRecord = serde_json::from_str(latch_body).context(
        "the halt latch is not a parseable HaltRecord, so no release token can be bound to it \
         (fail-secure: the node stays down)",
    )?;
    let token_path = release_token_path(home);
    let bytes = std::fs::read(&token_path)
        .with_context(|| format!("read the presented release token {}", token_path.display()))?;
    let token: ReleaseToken = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "parse the presented release token {} as {{invocation, signatures}}",
            token_path.display()
        )
    })?;
    let authority = baked_release_authority()?;
    let now = canonical_rfc3339(chrono::Utc::now());
    honor_release_token(home, &record, &token, &authority, &now)
}

/// Append one JSON line to the release journal.
///
/// # Errors
///
/// [`std::io::Error`] wrapped, if the journal cannot be opened or written.
pub fn append_journal_line(home: &Path, entry: &Value) -> Result<()> {
    use std::io::Write as _;
    let path = release_journal_path(home);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("open the release journal {}", path.display()))?;
    writeln!(f, "{entry}").with_context(|| format!("append to {}", path.display()))?;
    Ok(())
}

/// Journal a refusal — but not the same refusal twice in a row, so a supervisor
/// restart-looping a halted node cannot grow the journal without bound.
fn journal_rejection(
    home: &Path,
    record: &HaltRecord,
    token: &ReleaseToken,
    now_rfc3339: &str,
    reason: &str,
) {
    todo!("0.6 rev1: journal_rejection used a substrate API that is gone ([E0609] no field invocation_id on type humanity_accord::Invocation: unknown field)")
}

/// Read back the release journal (oldest-first, last [`MAX_JOURNAL_LINES_READ`]).
/// Never fails: an absent or partly-corrupt journal reads as the lines that parse.
#[must_use]
pub fn read_release_journal(home: &Path) -> Vec<Value> {
    let Ok(body) = std::fs::read_to_string(release_journal_path(home)) else {
        return Vec::new();
    };
    let all: Vec<Value> = body
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let skip = all.len().saturating_sub(MAX_JOURNAL_LINES_READ);
    all.into_iter().skip(skip).collect()
}

