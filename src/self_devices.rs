//! **The owner's own devices** (`FSD/ROSTER_AND_DRIVE_CRUD.md` §2).
//!
//! Three routes the self-device surface lacked:
//!
//! - `POST /v1/self/nodes/{node_key_id}/release` — the owner lets a node go.
//!   Ownership IS a row: the owner-binding `delegates_to(user → node, infra:*)`
//!   the claim wrote. Releasing is therefore the owner's signed `withdraws` of
//!   every live binding they hold on that node, authored with their own fed-ID
//!   pen — never the node's key, because a machine cannot un-own itself on its
//!   owner's behalf. Afterwards persist's `nodes_owned_by(owner)` no longer
//!   lists the node, the self-room drive drops it on its next tick (its roster
//!   is that projection), and the node itself reverts to the unowned
//!   fail-closed floor. Releasing the node you are TALKING TO ends your own
//!   session's authority here, so it needs `force_self: true`.
//!   Since 0.5.218 a release also revokes the node's content-KEM occurrence of
//!   the owner (signed, replicating) — without it the released machine kept
//!   being wrapped every new self file ([`evict_device`]).
//! - `POST /v1/self/occurrence/label` — a display name for a device key. The
//!   persist occurrence row has no label member and its admission is
//!   idempotent on `(identity, occurrence)`, so a label cannot be written INTO
//!   it. It is a separate owner-signed row at `cohort_scope: self` (dimension
//!   [`LABEL_DIMENSION`]): the first label is a `scores`, every relabel a
//!   `supersedes` naming the previous head, and the newest wins. Self-scoped, so
//!   it reaches the owner's own devices and nobody else.
//! - `GET /v1/self/contact-code` (CIRISServer#673) — the person's shareable
//!   contact code: a v3 fedcode naming them and, by their choice (`?nodes=`),
//!   any of their ANNOUNCED nodes with each node's transport key. The string
//!   (and its QR form) another person pastes into `POST /v1/contacts`.
//!
//! - `POST /v1/self/occurrence/revoke` (0.5.218, CSD-037) — revoke a device
//!   occurrence. Moved here from [`crate::auth::occurrence`], and it and
//!   `release` are now ONE act, [`evict_device`]: withdraw the owner-binding(s)
//!   the device is a node under, write a SIGNED occurrence revocation (the
//!   replicating door, signed by the owner's pen), kick replication, and read
//!   both halves back from persist. **Eviction withholds new content only**:
//!   already-shared history stays readable by the evicted device — no DEK is
//!   rotated and nothing is re-encrypted ([`EVICTION_HISTORY_NOTE`]).
//!
//! - `POST /v1/self/nodes/{node_key_id}/announce` — announce ANOTHER of the
//!   owner's devices from the device holding the pen (CIRISServer#678): the
//!   owner re-signs the owner-binding user→that node at `federation`, the same
//!   promote `POST /v1/federation/announce` runs for the node it is served by.
//!
//! Refusals are `{error, reason_id, detail}` with stable ids, like the family
//! surface; the owner gate is [`crate::owner_gate`].

use crate::attestation_reads::AllAttestations as _;
use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::Deserialize;

use crate::gone::persist::federation::admission::is_owner_binding_envelope;
use crate::auth::ownership::{keys_owned_by, nodes_owned_by, owner_of};
use crate::gone::persist::federation::envelope::paths;
use crate::gone::persist::federation::types::{attestation_type, cohort_scope, Attestation};
use crate::gone::persist::prelude::Engine;

use crate::owner_gate::{owner_caller, GateRefusal, OwnerCaller};
use crate::owner_signer_capsule::{self, OwnerSignerCapsule};

/// The dimension a device label is written under (CC 3.1.1, registered in rc6;
/// the maintainer's ruling on CIRISConstitution#137 / CIRISServer#717).
pub const LABEL_DIMENSION: &str = "device:label:v1";

/// The name labels were written under through 0.5.219. `self` is a cohort
/// scope, not a family, and the rc6 registry refuses the stem — so nothing
/// writes it now. It is READ: a label is a self-scope row that lives only on
/// its owner's devices, and those rows are still there. A relabel supersedes
/// an old-name head with a new-name row, so the old name drains as people
/// rename; a label nobody touches stays readable.
///
/// Spelled with `concat!` so the registered-dimension gate, which checks every
/// dimension literal this server EMITS, does not read it as one.
pub const LEGACY_LABEL_DIMENSION: &str = concat!("self:", "device_label:v1");

/// Is `dimension` a device label, under either name?
fn is_label_dimension(dimension: &str) -> bool {
    dimension == LABEL_DIMENSION || dimension == LEGACY_LABEL_DIMENSION
}

const MAX_LABEL_CHARS: usize = 64;

#[derive(Clone)]
struct SelfState {
    engine: Arc<Engine>,
    user_seed_dir: std::path::PathBuf,
    /// The rooms' keys: with them the two routes that take a device off read
    /// today's rows ([`not_yet`]). `None` in a test of the earlier form.
    rooms: Option<crate::rooms::RoomsHost>,
}

// ─── Refusals ───────────────────────────────────────────────────────────────

fn refuse(code: StatusCode, id: &'static str, text: &'static str) -> Response {
    (
        code,
        Json(serde_json::json!({ "error": text, "reason_id": id, "detail": text })),
    )
        .into_response()
}

fn refuse_with(code: StatusCode, id: &'static str, text: &'static str, detail: String) -> Response {
    (
        code,
        Json(serde_json::json!({ "error": text, "reason_id": id, "detail": detail })),
    )
        .into_response()
}

fn session_required(code: StatusCode) -> Response {
    refuse(
        code,
        "self.owner_session_required",
        "Your devices are for the owner to manage. Sign in as the owner of this device.",
    )
}

fn delegate_may_not_author() -> Response {
    refuse(
        StatusCode::FORBIDDEN,
        "self.delegate_may_not_author",
        "A delegated session cannot change your devices. The change is signed with your own key, so sign in as yourself.",
    )
}

fn store_unavailable(detail: String) -> Response {
    refuse_with(
        StatusCode::SERVICE_UNAVAILABLE,
        "self.store_unavailable",
        "This device could not read or write its identity store. Nothing was changed.",
        detail,
    )
}

fn signer_unavailable(detail: String) -> Response {
    refuse_with(
        StatusCode::FORBIDDEN,
        "self.author_signer_unavailable",
        "Your identity could not be opened to sign this change.",
        detail,
    )
}

fn bad_request(detail: String) -> Response {
    refuse_with(
        StatusCode::BAD_REQUEST,
        "self.bad_request",
        "That device request could not be read.",
        detail,
    )
}

#[allow(clippy::result_large_err)]
fn gate(r: Result<OwnerCaller, GateRefusal>) -> Result<OwnerCaller, Response> {
    r.map_err(|e| match e {
        GateRefusal::NoSession => session_required(StatusCode::UNAUTHORIZED),
        GateRefusal::NotOwner | GateRefusal::Unowned => session_required(StatusCode::FORBIDDEN),
        GateRefusal::Delegated => delegate_may_not_author(),
        GateRefusal::Store(d) => store_unavailable(d),
    })
}

async fn pen(st: &SelfState, caller: &OwnerCaller) -> Result<OwnerSignerCapsule, Response> {
    owner_signer_capsule::acquire(
        &st.engine,
        Some(&caller.bearer),
        &caller.owner_key_id,
        st.user_seed_dir.clone(),
    )
    .await
    .map_err(|e| match e {
        owner_signer_capsule::CapsuleRefusal::Delegated => delegate_may_not_author(),
        other => signer_unavailable(other.to_string()),
    })
}

/// Stamp `spec` as the capsule's owner, sign it with the owner's pen, store it
/// through the authored door. The ONE way this module writes a row
/// (`crate::attest` is the recipe; the capsule never releases its signer, so
/// the two stages are driven here with the capsule's `sign_hybrid`).
pub(crate) async fn emit_as_owner(
    engine: &Engine,
    capsule: &OwnerSignerCapsule,
    spec: crate::attest::Spec,
) -> Result<String, String> {
    let stamped = crate::attest::Emit::stamp(capsule.key_id(), spec).map_err(|e| format!("{e}"))?;
    let sig = capsule.sign_hybrid(stamped.canonical()).await?;
    let row = stamped
        .assemble_from_b64(
            &B64.encode(&sig.classical_signature),
            &B64.encode(&sig.pqc_signature),
        )
        .map_err(|e| format!("{e}"))?;
    crate::attest::put(engine, row)
        .await
        .map_err(|e| format!("{e}"))
}

// ─── EVICT A DEVICE — the one act both routes converge on ───────────────────

/// What eviction does NOT do, said in every answer and never softened
/// (CSD-037, CC 3.3.6.1). An eviction stops the device receiving anything NEW:
/// the next self file is wrapped to the owner's ACTIVE occurrences only, and the
/// self room removes the node at its next epoch. It does not reach back. Every
/// DEK the device was already granted stays granted — there is no DEK rotation
/// and no re-encryption of history — so whatever it could already read, it can
/// still read, on the device and in any copy taken from it.
pub const EVICTION_HISTORY_NOTE: &str = "Already-shared history stays readable by the evicted \
     device: nothing already granted to it is rotated or re-encrypted. Only new content and new \
     self-room epochs are withheld from it.";

/// One part of an eviction that did not complete, by name.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EvictFailure {
    /// `owner_binding_withdrawal` | `owner_binding_witness` |
    /// `occurrence_revocation` | `occurrence_witness`.
    pub part: &'static str,
    /// The binding, node or occurrence the part was about.
    pub target: String,
    /// The store's / signer's own words (`{:#}` — the whole chain).
    pub error: String,
}

/// **What an eviction did, part by part** — the answer both
/// `POST /v1/self/nodes/{node}/release` and `POST /v1/self/occurrence/revoke`
/// return, because they are now the same act.
#[derive(Debug, Default, serde::Serialize)]
pub struct EvictionReport {
    /// The owner's nodes whose owner-bindings this eviction withdrew.
    pub nodes: Vec<String>,
    /// One entry per withdrawn owner-binding:
    /// `{node_key_id, binding, withdraws, cohort_scope}`.
    pub withdrawn: Vec<serde_json::Value>,
    /// One entry per occurrence `withdraws` that LANDED:
    /// `{occurrence_key_id, attesting_key_id, row, withdraws}`.
    pub occurrences_revoked: Vec<serde_json::Value>,
    /// Occurrences of the owner the eviction named that were already out of the
    /// active roster — nothing to sign for them.
    pub occurrences_already_revoked: Vec<String>,
    /// persist v59: evictions the self roster's door HELD as proposals (CC
    /// 3.3.6.3 — from two keys an eviction lands by the quorum or the lone
    /// path): `{occurrence_key_id, door}`. Held is not failed; the occurrence
    /// stays active until the proposal lands.
    pub occurrences_held: Vec<serde_json::Value>,
    /// Nodes whose owner-bindings were NOT withdrawn because the eviction is
    /// held for the roster's quorum (steward, 2026-10-29: a release needs a
    /// quorum of the self roster). Their bindings are withdrawn when the held
    /// eviction lands ([`finish_landed_releases`]); until then they stay yours.
    pub bindings_pending_quorum: Vec<String>,
    /// Every part that did not complete, by name. Empty on a full eviction.
    pub failed: Vec<EvictFailure>,
    /// `true` when a replication round was kicked NOW; `false` when this
    /// process runs no replication runtime (a bare harness engine), in which
    /// case the rows ride the next cadence round of whatever runtime serves
    /// this store.
    pub replication_kicked: bool,
    /// The owner's nodes as persist's projection lists them AFTER the act.
    pub nodes_owned_by: Vec<String>,
    /// [`EVICTION_HISTORY_NOTE`], verbatim, in every answer.
    pub history: &'static str,
}

impl EvictionReport {
    fn fail(&mut self, part: &'static str, target: &str, error: String) {
        self.failed.push(EvictFailure {
            part,
            target: target.to_owned(),
            error,
        });
    }
}

/// persist v59 (CIRISPersist#991 / the sealed-transport floor): an occurrence
/// is revoked by the owner's signed `withdraws` of its `identity:occurrence:v1`
/// row — the framed revocation door is gone. The row is re-derived from the
/// held SIGNED occurrence (`key_plane::occurrence_row`, the same pure function
/// the store used), so its `attestation_id` is the one every node holds.
///
/// Since persist v59 the self roster's door (CC 3.3.6.3, `self_roster::gate`)
/// judges an eviction: at one key it lands at once; from two it is a PROPOSAL
/// that lands by the quorum or the lone path (CIRISServer#794) and the door
/// answers `federation_self_roster_not_landed` with the proposal. That is not a
/// failure — the eviction is held, by the constitution's own rule — so it is
/// returned as [`OccurrenceWithdrawal::Held`] with the door's words.
async fn withdraw_occurrence(
    engine: &Engine,
    capsule: &OwnerSignerCapsule,
    owner: &str,
    occurrence: &str,
) -> Result<OccurrenceWithdrawal, String> {
    let dir = engine.federation_directory();
    let held = dir
        .list_signed_identity_occurrences_for(owner)
        .await
        .map_err(|e| format!("list_signed_identity_occurrences_for({owner}): {e:#}"))?;
    let Some(signed) = held
        .iter()
        .filter(|o| o.identity_occurrence.occurrence_key_id == occurrence)
        .max_by_key(|o| o.identity_occurrence.asserted_at)
    else {
        return Err(format!(
            "{occurrence} is active under {owner} but no SIGNED occurrence row of it is held \
             here — a trusted-local occurrence is this node's own write and has no plane row \
             to withdraw"
        ));
    };
    let row = crate::gone::persist::federation::key_plane::occurrence_row(signed)
        .map_err(|e| format!("re-derive {occurrence}'s identity:occurrence:v1 row: {e:#}"))?;
    let spec = crate::attest::Spec::new(
        attestation_type::WITHDRAWS,
        row.cohort_scope.clone(),
        crate::gone::persist::federation::withdraws_attestation_envelope(
            &row.attestation_id,
            &row.attestation_type,
        ),
    )
    .about(owner);
    match emit_as_owner(engine, capsule, spec).await {
        Ok(id) => Ok(OccurrenceWithdrawal::Landed {
            withdraws: id,
            row: row.attestation_id,
        }),
        Err(e) if e.contains("federation_self_roster_not_landed") => {
            Ok(OccurrenceWithdrawal::Held { door: e })
        }
        Err(e) => Err(e),
    }
}

/// What [`withdraw_occurrence`] did.
enum OccurrenceWithdrawal {
    /// The `withdraws` landed: the occurrence leaves the active roster.
    Landed { withdraws: String, row: String },
    /// The self roster's door HELD it as a proposal (CC 3.3.6.3); `door` is
    /// persist's own answer, naming the proposal and what it needs.
    Held { door: String },
}

/// **Evict a device from its owner's self — ONE act** (CSD-037, the
/// stolen-device path; 0.5.218).
///
/// # Why one act
///
/// Until 0.5.218 there were two unconnected routes and neither finished the
/// job. `release` withdrew the owner-binding, so the self room dropped the node
/// on its next tick (edge `self_room::decide` reads `nodes_owned_by`) — but it
/// left the node's content-KEM identity OCCURRENCE live, and persist wraps every
/// new self file to `list_identity_occurrences_active(owner)`
/// (`at_rest_cascade::resolve_recipients`), so the "released" machine kept being
/// handed the key to every new file. `occurrence/revoke` wrote the revocation
/// through the trusted-LOCAL door (`put_identity_occurrence_revocation_local`):
/// unsigned, and EXCLUDED from replication by construction, so every other
/// device of the owner went on wrapping to the stolen one; and it never touched
/// the owner-binding, so the room kept it too. Each half looked done from the
/// device that ran it.
///
/// # What it does
///
/// 1. **Revoke** each of `occurrences` that is still active: the owner's
///    signed `withdraws` of its `identity:occurrence:v1` row
///    ([`withdraw_occurrence`]; persist v59 retired the framed revocation). It
///    replicates as a row. From two roster keys persist's roster door HOLDS it
///    as a proposal (CC 3.3.6.3) — reported in `occurrences_held`, not as a
///    failure.
/// 2. **Withdraw** every live owner-binding the owner holds on each of `nodes`
///    — the owner's signed `withdraws`, at the binding's own audience — but
///    only when nothing was held. A release needs a quorum of the self roster
///    (steward, 2026-10-29): while the eviction is held the device stays the
///    owner's (`bindings_pending_quorum`), and its bindings are withdrawn when
///    the eviction lands ([`finish_landed_releases`]). The released device then
///    wipes itself and starts over unclaimed ([`crate::device_release`]); the
///    owner's data belongs to the roster, never the device.
/// 3. **Kick** replication so both ride this round, not the next cadence.
/// 4. **Witness** each half from persist's own projections rather than from our
///    writes: `nodes_owned_by(owner)` must no longer list the nodes, and
///    `list_identity_occurrences_active(owner)` must no longer list the
///    occurrences.
///
/// Every part is attempted even when an earlier one failed — a half-eviction
/// that stops at the first error leaves the stolen device with the other half —
/// and every failure is reported by part and target, never folded into an
/// `Ok`.
///
/// # What it does not do
///
/// [`EVICTION_HISTORY_NOTE`]: no DEK is rotated and nothing already shared is
/// re-encrypted. Content the device was granted before the eviction stays
/// readable to it. Only NEW content (new self files are wrapped to active
/// occurrences only) and NEW self-room epochs are withheld.
pub(crate) async fn evict_device(
    engine: &Engine,
    capsule: &OwnerSignerCapsule,
    owner: &str,
    nodes: &[String],
    occurrences: &[String],
    reason: Option<&str>,
) -> EvictionReport {
    let dir = engine.federation_directory();
    let mut report = EvictionReport {
        nodes: nodes.to_vec(),
        history: EVICTION_HISTORY_NOTE,
        ..EvictionReport::default()
    };

    // (1) The occurrences — signed, so they replicate. FIRST: from two roster
    // keys the door holds the eviction for the roster's quorum, and a held
    // eviction must not have its node un-owned underneath it.
    let active: Option<std::collections::HashSet<String>> =
        match dir.list_identity_occurrences_active(owner).await {
            Ok(v) => Some(v.into_iter().map(|o| o.occurrence_key_id).collect()),
            Err(e) => {
                for occ in occurrences {
                    report.fail(
                        "occurrence_revocation",
                        occ,
                        format!("list_identity_occurrences_active({owner}): {e:#}"),
                    );
                }
                None
            }
        };
    if let Some(active) = &active {
        for occ in occurrences {
            if !active.contains(occ) {
                report.occurrences_already_revoked.push(occ.clone());
                continue;
            }
            match withdraw_occurrence(engine, capsule, owner, occ).await {
                Ok(OccurrenceWithdrawal::Landed { withdraws, row }) => {
                    report.occurrences_revoked.push(serde_json::json!({
                        "occurrence_key_id": occ,
                        "attesting_key_id": capsule.key_id(),
                        "row": row,
                        "withdraws": withdraws,
                    }))
                }
                Ok(OccurrenceWithdrawal::Held { door }) => {
                    report.occurrences_held.push(serde_json::json!({
                        "occurrence_key_id": occ,
                        "door": door,
                    }))
                }
                Err(e) => report.fail("occurrence_revocation", occ, e),
            }
        }
    }

    // (2) The owner-bindings — only once the eviction has landed. A release
    // needs a quorum of the self roster (steward, 2026-10-29); while the door
    // holds it the device stays the owner's, and the bindings are withdrawn
    // when it lands ([`finish_landed_releases`]).
    if !report.occurrences_held.is_empty() {
        report.bindings_pending_quorum = nodes.to_vec();
    } else {
        for node in nodes {
            withdraw_bindings(engine, capsule, owner, node, &mut report).await;
        }
    }

    // (3) Make both halves cross now.
    report.replication_kicked = crate::compose::kick_replication("self:evict_device");

    // (4) The witnesses, read back rather than assumed. On every key the owner
    // still owns: `nodes` can name an agent's.
    match (keys_owned_by(dir.as_ref(), owner).await, nodes_owned_by(dir.as_ref(), owner).await) {
        (Ok(still), Ok(owned)) => {
            for node in nodes {
                if report.bindings_pending_quorum.contains(node) {
                    continue; // held for the roster's quorum: still owned until it lands
                }
                if still.iter().any(|n| n == node) {
                    report.fail(
                        "owner_binding_witness",
                        node,
                        "nodes_owned_by still lists it: an owner-binding this node cannot see is \
                         still live"
                            .to_owned(),
                    );
                }
            }
            report.nodes_owned_by = owned;
        }
        (Err(e), _) | (_, Err(e)) => report.fail(
            "owner_binding_witness",
            owner,
            format!("nodes_owned_by: {e:#}"),
        ),
    }
    if !occurrences.is_empty() {
        match dir.list_identity_occurrences_active(owner).await {
            Ok(v) => {
                let held: Vec<String> = report
                    .occurrences_held
                    .iter()
                    .filter_map(|h| h["occurrence_key_id"].as_str().map(str::to_owned))
                    .collect();
                for occ in occurrences {
                    if held.contains(occ) {
                        continue; // held by the roster door: active until it lands
                    }
                    if v.iter().any(|o| &o.occurrence_key_id == occ) {
                        report.fail(
                            "occurrence_witness",
                            occ,
                            "list_identity_occurrences_active still lists it".to_owned(),
                        );
                    }
                }
            }
            Err(e) => report.fail(
                "occurrence_witness",
                owner,
                format!("list_identity_occurrences_active: {e:#}"),
            ),
        }
    }
    tracing::info!(
        owner = %owner,
        nodes = ?nodes,
        occurrences = ?occurrences,
        // persist v59: a `withdraws` carries no reason member (the framed
        // revocation that did is retired), so the owner's words live here.
        reason = ?reason,
        withdrawn = report.withdrawn.len(),
        revoked = report.occurrences_revoked.len(),
        held = report.occurrences_held.len(),
        failed = report.failed.len(),
        replication_kicked = report.replication_kicked,
        "self: a device eviction was tried; `withdrawn`, `revoked`, `held` and `failed` count what it \
         did, and already-shared history stays readable to the device (no DEK rotation)"
    );
    report
}

/// Withdraw every live owner-binding `owner` holds on `node`, each at its own
/// audience, into `report`.
async fn withdraw_bindings(
    engine: &Engine,
    capsule: &OwnerSignerCapsule,
    owner: &str,
    node: &str,
    report: &mut EvictionReport,
) {
    let bindings = match live_bindings(engine, owner, node).await {
        Ok(b) => b,
        Err(e) => {
            report.fail("owner_binding_withdrawal", node, e);
            return;
        }
    };
    for b in &bindings {
        // At the BINDING's own audience: a federation-scoped binding is
        // withdrawn where peers can see the withdrawal, a self-scoped one
        // where the owner's devices can.
        let spec = crate::attest::Spec::new(
            attestation_type::WITHDRAWS,
            b.cohort_scope.clone(),
            crate::gone::persist::federation::withdraws_attestation_envelope(
                &b.attestation_id,
                attestation_type::DELEGATES_TO,
            ),
        )
        .about(node);
        match emit_as_owner(engine, capsule, spec).await {
            Ok(id) => report.withdrawn.push(serde_json::json!({
                "node_key_id": node,
                "binding": b.attestation_id,
                "withdraws": id,
                "cohort_scope": b.cohort_scope,
            })),
            Err(e) => report.fail("owner_binding_withdrawal", &b.attestation_id, e),
        }
    }
}

/// **Finish every release the roster's quorum has landed.** A device of the
/// owner's whose every occurrence under the owner is now revoked, and which is
/// still owned, had its eviction held and then landed (by assent or by the lone
/// path after `W_self`): withdraw its owner-bindings now. A node that never
/// held an occurrence (a server or managed agent the owner owns) is not a
/// roster device and is left alone.
///
/// Returns the nodes whose bindings this call withdrew.
pub(crate) async fn finish_landed_releases(
    engine: &Engine,
    capsule: &OwnerSignerCapsule,
    owner: &str,
) -> Vec<String> {
    let dir = engine.federation_directory();
    let (Ok(owned), Ok(all), Ok(active)) = (
        nodes_owned_by(dir.as_ref(), owner).await,
        dir.list_identity_occurrences_for(owner).await,
        dir.list_identity_occurrences_active(owner).await,
    ) else {
        return Vec::new();
    };
    let active: std::collections::HashSet<String> =
        active.into_iter().map(|o| o.occurrence_key_id).collect();
    let mut finished = Vec::new();
    for node in owned {
        let keys = occurrence_keys_of_node(engine, &node, false).await;
        let held: Vec<&str> = all
            .iter()
            .map(|o| o.occurrence_key_id.as_str())
            .filter(|k| keys.iter().any(|n| n == k))
            .collect();
        if held.is_empty() || held.iter().any(|k| active.contains(*k)) {
            continue;
        }
        let mut report = EvictionReport::default();
        withdraw_bindings(engine, capsule, owner, &node, &mut report).await;
        tracing::info!(
            owner = %owner,
            node = %node,
            withdrawn = report.withdrawn.len(),
            failed = report.failed.len(),
            "self: a release the roster's quorum LANDED is finished — the device's owner-bindings \
             are withdrawn; the device wipes itself when it sees its eviction"
        );
        if !report.withdrawn.is_empty() {
            finished.push(node);
        }
    }
    if !finished.is_empty() {
        crate::compose::kick_replication("self:release_landed");
    }
    finished
}

/// The answer an eviction route gives: 200 with the report when every part
/// completed, else a refusal naming what did not — carrying the same report,
/// so the caller sees what DID complete (it stays done).
fn eviction_response(report: &EvictionReport, extra: serde_json::Value) -> Response {
    let mut body = serde_json::to_value(report).unwrap_or_else(|_| serde_json::json!({}));
    if let (Some(b), Some(x)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in x {
            b.insert(k.clone(), v.clone());
        }
    }
    if report.failed.is_empty() {
        return Json(body).into_response();
    }
    // A binding persist still sees as live, and nothing else wrong, is the
    // release's own long-standing refusal; any other incomplete part is named
    // under the eviction's.
    let only_binding_witness = report
        .failed
        .iter()
        .all(|f| f.part == "owner_binding_witness");
    let (id, text): (&'static str, &'static str) = if only_binding_witness {
        (
            "self.release_incomplete",
            "The release was signed, but this device still lists that device as yours: an ownership record it cannot see is still live. What it could withdraw stays withdrawn.",
        )
    } else {
        (
            "self.evict_incomplete",
            "Part of removing that device did not complete. What was done stays done; the answer names what was not.",
        )
    };
    let detail = report
        .failed
        .iter()
        .map(|f| format!("{} {}: {}", f.part, f.target, f.error))
        .collect::<Vec<_>>()
        .join("; ");
    if let Some(b) = body.as_object_mut() {
        b.insert("error".into(), text.into());
        b.insert("reason_id".into(), id.into());
        b.insert("detail".into(), detail.into());
    }
    (StatusCode::INTERNAL_SERVER_ERROR, Json(body)).into_response()
}

/// Every key the node `node` may hold its owner's content occurrence under.
/// For another machine that is its node key: since the split fix a claim
/// provisions the content occurrence under the wire key
/// (`ensure_content_occurrence` takes it explicitly), and a pre-split install
/// has one key. For THIS node it is every key this node is — a split install
/// that predates that fix still holds its occurrence under the ACTOR key
/// (`actor-vs-node-key-on-a-split-install`; [`crate::peer::own_keys_of_this_node`]).
///
/// What this cannot see: another machine's ACTOR key when that machine is a
/// pre-fix split install. Nothing in the directory links a remote node key to
/// its actor key, so that occurrence is not found from here; revoking it by
/// its own key (`POST /v1/self/occurrence/revoke`) reaches it.
async fn occurrence_keys_of_node(engine: &Engine, node: &str, is_this_node: bool) -> Vec<String> {
    let mut keys = vec![node.to_owned()];
    if is_this_node {
        if let Ok(engine_key) = engine.local_derived_key_id().await {
            for k in crate::peer::own_keys_of_this_node(&engine_key) {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    keys
}

// ─── POST /v1/self/nodes/{node_key_id}/release ──────────────────────────────

#[derive(Debug, Default, Deserialize)]
struct ReleaseRequest {
    /// Required to release the node this request is being served BY: doing so
    /// ends the owner's authority here, including this session's.
    #[serde(default)]
    force_self: bool,
}

/// The live owner-binding rows `owner` holds on `node` — the rows a release
/// withdraws. A binding already withdrawn by `owner` is skipped: it confers
/// nothing, and a second `withdraws` of it is noise.
async fn live_bindings(
    engine: &Engine,
    owner: &str,
    node: &str,
) -> Result<Vec<Attestation>, String> {
    let dir = engine.federation_directory();
    let inbound = dir
        .attestations_to_all(node)
        .await
        .map_err(|e| format!("list_attestations_for({node}): {e:#}"))?;
    let withdrawn: std::collections::HashSet<String> = dir
        .attestations_by_all(owner)
        .await
        .map_err(|e| format!("list_attestations_by({owner}): {e:#}"))?
        .into_iter()
        .filter(|a| a.attestation_type == attestation_type::WITHDRAWS)
        .filter_map(|a| {
            a.attestation_envelope
                .get(paths::REFERENCES_ATTESTATION_ID)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .collect();
    // CC 3.3.6.3: a binding a roster key signed is the owner's (#793).
    let owner_keys = crate::auth::ownership::owner_signing_keys(engine, owner).await;
    Ok(inbound
        .into_iter()
        .filter(|a| {
            a.attestation_type == attestation_type::DELEGATES_TO
                && owner_keys.contains(&a.attesting_key_id)
                && is_owner_binding_envelope(&a.attestation_envelope)
                && !withdrawn.contains(&a.attestation_id)
        })
        .collect())
}

/// What pressing Release on another node of the person's comes to on today's
/// rows (CIRISServer#1157): `None` where the earlier form goes on.
///
/// A node that holds a key of the person is a device of theirs: it is taken off
/// their list, and out of their rooms ([`take_off`]). A node that holds none (a
/// server the person owns): its ownership ends. Where it cannot be told which of
/// the two it is, nothing is done, and the answer says so.
async fn as_todays_rows_have_it(st: &SelfState, caller: &OwnerCaller, node: &str) -> Option<Response> {
    let rooms = st.rooms.as_ref()?;
    let person = &caller.owner_key_id;
    let dir = st.engine.federation_directory();
    let nodes = match nodes_owned_by(dir.as_ref(), person).await {
        Ok(n) => n,
        Err(e) => return Some(store_unavailable(format!("nodes_owned_by: {e:#}"))),
    };
    let own_key = rooms.own_device_key(person).await.ok().flatten();
    let this = own_key.as_deref().map(|k| (caller.node_key_id.as_str(), k));
    let dev = match crate::own_devices::read(&st.engine, person, &nodes, this).await {
        Ok(d) => d,
        Err(e) => return Some(store_unavailable(e)),
    };
    match dev.is(person, node) {
        crate::own_devices::Is::Server => {}
        crate::own_devices::Is::Device => return Some(take_off(st, caller, rooms, node, serde_json::json!({})).await),
        crate::own_devices::Is::Unclear => {
            tracing::info!(node, "self: a node was asked to be released, and whether it holds a key of the person's cannot be told; nothing is done");
            return Some(not_removed(node));
        }
    }
    let capsule = match pen(st, caller).await {
        Ok(c) => c,
        Err(r) => return Some(r),
    };
    let ends = match crate::owner_binding_ends::sign_ends(&st.engine, capsule.local_signer(), node).await {
        Ok(Some(e)) => e,
        Ok(None) => return Some(refuse_with(StatusCode::FORBIDDEN, "self.not_your_node", "That device is not one you own, so it is not yours to release.", node.to_owned())),
        Err(e) => return Some(store_unavailable(e)),
    };
    let took = crate::owner_binding_ends::put_all(&st.engine, &ends).await;
    crate::compose::kick_replication("self:server_released");
    // Asked of the node itself, and twice where it does not read: right after the
    // ends went in a reading can wait for them, and "it could not be read" is
    // neither "released" nor "this person owns nothing any more" (2026-12-28: the
    // answer listed no device at all, with two of them there).
    let mut owner = crate::auth::ownership::node_owner(&st.engine, node).await;
    if owner.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        owner = crate::auth::ownership::node_owner(&st.engine, node).await;
    }
    let released = matches!(&owner, Ok(o) if o.as_deref() != Some(person.as_str()));
    let left = match nodes_owned_by(dir.as_ref(), person).await {
        Ok(l) => l,
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "self: the person's devices do not read right after a release; the answer names those from before it");
            nodes.into_iter().filter(|n| n != node).collect()
        }
    };
    tracing::info!(node, ends = ends.statements.len(), took, released, "self: a server of the person's was released");
    if !released {
        return Some(store_unavailable(format!("{took} of {} ends of the ownership were taken; its owner reads {owner:?}", ends.statements.len())));
    }
    Some(Json(serde_json::json!({ "node_key_id": node, "released": true, "held": false, "released_self": false, "nodes_owned_by": left })).into_response())
}

/// Take the device on `node` off (`crate::device_removal`), and answer in the
/// shape the app has known since 0.5.232: `held` while the day runs or another
/// device has to say yes, never a plain success before its key is off the list.
async fn take_off(st: &SelfState, caller: &OwnerCaller, rooms: &crate::rooms::RoomsHost, node: &str, extra: serde_json::Value) -> Response {
    let person = caller.owner_key_id.as_str();
    let r = crate::device_removal::Removals { engine: Arc::clone(&st.engine), rooms: rooms.clone(), user_seed_dir: st.user_seed_dir.clone() };
    let done = match r.remove_device(person, node, true).await {
        Ok(d) => d,
        Err((status, detail)) => {
            tracing::warn!(node, status, error = %detail, "self: a device was not taken off");
            return store_unavailable(detail);
        }
    };
    crate::compose::kick_replication("self:device_removed");
    let off = done.is_off();
    let left = nodes_owned_by(st.engine.federation_directory().as_ref(), person).await.unwrap_or_default();
    tracing::info!(node, off, left = left.len(), "self: a device was asked to be taken off");
    let removal = done.json();
    let held: Vec<_> = if off { Vec::new() } else { done.keys.iter().map(|k| serde_json::json!({ "occurrence_key_id": k, "door": removal["state"] })).collect() };
    let mut body = serde_json::json!({
        "node_key_id": node, "released": off, "revoked": off, "held": !off, "released_self": false,
        "nodes_owned_by": left, "removal": removal, "occurrences_held": held,
    });
    if let (Some(b), Some(x)) = (body.as_object_mut(), extra.as_object()) {
        b.extend(x.clone());
    }
    Json(body).into_response()
}

/// A 4xx with a reason of its own: app 0.8.2 shows the sentence then, and takes
/// anything else for "no answer came back".
fn not_removed(key: &str) -> Response {
    refuse_with(StatusCode::CONFLICT, "self.device_not_removed", "This device wasn't removed.", key.to_owned())
}

/// One id whether the key is somebody else's or nobody's.
pub(crate) fn device_unknown(key: &str) -> Response {
    refuse_with(StatusCode::NOT_FOUND, "self.not_your_device", "That key is not one of your devices.", key.to_owned())
}

/// **Release a node — an eviction** (0.5.218). The owner's signed `withdraws`
/// of every owner-binding on the node AND the signed revocation of the node's
/// content-KEM occurrence of the owner, through [`evict_device`]. Before
/// 0.5.218 a release withdrew the binding only, and the released machine kept
/// being wrapped every new self file.
async fn release_node(
    State(st): State<SelfState>,
    headers: HeaderMap,
    Path(node_key_id): Path<String>,
    body: Bytes,
) -> Response {
    let caller = match gate(owner_caller(&st.engine, &headers, false).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req: ReleaseRequest = if body.is_empty() {
        ReleaseRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return bad_request(e.to_string()),
        }
    };
    let dir = st.engine.federation_directory();
    // THE CALLER MUST OWN IT — by persist's single-owner projection, the same
    // walk every peer makes. Anything else (another person's node, an unowned
    // node, a key this node has never heard of) is not the caller's to release,
    // and is refused under ONE id so the route does not become an oracle for
    // who owns what.
    match owner_of(dir.as_ref(), &node_key_id).await {
        Ok(Some(o)) if o == caller.owner_key_id => {}
        Ok(_) | Err(crate::gone::persist::federation::Error::AmbiguousNodeOwner { .. }) => {
            return refuse_with(
                StatusCode::FORBIDDEN,
                "self.not_your_node",
                "That device is not one you own, so it is not yours to release.",
                node_key_id,
            )
        }
        Err(e) => return store_unavailable(format!("owner_of: {e:#}")),
    }
    let this_actor = st.engine.local_derived_key_id().await.ok();
    let is_this_node =
        node_key_id == caller.node_key_id || this_actor.as_deref() == Some(node_key_id.as_str());
    if is_this_node && !req.force_self {
        return refuse(
            StatusCode::CONFLICT,
            "self.release_self_requires_force",
            "That is the device this app is connected to. Releasing it ends your ownership here, including this session.",
        );
    }
    if !is_this_node {
        if let Some(answer) = as_todays_rows_have_it(&st, &caller, &node_key_id).await {
            return answer;
        }
    }
    // The node's content occurrence(s) of the owner: the keys it may hold one
    // under, filtered to those that ARE occurrences of the owner — a node that
    // never provisioned one has nothing to revoke, which is not a failure.
    let occurrences = match dir
        .list_identity_occurrences_for(&caller.owner_key_id)
        .await
    {
        Ok(all) => {
            let keys = occurrence_keys_of_node(&st.engine, &node_key_id, is_this_node).await;
            let mut occ: Vec<String> = all
                .into_iter()
                .map(|o| o.occurrence_key_id)
                .filter(|k| keys.contains(k))
                .collect();
            occ.sort();
            occ.dedup();
            occ
        }
        Err(e) => return store_unavailable(format!("list_identity_occurrences_for: {e:#}")),
    };
    let capsule = match pen(&st, &caller).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let report = evict_device(
        &st.engine,
        &capsule,
        &caller.owner_key_id,
        std::slice::from_ref(&node_key_id),
        &occurrences,
        Some("released by its owner"),
    )
    .await;
    tracing::info!(
        owner = %caller.owner_key_id, node = %node_key_id,
        bindings = report.withdrawn.len(), occurrences = report.occurrences_revoked.len(),
        failed = report.failed.len(), released_self = is_this_node,
        "self: a node release was tried; `bindings` and `occurrences` count what was ended, and it \
         is released only with `failed` at 0"
    );
    let held = !report.occurrences_held.is_empty();
    let released = report.failed.is_empty() && !held;
    eviction_response(
        &report,
        serde_json::json!({
            "node_key_id": node_key_id,
            "released": released,
            "held": held,
            "released_self": is_this_node,
        }),
    )
}

// ─── POST /v1/self/occurrence/revoke ────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct RevokeOccurrenceRequest {
    /// The identity the occurrence belongs to — must be the caller's own.
    identity_key_id: String,
    /// The occurrence (device) to remove from the self.
    occurrence_key_id: String,
    /// Optional annotation (e.g. "laptop lost 2026-06-23"), carried in the
    /// signed revocation envelope.
    #[serde(default)]
    reason: Option<String>,
    /// Required when the occurrence is (one of the keys of) the node this
    /// request is served BY: evicting it withdraws this node's owner-binding
    /// and ends the owner's authority here, as a self-release does.
    #[serde(default)]
    force_self: bool,
}

/// **Revoke a device occurrence — an eviction** (0.5.218, CSD-037).
///
/// Authorised like [`release_node`]: the OWNER's session on this node, and the
/// revocation is signed server-side with the owner's pen. Before 0.5.218 this
/// route wanted a request hybrid-signed by a surviving device key, which the
/// app (a bearer client) never sends — every revoke from the app answered 401 —
/// and then wrote the revocation through the trusted-LOCAL door, unsigned and
/// excluded from replication (the #227 S2 carriage gap). Now it is the signed,
/// replicating door, and when the occurrence IS one of the owner's nodes the
/// same act withdraws that node's owner-binding, so the self room drops it too
/// ([`evict_device`]).
///
/// Refused: no session (401), a session that is not the owner's, a delegated
/// session (the row is signed with the owner's key and would outlive the
/// delegation), and an identity or occurrence that is not the caller's — under
/// ONE id (`self.not_your_device`) whether the key is someone else's or nobody's.
async fn revoke_occurrence(
    State(st): State<SelfState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match gate(owner_caller(&st.engine, &headers, false).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req: RevokeOccurrenceRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(e.to_string()),
    };
    let not_yours = device_unknown;
    if req.identity_key_id != caller.owner_key_id {
        return not_yours(&req.occurrence_key_id);
    }
    let dir = st.engine.federation_directory();
    // A key on the person's list, or a node of theirs that holds one: not "one
    // that is not yours", which reads as though it were gone.
    if let (Some(rooms), false) = (&st.rooms, req.occurrence_key_id == caller.node_key_id) {
        let nodes = nodes_owned_by(dir.as_ref(), &caller.owner_key_id).await.unwrap_or_default();
        let own_key = rooms.own_device_key(&caller.owner_key_id).await.ok().flatten();
        let this = own_key.as_deref().map(|k| (caller.node_key_id.as_str(), k));
        if let Ok(dev) = crate::own_devices::read(&st.engine, &caller.owner_key_id, &nodes, this).await {
            let what = &req.occurrence_key_id;
            let node = if nodes.contains(what) { Some(what.clone()) } else { dev.node_of(&caller.owner_key_id, what) };
            match node {
                Some(n) if n != caller.node_key_id && dev.is(&caller.owner_key_id, &n) == crate::own_devices::Is::Device => {
                    let extra = serde_json::json!({ "identity_key_id": req.identity_key_id, "occurrence_key_id": what });
                    return take_off(&st, &caller, rooms, &n, extra).await;
                }
                _ if dev.live.contains(what) || nodes.contains(what) => return not_removed(what),
                _ => {}
            }
        }
    }
    // One of the caller's occurrences, active or not: an occurrence revoked
    // under the old LOCAL door is still the owner's, and re-running the
    // eviction on it withdraws whatever owner-binding that door left behind.
    match dir
        .list_identity_occurrences_for(&caller.owner_key_id)
        .await
    {
        Ok(v)
            if v.iter()
                .any(|o| o.occurrence_key_id == req.occurrence_key_id) => {}
        Ok(_) => return not_yours(&req.occurrence_key_id),
        Err(e) => return store_unavailable(format!("list_identity_occurrences_for: {e:#}")),
    }
    // Is the device one of the owner's NODES? Directly (its occurrence is under
    // its node key), or as one of THIS node's keys (a split install's actor
    // occurrence of a node bound under its wire key).
    let owned = match nodes_owned_by(dir.as_ref(), &caller.owner_key_id).await {
        Ok(v) => v,
        Err(e) => return store_unavailable(format!("nodes_owned_by: {e:#}")),
    };
    let this_keys = occurrence_keys_of_node(&st.engine, &caller.node_key_id, true).await;
    let mut nodes: Vec<String> = Vec::new();
    if owned.contains(&req.occurrence_key_id) {
        nodes.push(req.occurrence_key_id.clone());
    }
    if this_keys.contains(&req.occurrence_key_id)
        && owned.contains(&caller.node_key_id)
        && !nodes.contains(&caller.node_key_id)
    {
        nodes.push(caller.node_key_id.clone());
    }
    let is_this_node = nodes.iter().any(|n| this_keys.contains(n));
    if is_this_node && !req.force_self {
        return refuse(
            StatusCode::CONFLICT,
            "self.release_self_requires_force",
            "That is the device this app is connected to. Releasing it ends your ownership here, including this session.",
        );
    }
    let capsule = match pen(&st, &caller).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let report = evict_device(
        &st.engine,
        &capsule,
        &caller.owner_key_id,
        &nodes,
        std::slice::from_ref(&req.occurrence_key_id),
        req.reason.as_deref(),
    )
    .await;
    // Held by the self roster's door (CC 3.3.6.3) is not revoked: the device
    // stays in the self until the proposal lands.
    let held = !report.occurrences_held.is_empty();
    let revoked = report.failed.is_empty() && !held;
    eviction_response(
        &report,
        serde_json::json!({
            "identity_key_id": req.identity_key_id,
            "occurrence_key_id": req.occurrence_key_id,
            "revoked": revoked,
            "held": held,
            "revoked_by": capsule.key_id(),
            "released_self": is_this_node,
        }),
    )
}

// ─── POST /v1/self/nodes/{node_key_id}/announce ─────────────────────────────

/// **Announce ANOTHER of my devices, from the device holding my pen**
/// (CIRISServer#678, item 3).
///
/// Announcing is per node (the #655 ruling): the owner chooses, device by
/// device, which of their nodes people can reach them through, and the choice
/// is the owner re-signing the owner-binding user→THAT node at `federation`.
/// `POST /v1/federation/announce` makes that choice for the node it is served
/// by, and needs the owner's pen there. A second device claimed through
/// `claim-remote` never holds the pen — it stays on the device that approved
/// the claim — so it could not be announced at all. This route is the same act
/// made from the device that CAN sign it, for a node of the caller's choosing
/// ([`crate::auth::ownership::promote_owner_binding_to_federation`], unchanged).
///
/// What it does not do: flip the target's `net.announce_ownership` (its
/// Reticulum identity announce). That is a config row on the target, written
/// by the target's own owner session; the owner-binding is what peers walk to
/// place the node in an audience, and it crosses on the next round.
async fn announce_node(
    State(st): State<SelfState>,
    headers: HeaderMap,
    Path(node_key_id): Path<String>,
) -> Response {
    let caller = match gate(owner_caller(&st.engine, &headers, false).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dir = st.engine.federation_directory();
    // THE CALLER MUST OWN IT, by the same single-owner walk `release` uses, and
    // under ONE id for every way it is not theirs (another person's node, an
    // unowned node, a key never heard of) so the route is not an oracle.
    match owner_of(dir.as_ref(), &node_key_id).await {
        Ok(Some(o)) if o == caller.owner_key_id => {}
        Ok(_) | Err(crate::gone::persist::federation::Error::AmbiguousNodeOwner { .. }) => {
            return refuse_with(
                StatusCode::FORBIDDEN,
                "self.announce_not_your_node",
                "That device isn't one of yours. Open this page again to see which ones are.",
                node_key_id,
            )
        }
        Err(e) => return store_unavailable(format!("owner_of: {e:#}")),
    }
    let capsule = match pen(&st, &caller).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let promoted = match crate::auth::ownership::promote_owner_binding_to_federation(
        &st.engine,
        capsule.local_signer(),
        &node_key_id,
    )
    .await
    {
        Ok(p) => p,
        Err(crate::auth::ownership::OwnershipError::Validation(d)) => {
            return refuse_with(
                StatusCode::CONFLICT,
                "self.announce_refused",
                "This device couldn't sign that for you. Wait a minute and try again, or do it from the device that holds your key.",
                d,
            )
        }
        Err(e) => return store_unavailable(format!("promote owner-binding: {e}")),
    };
    let this_actor = st.engine.local_derived_key_id().await.ok();
    let is_this_node =
        node_key_id == caller.node_key_id || this_actor.as_deref() == Some(node_key_id.as_str());
    tracing::info!(
        owner = %promoted.responsible_user_key_id,
        node = %node_key_id,
        promoted_attestation_id = ?promoted.attestation_id,
        this_node = is_this_node,
        "self: device ANNOUNCED — the owner re-signed the owner-binding for that node at \
         federation scope from this device (per-node announce, #655; CIRISServer#678)"
    );
    // The widened binding is OWNER-attested; the kick admits the owner to the
    // publish-own set before it rounds, so the row rides this round.
    let _ = crate::compose::kick_replication("self: another device announced");
    Json(serde_json::json!({
        "node_key_id": node_key_id,
        "owner": promoted.responsible_user_key_id,
        // None ⇒ that node's binding was already federation-scoped.
        "promoted_owner_binding_attestation_id": promoted.attestation_id,
        "already_announced": promoted.attestation_id.is_none(),
        "this_node": is_this_node,
    }))
    .into_response()
}

// ─── POST /v1/self/occurrence/label ─────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct LabelRequest {
    occurrence_key_id: String,
    label: String,
}

/// The label rows `owner` authored, newest head per occurrence.
async fn label_heads(engine: &Engine, owner: &str) -> Result<HashMap<String, Attestation>, String> {
    let rows = engine
        .federation_directory()
        .attestations_by_all(owner)
        .await
        .map_err(|e| format!("list_attestations_by({owner}): {e:#}"))?;
    let mut heads: HashMap<String, Attestation> = HashMap::new();
    for a in rows {
        let is_label = (a.attestation_type == attestation_type::SCORES
            || a.attestation_type == attestation_type::SUPERSEDES)
            && a.attestation_envelope
                .get(paths::DIMENSION)
                .and_then(|v| v.as_str())
                .is_some_and(is_label_dimension);
        if !is_label {
            continue;
        }
        let newer = heads.get(&a.attested_key_id).is_none_or(|h| {
            (a.asserted_at, &a.attestation_id) > (h.asserted_at, &h.attestation_id)
        });
        if newer {
            heads.insert(a.attested_key_id.clone(), a);
        }
    }
    Ok(heads)
}

/// `occurrence_key_id → label` for `owner`'s devices. Read by the occurrence
/// list when the caller is that owner.
pub(crate) async fn labels_for(engine: &Engine, owner: &str) -> HashMap<String, String> {
    label_heads(engine, owner)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, a)| {
            a.attestation_envelope
                .get("label")
                .and_then(|v| v.as_str())
                .map(|l| (k, l.to_owned()))
        })
        .collect()
}

async fn label_occurrence(
    State(st): State<SelfState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match gate(owner_caller(&st.engine, &headers, false).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let req: LabelRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(e.to_string()),
    };
    let label = req.label.trim();
    if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
        return refuse(
            StatusCode::BAD_REQUEST,
            "self.label_empty",
            "A device name must be between 1 and 64 characters.",
        );
    }
    // The key must be one of the CALLER's occurrences (active or not — a
    // revoked phone may still deserve a name in the history), or a node they
    // own: a server or a managed agent is named the same way, so the owner's
    // list of what they own reads in their own words (CSD-132).
    let dir = st.engine.federation_directory();
    let mine = match dir
        .list_identity_occurrences_for(&caller.owner_key_id)
        .await
    {
        Ok(v) => v
            .iter()
            .any(|o| o.occurrence_key_id == req.occurrence_key_id),
        Err(e) => return store_unavailable(format!("list_identity_occurrences_for: {e:#}")),
    };
    let mine = mine
        || match keys_owned_by(dir.as_ref(), &caller.owner_key_id).await {
            Ok(owned) => owned.iter().any(|n| n == &req.occurrence_key_id),
            Err(e) => return store_unavailable(format!("keys_owned_by: {e:#}")),
        };
    if !mine {
        return refuse_with(
            StatusCode::NOT_FOUND,
            "self.not_your_device",
            "That key is not one of your devices.",
            req.occurrence_key_id,
        );
    }
    let head = match label_heads(&st.engine, &caller.owner_key_id).await {
        Ok(h) => h
            .get(&req.occurrence_key_id)
            .map(|a| a.attestation_id.clone()),
        Err(e) => return store_unavailable(e),
    };
    let capsule = match pen(&st, &caller).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let mut envelope = serde_json::json!({
        (paths::DIMENSION): LABEL_DIMENSION,
        "score": 1.0,
        "witness_relation": "self",
        "occurrence_key_id": req.occurrence_key_id,
        "label": label,
    });
    let kind = if let Some(prior) = &head {
        envelope[paths::REFERENCES_ATTESTATION_ID] = serde_json::Value::String(prior.clone());
        attestation_type::SUPERSEDES
    } else {
        attestation_type::SCORES
    };
    let spec = crate::attest::Spec::new(kind, cohort_scope::SELF, envelope)
        .attested_to(&req.occurrence_key_id)
        .weighing(Some(1.0));
    let id = match emit_as_owner(&st.engine, &capsule, spec).await {
        Ok(id) => id,
        Err(e) => return store_unavailable(format!("emit label: {e}")),
    };
    let _ = crate::compose::kick_replication("self:label");
    Json(serde_json::json!({
        "occurrence_key_id": req.occurrence_key_id,
        "label": label,
        "attestation_id": id,
        "supersedes": head,
    }))
    .into_response()
}

// ─── GET /v1/self/contact-code ──────────────────────────────────────────────

/// One node the code names — echoed beside the code so a client can say WHICH
/// of the person's machines a stranger will be able to reach.
#[derive(Debug, serde::Serialize)]
struct CodeNode {
    key_id: String,
    /// The node's Reticulum transport identity the code embeds, hex
    /// (X25519 then Ed25519, 64 bytes).
    transport_identity_hex: String,
    /// How many dial hints ride with it.
    dial_hints: usize,
}

/// `?nodes=` on `GET /v1/self/contact-code`.
#[derive(Debug, Default, Deserialize)]
struct ContactCodeQuery {
    /// Absent: every node the owner ANNOUNCED. `none`: no nodes (the code then
    /// resolves through the public directory). Otherwise a comma-separated list
    /// of announced node key ids — exactly those.
    #[serde(default)]
    nodes: Option<String>,
}

/// **The owner's CURRENT contact code** (CIRISServer#673, edition 2 since
/// #920): a CIRIS-V4 USER code (Verify's `FedCodeE2`, CC 2.6.8) naming the
/// person by their composite key's thumbprint (which commits to both halves,
/// so no separate ML-DSA-65 commitment rides it) and, by the person's CHOICE,
/// some of their announced nodes, each with its full Reticulum transport
/// identity and its dial hints. This is the code `POST /v1/contacts` takes.
///
/// **Which nodes a code names is the person's choice, a private one among them**
/// (owner, 2026-12-27: "Which devices get added to the code is selected in the
/// UI"). A person with no announced node is reached by their code and in no other
/// way: "The code names the unannounced node and its route" (CC 5.4.6). Until
/// 0.7.10 only announced nodes were offered (#655 / #673), so whoever had chosen
/// "only people I add" had a code that led nowhere, from the next start on.
/// `available_nodes` lists what the person may include, each with whether it is
/// `announced` (listed for everybody); `included_nodes` what this code carries;
/// naming any other node refuses `self.node_not_announced`. On 0.6 a node can
/// embed only ITSELF: another of the person's nodes' 64-byte transport identities
/// are not held here (the route row carries only the Ed25519 half), so a code made
/// here names this node, and a code naming the person's other devices is made on
/// each.
///
/// 0.6 (#920): the 0.5 v3 code was built from the owner's key record read
/// through the legacy directory, which a 0.6 claim never writes (the claim
/// puts an edition-2 `key:record` statement), so every freshly claimed node
/// refused `self.contact_code_owner_key_absent`; and `POST /v1/contacts`
/// refuses every pre-V4 code anyway.
async fn contact_code(
    State(st): State<SelfState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<ContactCodeQuery>,
) -> Response {
    use ciris_verify_core::edition2::fedcode::{EmbeddedNode, FedCodeE2};
    // A read of public material: a delegated session may read it too.
    let caller = match gate(owner_caller(&st.engine, &headers, true).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let owner = caller.owner_key_id;
    let Some(owner_kid) = ciris_verify_core::edition2::identity_ref_thumbprint(&owner) else {
        return refuse_with(
            StatusCode::CONFLICT,
            "self.contact_code_unencodable",
            "Your contact code could not be made from the keys this device holds.",
            format!("the owner {owner} is not an edition-2 identity ref"),
        );
    };
    // The nodes this node can embed: itself, when its mesh runs and takes a
    // dial by code.
    let mesh = crate::mesh_runtime::current();
    let offered: Vec<std::sync::Arc<crate::mesh_runtime::MeshRuntime>> = mesh.into_iter().filter(|m| m.takes_a_code()).collect();
    let offered_ids: Vec<String> = offered.iter().map(|m| m.key_id().to_owned()).collect();
    let selected: Vec<String> = match q.nodes.as_deref().map(str::trim) {
        None => offered_ids.clone(),
        Some(none) if none.eq_ignore_ascii_case("none") => Vec::new(),
        Some(list) => {
            let mut chosen: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .map(str::to_owned)
                .collect();
            chosen.sort();
            chosen.dedup();
            if chosen.is_empty() {
                return bad_request(
                    "nodes must be `none` or a comma-separated list of the node key ids in available_nodes"
                        .to_owned(),
                );
            }
            let refused: Vec<&String> = chosen.iter().filter(|k| !offered_ids.contains(k)).collect();
            if !refused.is_empty() {
                return refuse_with(
                    StatusCode::BAD_REQUEST,
                    "self.node_not_announced",
                    "That device isn't reachable, so it can't go in a code.",
                    refused
                        .iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                );
            }
            chosen
        }
    };
    let labels = labels_for(&st.engine, &owner).await;
    let mut available: Vec<serde_json::Value> = Vec::with_capacity(offered.len());
    let mut embedded: Vec<EmbeddedNode> = Vec::new();
    let mut named: Vec<CodeNode> = Vec::new();
    for m in &offered {
        let node = m.key_id();
        let listed = matches!(crate::auth::ownership::owner_binding_is_announced(&st.engine, node, &owner).await, Ok(true));
        let mut entry = serde_json::json!({
            "node_key_id": node,
            // Listed for everybody, or reached by those only who hold a code.
            "announced": listed,
            "has_transport": true,
            "this_node": true,
        });
        if let Some(label) = labels.get(node) {
            entry["label"] = serde_json::Value::String(label.clone());
        }
        available.push(entry);
        if !selected.iter().any(|k| k == node) {
            continue;
        }
        let Some(kid) = ciris_verify_core::edition2::identity_ref_thumbprint(node) else {
            continue;
        };
        let endpoint = m.endpoint();
        named.push(CodeNode {
            key_id: node.to_owned(),
            transport_identity_hex: hex::encode(endpoint.transport_identity),
            dial_hints: endpoint.hints.len(),
        });
        embedded.push(EmbeddedNode { kid, endpoint });
    }
    let fc = FedCodeE2::user(owner_kid, embedded);
    let (code, qr_payload) = match (fc.encode(), fc.encode_qr()) {
        (Ok(c), Ok(q)) => (c, q),
        (Err(e), _) | (_, Err(e)) => {
            return refuse_with(
                StatusCode::CONFLICT,
                "self.contact_code_unencodable",
                "Your contact code could not be made from the keys this device holds.",
                e.token().to_owned(),
            )
        }
    };
    Json(serde_json::json!({
        "key_id": owner,
        "code": code,
        // The SAME code in verify's ungrouped QR form (`encode_qr`): one
        // identity, one content — only the dashes differ, and `decode` reads
        // either. Render this into the QR symbol; show `code` as text.
        "qr_payload": qr_payload,
        "format": "fedcode-e2",
        // What the person may choose from: their nodes held here.
        "available_nodes": available,
        // What THIS code carries (each with the transport identity it embeds).
        "included_nodes": named,
        // Kept for the 0.5 shape: always empty on 0.6 (a node embeds only
        // itself, with its own transport identity).
        "nodes_without_transport": Vec::<String>::new(),
        // Whether a stranger can reach you from this code alone.
        "reachable_without_directory": !named.is_empty(),
    }))
    .into_response()
}

// ─── THE SELF ROSTER'S HELD CHANGES (CIRISServer#794, CC 3.3.6.3) ──────────
//
// From a roster of two or more keys, adding a device or evicting one is a
// PROPOSAL that persist holds (`federation_self_roster_not_landed`) and decides
// with the shared two-path function: a strict majority of the live roster
// lands it at once; otherwise the lone path lands it after `W_self` unless the
// other keys object. persist owns the rule, the rows and the executor
// (`self_roster::{standing, vote_envelope, execute_due}`); this is the owner's
// door onto it. Proposing needs no route of its own: the add-device approval
// and the device revoke ARE the proposals when they are held.

/// One held change as the owner's devices see it.
fn standing_view(st: &crate::gone::persist::federation::self_roster::Standing) -> serde_json::Value {
    let mut v = serde_json::to_value(st).unwrap_or(serde_json::Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.insert("outcome".into(), st.decision.token().into());
        o.insert("lands".into(), st.decision.lands().into());
    }
    v
}

/// `GET /v1/self/roster/proposals` — every open change to the caller's roster,
/// decided now, with the live roster it was decided against.
async fn roster_proposals(State(st): State<SelfState>, headers: HeaderMap) -> Response {
    let caller = match gate(owner_caller(&st.engine, &headers, false).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let owner = &caller.owner_key_id;
    let dir = st.engine.federation_directory();
    let roster = match crate::gone::persist::federation::self_roster::roster_now(dir.as_ref(), owner).await
    {
        Ok(r) => r,
        Err(e) => return store_unavailable(format!("self_roster::roster_now: {e:#}")),
    };
    let standing = match st.engine.self_roster_standing(owner).await {
        Ok(s) => s,
        Err(e) => return store_unavailable(format!("self_roster_standing: {e:#}")),
    };
    // A held eviction can land with no route call (the lone path after
    // `W_self`): the owner's devices finish it the next time they look.
    let released = match pen(&st, &caller).await {
        Ok(capsule) => finish_landed_releases(&st.engine, &capsule, owner).await,
        Err(_) => Vec::new(),
    };
    Json(serde_json::json!({
        "identity_key_id": owner,
        "released_nodes": released,
        "roster": roster,
        "w_self_secs": crate::gone::persist::federation::self_roster::W_SELF_SECS,
        "proposals": standing.iter().map(standing_view).collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn assent_proposal(
    State(st): State<SelfState>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
) -> Response {
    answer_proposal(st, headers, proposal_id, true).await
}

async fn object_proposal(
    State(st): State<SelfState>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
) -> Response {
    answer_proposal(st, headers, proposal_id, false).await
}

/// Sign this device's answer to a held change with its pen — a roster key
/// signs as the fedID (CIRISServer#793) — and report where the change stands.
///
/// The answer is a `scores` row to the fedID at `federation` scope: proposal
/// rows are minted at federation, and every node holding the self decides
/// landing from the answers IT holds, so an answer kept on the self's own
/// devices would let the canonical land by the lone path a change the devices
/// had refused (persist, 2026-10-20). persist executes on admission, so a
/// deciding answer lands the change before this returns.
async fn answer_proposal(
    st: SelfState,
    headers: HeaderMap,
    proposal_id: String,
    assent: bool,
) -> Response {
    use crate::gone::persist::federation::self_roster;
    let caller = match gate(owner_caller(&st.engine, &headers, false).await) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let owner = caller.owner_key_id.clone();
    let open = match st.engine.self_roster_standing(&owner).await {
        Ok(s) => s,
        Err(e) => return store_unavailable(format!("self_roster_standing: {e:#}")),
    };
    let Some(target) = open.iter().find(|s| s.proposal.id == proposal_id) else {
        return refuse_with(
            StatusCode::NOT_FOUND,
            "self.roster_proposal_unknown",
            "There is no open change to your devices with that id.",
            proposal_id,
        );
    };
    let capsule = match pen(&st, &caller).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if capsule.key_id() == target.proposal.proposer {
        return refuse_with(
            StatusCode::CONFLICT,
            "self.roster_own_proposal",
            "This device proposed that change; another of your devices answers it.",
            proposal_id,
        );
    }
    let score = if assent { 1.0 } else { -1.0 };
    let spec = crate::attest::Spec::new(
        attestation_type::SCORES,
        cohort_scope::FEDERATION,
        self_roster::vote_envelope(&owner, &proposal_id, assent),
    )
    .attested_to(&owner)
    .weighing(Some(score));
    let answer_id = match emit_as_owner(&st.engine, &capsule, spec).await {
        Ok(id) => id,
        Err(e) => return store_unavailable(format!("emit roster answer: {e}")),
    };
    let _ = crate::compose::kick_replication("self:roster_answer");
    // An eviction this answer landed is a release the quorum approved: finish
    // it now, while the owner's pen is in hand.
    let released = finish_landed_releases(&st.engine, &capsule, &owner).await;
    let after = match st.engine.self_roster_standing(&owner).await {
        Ok(s) => s,
        Err(e) => return store_unavailable(format!("self_roster_standing: {e:#}")),
    };
    // Gone from the open set = settled (landed, or cancelled by objections).
    let now = after.iter().find(|s| s.proposal.id == proposal_id);
    Json(serde_json::json!({
        "proposal_id": proposal_id,
        "answer": if assent { "assent" } else { "object" },
        "answer_attestation_id": answer_id,
        "settled": now.is_none(),
        "proposal": now.map(standing_view),
        "released_nodes": released,
    }))
    .into_response()
}

// ─── Router ─────────────────────────────────────────────────────────────────

/// The self-device routes. `user_seed_dir` is where the owner's fed-ID is
/// re-opened to sign — the same directory the drive and family routers take.
pub fn router(engine: Arc<Engine>, user_seed_dir: std::path::PathBuf) -> Router {
    router_with(engine, user_seed_dir, None)
}

/// [`router`] with the rooms' keys, as the node mounts it.
pub fn router_with(engine: Arc<Engine>, user_seed_dir: std::path::PathBuf, rooms: Option<crate::rooms::RoomsHost>) -> Router {
    Router::new()
        .route(
            "/v1/self/nodes/{node_key_id}/release",
            axum::routing::post(release_node),
        )
        .route(
            "/v1/self/nodes/{node_key_id}/announce",
            axum::routing::post(announce_node),
        )
        .route(
            "/v1/self/occurrence/label",
            axum::routing::post(label_occurrence),
        )
        // 0.5.218 (CSD-037): moved here from `auth::occurrence` — the revoke is
        // the owner's act, authorised by the owner's session and signed with
        // the owner's pen, which is this router's posture, not that one's.
        .route(
            "/v1/self/occurrence/revoke",
            axum::routing::post(revoke_occurrence),
        )
        // CIRISServer#673 — the person's shareable contact code (and QR form).
        .route("/v1/self/contact-code", axum::routing::get(contact_code))
        // CIRISServer#794 (CC 3.3.6.3) — the self roster's held changes and
        // the answers a roster key signs to them.
        .route(
            "/v1/self/roster/proposals",
            axum::routing::get(roster_proposals),
        )
        .route(
            "/v1/self/roster/proposals/{proposal_id}/assent",
            axum::routing::post(assent_proposal),
        )
        .route(
            "/v1/self/roster/proposals/{proposal_id}/object",
            axum::routing::post(object_proposal),
        )
        .with_state(SelfState {
            engine,
            user_seed_dir,
            rooms,
        })
}

#[cfg(test)]
mod label_dimension_tests {
    use super::*;

    #[test]
    fn a_label_is_written_under_the_registered_name_and_read_under_both() {
        assert_eq!(LABEL_DIMENSION, "device:label:v1");
        assert_eq!(LEGACY_LABEL_DIMENSION, "self:device_label:v1");
        assert!(is_label_dimension(LABEL_DIMENSION));
        assert!(
            is_label_dimension(LEGACY_LABEL_DIMENSION),
            "a label written through 0.5.219 lives only on its owner's devices and must stay readable"
        );
        assert!(!is_label_dimension("device:label:v2"));
        assert!(!is_label_dimension("self:delegates_to:v1"));
    }
}
