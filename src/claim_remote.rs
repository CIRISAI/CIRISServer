//! **Claim remote ownership** — the SUBSTRATE-NATIVE, node-to-node claiming side
//! of the 1-phase owner-binding (the mirror of `auth::bootstrap::setup_root`).
//!
//! The client is itself a node: it runs a local `ciris-server` with the full
//! substrate (JCS + hybrid signing). So when an operator/app wants to claim
//! ownership of a *remote* node, the app does NO crypto — it asks its LOCAL node
//! to do it. The local node:
//!
//!   1. decodes the target's NodeCode ([`nodecode::decode`]) → the target's
//!      `key_id` + Ed25519 pubkey + `transport_hint`;
//!   2. builds the `delegates_to(LOCAL USER → target node, infra:*)` owner-binding
//!      envelope, JCS-canonicalizes it, and HYBRID-SIGNS the canonical bytes with
//!      the **responsible USER's** signer (NOT the node's steward signer), via the
//!      substrate ([`ownership::build_signed_owner_binding`]); and
//!   3. POSTs the COMPLETE, user-signed [`SignedOwnerBinding`](crate::auth::ownership::SignedOwnerBinding)
//!      to the target's `POST /v1/setup/root` (Role 1) over the federation HTTP
//!      client (reaching the target via its `transport_hint`).
//!
//! Exposed as `POST /v1/setup/claim-remote` on the LOCAL node (body
//! `{ node_code, claim_pin, cohort_scope }`), owner/operator-gated. This is the
//! op the app calls; the local node does ALL the crypto + node-to-node.
//!
//! ## The local USER identity — hardware-custodied, and wired end to end
//!
//! Step 2 MUST sign as the **responsible user**, not the node's steward key (the
//! owner-binding asserts an accountable *human* is responsible). The substrate
//! `Engine` holds exactly ONE [`LocalSigner`](ciris_persist::prelude::LocalSigner)
//! — the node's steward identity — so the user signer is resolved separately, at
//! REQUEST time, by [`crate::compose::resolve_user_signer`].
//!
//! That resolution opens the fed-ID under the custody backend its mint RECORDED
//! (`<seed_dir>/<alias>.backend`), via
//! [`crate::identity::hardware_user_local_signer`]: software seed,
//! platform-sealed, or **PKCS#11**. The classical half comes back as a
//! `HardwareSigner`, so an identity minted with
//! `ciris-server identity create --backend pkcs11` signs this owner-binding
//! **from the token** — the responsible human's signature is custodied by the
//! human, not co-resident with the node's steward key.
//!
//! Release of that signer is a choke point: a VERIFIED owner session, or the
//! first-run bootstrap window (re-checked inside `resolve_user_signer`, so it can
//! never wield the fed-ID on an already-owned node).
//!
//! **Consequence for remote claiming:** a node can only claim on behalf of an
//! owner whose key it can OPEN. That is structural, not a deployment detail —
//! extend this to remote *agent* claim and the same rule applies.
//!
//! The one custody asymmetry left is inherent rather than missing: the
//! ML-DSA-65 half is platform-sealed under the alias
//! (`get_platform_sealed_mldsa65_signer`), because no PKCS#11 token performs
//! ML-DSA-65. Classical half on the token, PQC half sealed to the machine.
//!
//! # Correcting the note that used to be here
//!
//! This section previously read "`ciris-keyring` v5.11.0 ships NO user-identity /
//! YubiKey(PKCS#11) signer accessor" and carried a **GAP to file upstream**. That
//! ask SHIPPED and was adopted — the pinned keyring has `user_identity.rs` +
//! `pkcs11.rs` and `get_user_identity_signer`, and this crate has consumed them
//! since the `identity create --backend` CLI landed. The comment outlived its
//! subject by many substrate versions and, read at face value, would tell the
//! next person that hardware custody of the owner key is impossible when it is
//! already the shipping path.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use crate::gone::persist::prelude::{Engine, HybridPolicy, LocalSigner};
use serde::{Deserialize, Serialize};

use crate::auth::ownership::{self, SignedOwnerBinding, OWNER_BINDING_INFRA_SCOPES};
use crate::auth::roles::{Permission, UserRole};
use crate::auth::session::{resolve_bearer, SessionCaller};
use crate::nodecode;

/// The cohort scopes an owner-binding may carry: all seven (CC 3.2, CC
/// 4.4.3.2.1), in persist's widening order, re-exported rather than listed
/// here so a scope added upstream needs no edit.
///
/// A claim is normally `self`, and announcing re-signs the binding at
/// `federation` (CC 5.4.6). The tiers between are reached when an
/// unannounced node joins a group: the owner signs a second binding at that
/// group's scope, alongside the `self` row, so its members can see who owns
/// the node (CC 3.2; CIRISPersist#1140). Every scope is therefore a legitimate
/// binding audience, and the claim doors accept each one (CIRISServer#666).
///
/// Single-sourced here; the receiving side ([`crate::auth::bootstrap`])
/// validates against this SAME const, and `GET /v1/setup/status` serves it so
/// the client builds its picker from the node rather than from a copy.
pub(crate) const COHORT_SCOPES: &[&str] = crate::gone::persist::federation::types::cohort_scope::ALL;

/// `self|family|…`, for refusals that name the accepted set.
pub(crate) fn cohort_scopes_listed() -> String {
    COHORT_SCOPES.join("|")
}

/// Errors the claim-remote build/execute pipeline can surface.
#[derive(Debug)]
pub enum ClaimRemoteError {
    /// The supplied NodeCode could not be decoded.
    BadNodeCode(String),
    /// The cohort scope is absent or outside the closed set.
    BadCohortScope(String),
    /// Building / signing the owner-binding in the substrate failed.
    Build(ownership::OwnershipError),
    /// The target node has no usable transport (no `transport_hint`).
    NoTransport,
    /// The HTTP round-trip to the target failed (connect / send / timeout).
    Transport(String),
    /// The target's `POST /v1/setup/root` returned a non-success status.
    TargetRejected { status: u16, body: String },
}

impl std::fmt::Display for ClaimRemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClaimRemoteError::BadNodeCode(e) => write!(f, "decode target NodeCode: {e}"),
            ClaimRemoteError::BadCohortScope(e) => write!(f, "cohort_scope: {e}"),
            ClaimRemoteError::Build(e) => write!(f, "build owner-binding: {e}"),
            ClaimRemoteError::NoTransport => write!(
                f,
                "target NodeCode carries no transport_hint — cannot reach the node to claim it"
            ),
            ClaimRemoteError::Transport(e) => write!(f, "reach target node: {e}"),
            ClaimRemoteError::TargetRejected { status, body } => {
                write!(f, "target rejected the claim (HTTP {status}): {body}")
            }
        }
    }
}
impl std::error::Error for ClaimRemoteError {}

impl From<ownership::OwnershipError> for ClaimRemoteError {
    fn from(e: ownership::OwnershipError) -> Self {
        ClaimRemoteError::Build(e)
    }
}

/// Validate a cohort scope against the closed set.
fn validate_cohort_scope(raw: &str) -> Result<String, ClaimRemoteError> {
    let v = raw.trim();
    if COHORT_SCOPES.contains(&v) {
        Ok(v.to_string())
    } else {
        Err(ClaimRemoteError::BadCohortScope(format!(
            "invalid {v:?} — must be one of {}",
            cohort_scopes_listed()
        )))
    }
}

/// The full `POST /v1/setup/root` body the local node sends the target — the
/// 1-phase claim (NodeCode pin + cohort + claim PIN + the complete, user-signed
/// owner-binding). Serde-shaped to match the receiver's `SetupRootRequest`.
#[derive(Debug, Serialize)]
struct RemoteSetupRootRequest {
    /// The target's full `CIRIS-V1-...` NodeCode (the identity pin).
    node_code: String,
    /// The cohort scope the node is claimed under (`self` / `family` / `community`).
    cohort_scope: String,
    /// The one-time claim PIN (operator-presence secret) read off the target.
    claim_pin: String,
    /// The complete, already-user-signed owner-binding.
    owner_binding: SignedOwnerBinding,
    /// OPTIONAL owner login password forwarded to the target's setup/root (sets
    /// the ROOT cert's password_hash → owner session via /v1/auth/login). Only
    /// sent on a loopback self-claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_password: Option<String>,
    /// OPTIONAL friendly owner username → the target ROOT cert's `name` (loopback
    /// self-claim only), so the owner can log in with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_username: Option<String>,
    /// OPTIONAL OAuth provider of the claiming owner (CIRISServer#384) — stamped
    /// on the target's ROOT cert so a Google/Apple owner, who has no password,
    /// still has a session path back after the claim rotates the setup bearer.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_oauth_provider: Option<String>,
    /// The provider subject (`sub`) paired with [`Self::owner_oauth_provider`].
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_oauth_external_id: Option<String>,
    /// OPTIONAL — the CLAIMING node's own self-signed key record
    /// (CIRISServer#678). The target admits it through the same fail-secure
    /// gate peering uses, so the two devices know each other's keys the moment
    /// the claim lands: the claimer dials the target as the owner's other
    /// device on its next reconcile, and the target answers that round instead
    /// of dropping it from a stranger. The target cannot fetch it itself — a
    /// claimer behind NAT publishes no address.
    #[serde(skip_serializing_if = "Option::is_none")]
    claimer_key_record: Option<crate::gone::persist::federation::types::SignedKeyRecord>,
    /// OPTIONAL — the proof that the binding's signer is a ROSTER KEY of a self
    /// (CIRISServer#806). Since #793 the binding is signed by the device's own
    /// roster key, not the fedID; without this the target resolves its owner to
    /// that roster key until the occurrence row reaches it by replication, which
    /// needs a peering the claim has not made yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_roster_proof: Option<RosterProof>,
}

/// **The fedID behind a roster-key signer** (CIRISServer#806): the self's key
/// record and the occurrence row(s) that make the signer one of its roster keys.
/// The target admits both through persist's own gates (`register_federation_key`
/// re-verifies the record's scrub signatures, `put_identity_occurrence` the
/// row's), so `owner_of` names the fedID the moment the claim lands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RosterProof {
    /// The self's (fedID's) registered key record.
    pub identity_key_record: crate::gone::persist::federation::types::SignedKeyRecord,
    /// The signed `identity:occurrence:v1` rows naming the signer under that self.
    pub occurrences: Vec<crate::gone::persist::federation::types::SignedIdentityOccurrence>,
}

/// The [`RosterProof`] for `signer_key_id`, read from THIS node's directory —
/// `None` when the signer IS its own self (a genesis key signs as the fedID, so
/// there is nothing to prove) or this node holds no occurrence row for it.
pub async fn roster_proof_for(
    engine: &crate::gone::persist::prelude::Engine,
    signer_key_id: &str,
) -> Option<RosterProof> {
    // 0.6: the v39 roster proof (a `SignedKeyRecord` + v39 occurrence rows) is
    // not day one; a person's roster is persist's `identity:occurrence` rows,
    // not ported in this rev. No proof is offered.
    if !signer_key_id.is_empty() {
        return None;
    }
    let dir = engine.federation_directory();
    let me = crate::gone::persist::federation::self_roster::self_of_at(
        dir.as_ref(),
        signer_key_id,
        chrono::Utc::now(),
    )
    .await
    .ok()?;
    if me == signer_key_id {
        return None;
    }
    let record = dir.lookup_public_key(&me).await.ok()??;
    let occurrences: Vec<_> = dir
        .list_signed_identity_occurrences_for(&me)
        .await
        .ok()?
        .into_iter()
        .filter(|o| o.identity_occurrence.occurrence_key_id == signer_key_id)
        .collect();
    if occurrences.is_empty() {
        return None;
    }
    Some(RosterProof {
        identity_key_record: crate::gone::persist::federation::types::SignedKeyRecord { record },
        occurrences,
    })
}

/// The part of a [`RosterProof`] that speaks for `signer`: a USER record, and
/// only the occurrence rows naming `signer` under it. `None` when nothing in the
/// proof is about that signer. Every door that admits a proof (setup/root,
/// upgrade-owner) filters through this one function.
pub fn roster_proof_about<'a>(proof: &'a RosterProof, signer: &str) -> Option<&'a RosterProof> {
    let identity = &proof.identity_key_record.record;
    let about_signer = |o: &crate::gone::persist::federation::types::SignedIdentityOccurrence| {
        o.identity_occurrence.occurrence_key_id == signer
            && o.identity_occurrence.identity_key_id == identity.key_id
    };
    (identity.identity_type == crate::gone::persist::federation::types::identity_type::USER
        && identity.key_id != signer
        && !proof.occurrences.is_empty()
        && proof.occurrences.iter().all(about_signer))
    .then_some(proof)
}

/// **The directory-level build step (the LOCAL node's substrate work).** Decode
/// the target NodeCode, then build + JCS-canonicalize + hybrid-sign the
/// `delegates_to(LOCAL USER → target node, infra:*)` owner-binding with the
/// `user_signer` (the responsible user's key). Returns the decoded
/// [`NodeCode`](crate::nodecode::NodeCode) and the complete
/// [`SignedOwnerBinding`] ready to POST. The app never sees crypto.
///
/// This is the unit-testable core (no HTTP): a test can drive it on node L and
/// feed the result straight into [`ownership::apply_signed_owner_binding`] on
/// node T.
pub async fn build_claim_for_target(
    // The claiming node's engine: persist drafts the owner binding there
    // (`Engine::owner_binding_draft`) and holds the person's key record.
    engine: &Engine,
    user_signer: &LocalSigner,
    target_node_code: &str,
    // The audience the owner is asserting under. SIGNED into the binding since
    // persist v31 (CIRISPersist#643) — it used to be stamped, unsigned, by the
    // node being claimed, which meant the receiver decided how widely its owner's
    // ownership claim was published. The receiver now CHECKS it against the
    // cohort the claim was made under and refuses a mismatch.
    cohort_scope: &str,
) -> Result<(nodecode::NodeCode, SignedOwnerBinding), ClaimRemoteError> {
    let nc = nodecode::decode(target_node_code)
        .map_err(|e| ClaimRemoteError::BadNodeCode(e.to_string()))?;
    let infra_scopes: Vec<String> = OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let binding =
        ownership::build_signed_owner_binding(engine, user_signer, &nc.key_id, &infra_scopes, cohort_scope)
            .await
            .map_err(ClaimRemoteError::Build)?;
    Ok((nc, binding))
}

/// **The full claim-remote op (build + node-to-node).** Build the user-signed
/// owner-binding on the LOCAL node (via [`build_claim_for_target`]) and POST the
/// complete 1-phase claim to the target's `POST /v1/setup/root`, reached via the
/// NodeCode's `transport_hint`. Returns the target's claim-result JSON.
///
/// `http` is the federation HTTP client (rustls). The target base URL is the
/// `transport_hint` on the NodeCode (e.g. `https://node.example`); the claim is
/// POSTed to `{transport_hint}/v1/setup/root`.
// The claim is a single cohesive operation; its inputs (transport, signer, target
// code, PIN, scope, self-fallback, owner password + username) are all required and
// independent — bundling them into a struct would obscure, not clarify.
#[allow(clippy::too_many_arguments)]
pub async fn claim_remote(
    engine: &Engine,
    http: &reqwest::Client,
    user_signer: &LocalSigner,
    target_node_code: &str,
    claim_pin: &str,
    cohort_scope: &str,
    self_fallback_url: Option<&str>,
    owner_password: Option<&str>,
    owner_username: Option<&str>,
    // ONE parameter, not two: the target keys its OAuth lookup on the PAIR, so a
    // caller that can supply half of it is a caller that can write a ROOT cert
    // nothing will ever find (CIRISServer#384).
    owner_oauth: Option<(&str, &str)>,
    // THIS node's self-signed key record, handed to the target so it knows the
    // device that claimed it (CIRISServer#678). `None` sends nothing.
    claimer_key_record: Option<&crate::gone::persist::federation::types::SignedKeyRecord>,
    // The fedID behind a roster-key signer (CIRISServer#806). `None` sends nothing.
    owner_roster_proof: Option<&RosterProof>,
) -> Result<serde_json::Value, ClaimRemoteError> {
    let cohort = validate_cohort_scope(cohort_scope)?;
    let (nc, owner_binding) =
        build_claim_for_target(engine, user_signer, target_node_code, &cohort).await?;

    // The target base URL is the NodeCode's `transport_hint`. A LOOPBACK node (a
    // desktop/local node with no public transport) carries NO hint — for that
    // SELF-claim we fall back to the local node's own loopback URL so the founder
    // can claim the node they're running on.
    let base = nc
        .transport_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| self_fallback_url.map(str::to_owned))
        .ok_or(ClaimRemoteError::NoTransport)?;
    let url = format!("{}/v1/setup/root", base.trim_end_matches('/'));

    let req = RemoteSetupRootRequest {
        // Re-encode the canonical NodeCode (round-trips byte-identically) so the
        // target's identity-pin check sees the exact pin form it expects.
        node_code: target_node_code.to_string(),
        cohort_scope: cohort,
        claim_pin: claim_pin.to_string(),
        owner_binding,
        owner_password: owner_password.map(str::to_owned),
        owner_username: owner_username.map(str::to_owned),
        owner_oauth_provider: owner_oauth.map(|(p, _)| p.to_owned()),
        owner_oauth_external_id: owner_oauth.map(|(_, e)| e.to_owned()),
        claimer_key_record: claimer_key_record.cloned(),
        owner_roster_proof: owner_roster_proof.cloned(),
    };

    let resp = http
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| ClaimRemoteError::Transport(e.to_string()))?;
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ClaimRemoteError::TargetRejected {
            status: status.as_u16(),
            body: body_text,
        });
    }
    let json: serde_json::Value =
        serde_json::from_str(&body_text).unwrap_or(serde_json::Value::Null);
    Ok(json)
}

// ─── POST /v1/setup/claim-remote (owner/operator-gated) ──────────────────────

#[derive(Clone)]
struct ClaimRemoteState {
    engine: Arc<Engine>,
    /// Keeps the public owner binding of a node that was added to a person
    /// ([`crate::rooms::RoomsHost::kept_announcement`]).
    rooms: crate::rooms::RoomsHost,
    /// THIS node's federation `key_id`. Authority for the claim is the operator
    /// session (not an owner-binding), but the key_id is also the CONFIG AUTHOR for
    /// the local `net.bootstrap_peers` update after a successful claim (0.5.73:
    /// record what we claimed so the claimer can reach it over RNS) and the
    /// self-claim discriminator (target == self ⇒ setup/root already recorded it).
    node_key_id: String,
    /// Inputs to resolve the responsible USER's signer AT REQUEST TIME (NOT at
    /// boot). The fed-ID is minted DURING the first-run wizard — after this node
    /// booted — so a boot-resolved signer would be absent for the very self-claim
    /// that follows the mint. We re-read the on-disk user seed per request via
    /// [`crate::compose::resolve_user_signer`].
    user_key_id: String,
    user_seed_dir: std::path::PathBuf,
    /// This node's own loopback read-API URL (e.g. `http://127.0.0.1:4243`) — the
    /// SELF-claim fallback target when a loopback node's NodeCode carries no
    /// `transport_hint`.
    local_self_url: String,
    /// Hybrid-verify policy for the local upgrade-owner apply (default Strict).
    policy: HybridPolicy,
    http: reqwest::Client,
    /// THIS node's self-signed key record (the one `GET
    /// /v1/federation/self-key-record` serves), sent with every claim so the
    /// target admits the device that claimed it (CIRISServer#678). `None` when
    /// compose had none to give — the claim still works; the target then learns
    /// this node's key only from a later peering.
    self_key_record: Option<crate::gone::persist::federation::types::SignedKeyRecord>,
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// Owner/operator-authority gate. Claiming a REMOTE node on the operator's behalf
/// is an apex act (it establishes the operator's user as that node's responsible
/// party), so it is gated on `SYSTEM_ADMIN` + [`Permission::FullAccess`] — the
/// same apex gate `federation_admin::require_owner` uses for peering.
async fn require_owner(
    st: &ClaimRemoteState,
    headers: &HeaderMap,
) -> Result<SessionCaller, Response> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = token else {
        return Err(crate::auth::refusal::owner_gate::missing_bearer());
    };
    match resolve_bearer(&st.engine, token).await {
        Ok(Some(caller))
            if caller.role == UserRole::SystemAdmin
                && caller.permissions.contains(&Permission::FullAccess) =>
        {
            Ok(caller)
        }
        Ok(Some(_)) => Err(crate::auth::refusal::owner_gate::not_owner(
            "claim-remote requires the owner (SYSTEM_ADMIN) role",
        )),
        Ok(None) => Err(crate::auth::refusal::owner_gate::invalid_session()),
        Err(e) => Err(crate::auth::refusal::owner_gate::store_unavailable(e)),
    }
}

/// `POST /v1/setup/claim-remote` request — the inputs the APP supplies (no
/// crypto): the target's NodeCode, the target's one-time claim PIN, and the
/// cohort scope to claim under.
#[derive(Debug, Deserialize)]
struct ClaimRemoteRequest {
    /// The target node's `CIRIS-V1-...` NodeCode (carrying its `transport_hint`).
    node_code: String,
    /// The target node's one-time claim PIN (read off the target's console).
    claim_pin: String,
    /// The cohort scope to claim the target under (`self` / `family` / `community`).
    cohort_scope: String,
    /// OPTIONAL explicit target base URL (e.g. `http://108.61.242.236:4243`).
    /// Overrides the NodeCode's `transport_hint` — use when the NodeCode has no
    /// hint (server nodes that don't know their external IP) or the hint is stale.
    #[serde(default)]
    target_url: Option<String>,
    /// OPTIONAL owner login password (loopback self-claim only) — forwarded to the
    /// target's setup/root to set the ROOT cert's password_hash, so the owner can
    /// get a SYSTEM_ADMIN session (the device-grant approve prerequisite).
    #[serde(default)]
    owner_password: Option<String>,
    /// OPTIONAL friendly owner username (loopback self-claim only) — forwarded so
    /// the owner can log in with it instead of the derived wa_id.
    #[serde(default)]
    owner_username: Option<String>,
    /// OPTIONAL OAuth provider of the claiming owner — forwarded to the target so
    /// an owner who signed in with Google/Apple (and therefore has no password)
    /// can still obtain the SYSTEM_ADMIN session (CIRISServer#384).
    #[serde(default)]
    owner_oauth_provider: Option<String>,
    /// The provider subject (`sub`) paired with [`Self::owner_oauth_provider`].
    #[serde(default)]
    owner_oauth_external_id: Option<String>,
}

async fn claim_remote_handler(
    State(st): State<ClaimRemoteState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Owner-gated once owned; open during first-run (no ROOT yet) so the founder's
    // FIRST claim — the act that establishes ownership — is reachable on a fresh
    // node. The route is loopback-only via the setup-route guard. (`require_owner`'s
    // result is gate-only — not consumed below — so the bypass is safe.) Mirrors
    // the agent's require_setup_mode.
    let first_run = crate::auth::bootstrap::is_first_run(&st.engine).await;
    if !first_run {
        match require_owner(&st, &headers).await {
            Ok(caller) => {
                if let Some(resp) = crate::auth::gate::require_verb(
                    &caller,
                    crate::auth::gate::CapabilityVerb::ClaimRemote,
                ) {
                    return resp;
                }
            }
            Err(resp) => return resp,
        }
    } else {
        tracing::info!(
            "claim-remote: first-run (no ROOT) — claiming without an owner session (loopback-only)"
        );
    }
    let req: ClaimRemoteRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return crate::auth::refusal::refuse(
                StatusCode::BAD_REQUEST,
                "claim.bad_request",
                format!("bad request: {e}"),
            )
        }
    };

    // Resolve the responsible-user signer NOW (not at boot): the fed-ID minted
    // earlier in this same first-run wizard is on disk by the time the automated
    // self-claim runs. Absent ⇒ the user hasn't created their fed-ID yet. The fed-ID
    // is bound to the login: first-run = bootstrap (creates the owner); otherwise the
    // require_owner gate above already proved a live owner session.
    let auth = if first_run {
        crate::compose::FedIdUse::FirstRunBootstrap
    } else {
        crate::compose::FedIdUse::OwnerSession
    };
    let user_signer = match crate::compose::resolve_user_signer(
        &st.engine,
        auth,
        // Resolve the owner user alias at REQUEST TIME from the active-alias pointer
        // the mint wrote (CIRISServer 0.5.59) — the user's chosen name (e.g.
        // `eric-moore-v1`), NOT the boot-captured `<node>-user`. Falls back to the
        // boot value for an identity minted before the pointer existed.
        &crate::active_user_alias(&st.user_seed_dir, &st.user_key_id),
        st.user_seed_dir.clone(),
    )
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return crate::auth::refusal::refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "claim.no_identity",
                "Your CIRIS ID isn't on this device yet, so there was nothing to sign the claim with. Set up your CIRIS ID here first, then try again.",
            )
        }
        Err(e) => {
            return crate::auth::refusal::refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "claim.signer_unavailable",
                format!("resolve user signer: {e}"),
            )
        }
    };

    // WHERE THE CLAIM GOES (CIRISServer#678, client review). `target_url`
    // overrides the NodeCode's `transport_hint` — needed for server nodes that
    // don't embed their external IP. With neither, the claim may fall back to
    // THIS node's loopback ONLY when the code names this node (the wizard's own
    // self-claim). A desktop or phone code carries no hint, and falling back for
    // it would POST another device's claim to ourselves: the wrong node, refused
    // as `auth.claim.wrong_node` at best. Refuse it here instead, by name.
    let target_is_self = match crate::nodecode::decode(&req.node_code) {
        Ok(nc) => node_code_names_this_node(&st, &nc.key_id).await,
        Err(e) => {
            return crate::auth::refusal::refuse(
                StatusCode::BAD_REQUEST,
                "claim.node_code_invalid",
                format!("the node code could not be read: {e}"),
            )
        }
    };
    let fallback: Option<&str> = match req.target_url.as_deref() {
        Some(url) => Some(url),
        None if target_is_self => Some(st.local_self_url.as_str()),
        None => None,
    };
    // A password is for signing in to THIS device (the wizard's loopback
    // self-claim). For another device the user-signed owner-binding is the proof
    // of ownership, and a password sent to it would cross the network for
    // nothing — the owner signs in there with their federation ID.
    if !target_is_self
        && (req.owner_password.as_deref().is_some_and(|p| !p.is_empty())
            || req
                .owner_username
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty()))
    {
        return crate::auth::refusal::refuse(
            StatusCode::BAD_REQUEST,
            "claim.password_not_forwarded",
            "a password is set only on the device it is typed on; claiming another \
             device needs none — the signed owner-binding is the proof, and the owner \
             signs in there with their federation ID",
        );
    }
    let roster_proof = roster_proof_for(&st.engine, user_signer.key_id()).await;
    match claim_remote(
        &st.engine,
        &st.http,
        &user_signer,
        &req.node_code,
        &req.claim_pin,
        &req.cohort_scope,
        fallback,
        req.owner_password.as_deref(),
        req.owner_username.as_deref(),
        // Zip: only a COMPLETE pair is forwarded, so a client sending one half
        // never writes a ROOT cert the OAuth lookup cannot key on.
        req.owner_oauth_provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .zip(
                req.owner_oauth_external_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ),
        st.self_key_record.as_ref(),
        roster_proof.as_ref(),
    )
    .await
    {
        Ok(target_result) => {
            // ── Best-effort LOCAL directory update (0.5.73) ───────────────────
            // The claim above SUCCEEDED on the target; now record what we claimed
            // in OUR OWN corpus so the claimer KNOWS it (owned-nodes lists the
            // target) and can REACH it over RNS (its address joins bootstrap_peers).
            // NEVER fail the claim over a local-persist hiccup — log + report a flag.
            let local_directory_updated = record_claimed_target_locally(
                &st,
                &user_signer,
                &req.node_code,
                req.cohort_scope.trim(),
                req.target_url.as_deref(),
            )
            .await;
            // LINK IMMEDIATELY (CIRISServer#678). The target's key and its
            // owner-binding are in THIS directory now, so the owner's other
            // device is in the reconciler's desired set
            // (`replication_reconcile::own_device_peers`) — no consent grant, no
            // reboot. CONVERGE, then kick: the nudge runs a reconcile pass, and
            // the pass kicks a round the moment the set gains the device
            // (`note_convergence`). A kick issued here instead would round
            // toward every peer EXCEPT the one just claimed, because it is not an
            // initiator until the pass has run.
            // The new device's owner session belongs to the new device. A target
            // on this release keeps it for its own wizard and sends none; an
            // older one still returns it, and it must not reach the approving
            // device's client either way.
            let target_result = if target_is_self {
                target_result
            } else {
                without_session(target_result)
            };
            let body = with_local_flag(target_result, local_directory_updated);
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => claim_refusal(&e),
    }
}

/// Is `key_id` one of THIS node's keys? A split install answers for both its
/// node key and its actor key (`peer::own_keys_of_this_node`), and a node code
/// may name either.
async fn node_code_names_this_node(st: &ClaimRemoteState, key_id: &str) -> bool {
    if key_id == st.node_key_id {
        return true;
    }
    match st.engine.local_derived_key_id().await {
        Ok(engine_key) => crate::peer::own_keys_of_this_node(&engine_key)
            .iter()
            .any(|k| k == key_id),
        Err(_) => false,
    }
}

/// Drop the owner-session members from a target's claim result (CIRISServer#678).
pub(crate) fn without_session(mut v: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = v.as_object_mut() {
        for k in ["access_token", "token_type", "expires_in", "user_id"] {
            obj.remove(k);
        }
    }
    v
}

/// The target's `reason_id`, when its refusal body carried one.
fn target_reason_id(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("reason_id")?
        .as_str()
        .map(str::to_owned)
}

/// One named refusal per way a claim can fail (CIRISServer#678, client review:
/// "refusals come back as prose"). The ids are what the approve-a-device card
/// renders; the English is the fallback. A refusal FROM the target is mapped
/// onto the few answers a person can act on, and its own id rides along as
/// `target_reason_id` so nothing the target said is lost.
///
/// There is no "PIN expired": a node mints a new PIN every boot until it is
/// claimed, so an old PIN reads as `claim.pin_invalid`, and the fix is the same —
/// read the code off the new device again.
fn claim_refusal(e: &ClaimRemoteError) -> Response {
    use crate::auth::refusal::{refuse, refuse_with};
    match e {
        ClaimRemoteError::BadNodeCode(_) => refuse(
            StatusCode::BAD_REQUEST,
            "claim.node_code_invalid",
            format!("claim-remote failed: {e}"),
        ),
        ClaimRemoteError::BadCohortScope(_) => refuse(
            StatusCode::BAD_REQUEST,
            "claim.cohort_invalid",
            format!("claim-remote failed: {e}"),
        ),
        // The key is here and its first record is not (a keyset made before
        // 0.7.3, whose store went with a reset). Said by name: it is the one
        // failure to sign a person can do something about.
        ClaimRemoteError::Build(ownership::OwnershipError::NoKeyRecord(why)) => {
            tracing::warn!(detail = %why, "claim: the person's key:record is neither held nor beside the key");
            refuse(
                StatusCode::CONFLICT,
                "claim.key_record_missing",
                "This device holds your key but not the record that goes with it, so it can't be claimed with that key yet. Connect to the internet and try again, or restore the key from your backup.",
            )
        }
        ClaimRemoteError::Build(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "claim.binding_unsigned",
            format!("claim-remote failed: {e}"),
        ),
        ClaimRemoteError::NoTransport => refuse(
            StatusCode::BAD_REQUEST,
            "claim.no_route",
            "this node code carries no address this device can reach, and it is not \
             this device — scan the code on the same network as the new device, or \
             give its address",
        ),
        ClaimRemoteError::Transport(_) => refuse(
            StatusCode::BAD_GATEWAY,
            "claim.target_unreachable",
            format!("claim-remote failed: {e}"),
        ),
        ClaimRemoteError::TargetRejected { status, body } => {
            let code = StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_GATEWAY);
            let from_target = target_reason_id(body);
            let extra = serde_json::json!({
                "target_status": status,
                "target_reason_id": from_target,
            });
            // A target on this release names its refusal; an older one is read by
            // its status, which it used the same way. The three a person can act
            // on come back under the TARGET's own id and sentence — one id, one
            // meaning, whichever device reports it.
            match (from_target.as_deref(), *status) {
                (Some("auth.claim.pin_invalid" | "auth.claim.pin_missing"), _) | (None, 401) => {
                    refuse_with(
                        code,
                        "auth.claim.pin_invalid",
                        "invalid one-time claim PIN",
                        extra,
                    )
                }
                (Some("auth.claim.not_armed" | "auth.claim.already_claimed"), _) | (None, 409) => {
                    refuse_with(
                        code,
                        "auth.claim.already_claimed",
                        "root already claimed; first-run setup is closed",
                        extra,
                    )
                }
                (Some("auth.claim.wrong_node"), _) => refuse_with(
                    code,
                    "auth.claim.wrong_node",
                    "The claim reached a different device than the one your code is for, so nothing was claimed. Check the code, then try again.",
                    extra,
                ),
                _ => refuse_with(
                    code,
                    "claim.target_refused",
                    format!("claim-remote failed: {e}"),
                    extra,
                ),
            }
        }
    }
}

/// The Reticulum node port (`net.listen_addr` default `0.0.0.0:4242`). A target's
/// read-API URL is HTTP (e.g. `http://1.2.3.4:4243`); the RNS SEED we dial is the
/// same HOST at the node port — NOT the HTTP port. (Documented assumption: nodes
/// run their RNS listener on 4242; if the target uses a different RNS port the
/// operator can amend `net.bootstrap_peers` via `ciris-server config set`.)
const RNS_DEFAULT_PORT: u16 = 4242;

/// Derive the RNS mesh SEED address (`host:4242`) from a target's read-API URL or
/// NodeCode `transport_hint`. Strips the scheme + path + any userinfo, keeps the
/// HOST, and pins [`RNS_DEFAULT_PORT`] (the read-API/HTTP port is discarded — see
/// its doc). Returns the input verbatim when no host can be extracted, so nothing
/// is silently dropped (a malformed entry is skipped later by
/// [`crate::config::parse_bootstrap_peers`], which only admits `host:port`).
fn rns_seed_from_target(url: &str) -> Option<String> {
    let s = url.trim();
    if s.is_empty() {
        return None;
    }
    // Drop the scheme (`http://` / `https://` / `ret://` …) if present.
    let after_scheme = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
    // Authority = up to the first '/', then drop any `user@` prefix.
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.is_empty() {
        return None;
    }
    // Extract the host, handling `[ipv6]:port`, `host:port`, and bare `host`.
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().map(|h| format!("[{h}]"))
    } else {
        hostport.split(':').next().map(str::to_string)
    };
    match host {
        Some(h) if !h.is_empty() => Some(format!("{h}:{RNS_DEFAULT_PORT}")),
        // Couldn't parse a host — record the raw authority so nothing is lost.
        _ => Some(hostport.to_string()),
    }
}

/// Register a just-claimed TARGET node's key record into the LOCAL federation
/// directory — as a FULL HYBRID row, never an Ed25519-only bookmark.
///
/// The NodeCode the target offered is Ed25519-only (a QR-compact handle; the
/// ML-DSA-65 pubkey is ~2 KB and can't ride in a scannable code). But a node we
/// just claimed is **by definition reachable** — so we "look back and ask for
/// both": fetch the target's OWN self-signed hybrid `SignedKeyRecord` (Ed25519 +
/// ML-DSA-65 + proof-of-possession) from its unauthenticated
/// `GET /v1/federation/self-key-record`, verify it is the SAME identity that
/// offered the NodeCode (key_id + the scanned Ed25519 must match — no
/// substitution), and admit it through the STRICT
/// [`register_federation_key`](ciris_persist::prelude::Engine::register_federation_key)
/// gate, which re-verifies the hybrid PoP. The result is a hybrid-COMPLETE row.
///
/// This matters beyond hygiene: the RNS announce-rooting path runs under
/// `HybridPolicy::Strict`, which REJECTS a hybrid-pending link — so a bookmark
/// row can never root and the peer stays permanently unreachable over the mesh.
/// A hybrid-pending row is therefore a bug; we refuse to write one (if the full
/// record can't be fetched we return an error rather than leave a pending row).
///
/// Idempotent: a row already present (e.g. a prior peering) is a no-op — never
/// clobber an existing richer row.
async fn register_target_key(
    engine: &Arc<Engine>,
    http: &reqwest::Client,
    nc: &nodecode::NodeCode,
    base_url: Option<&str>,
) -> Result<(), String> {
    use crate::gone::persist::federation::types::identity_type;

    // Idempotent: already-known target ⇒ nothing to do (never clobber a richer,
    // hybrid-complete row a prior peering may have admitted).
    if let Ok(Some(_)) = engine
        .federation_directory()
        .lookup_public_key(&nc.key_id)
        .await
    {
        return Ok(());
    }

    // "They offered their Ed25519 (the NodeCode) — look back and ask for BOTH."
    let base = base_url.ok_or_else(|| {
        "no reachable target URL to fetch the full hybrid key record — refusing to write a \
         hybrid-pending bookmark (it could never root over RNS)"
            .to_string()
    })?;
    let url = format!(
        "{}/v1/federation/self-key-record",
        base.trim_end_matches('/')
    );
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("fetch {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("fetch {url}: HTTP {}", resp.status()));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("parse self-key-record from {url}: {e}"))?;

    // 0.6 (CIRISServer#938): a 0.6 node serves its key record as the signed
    // edition-2 `key:record` statement (`statement_hex`), never the 0.5
    // `SignedKeyRecord`. The statement is offered to this node's own door,
    // which verifies its signatures; then the directory must hold the NodeCode's
    // key with the NodeCode's Ed25519 half.
    if let Some(hexed) = body.get("statement_hex").and_then(|v| v.as_str()) {
        // SECURITY — the record named MUST be the identity that offered the
        // NodeCode (no substitution).
        if body.get("key_id").and_then(|v| v.as_str()) != Some(nc.key_id.as_str()) {
            return Err(format!(
                "self-key-record key_id {:?} != claimed NodeCode key_id {} (identity substitution?)",
                body.get("key_id"),
                nc.key_id
            ));
        }
        let statement = hex::decode(hexed).map_err(|e| format!("self-key-record statement_hex from {url}: {e}"))?;
        // Safe-mesh floor: an `accord_holder` (kill-switch SEAT) is admitted
        // ONLY through the custody-gated `POST /v1/accord/holder`.
        let decoded = ciris_persist::ask::rows::decode_statement(&statement)
            .map_err(|e| format!("self-key-record statement from {url} does not decode: {e}"))?;
        let holder = decoded
            .payload
            .get_text("identity_types")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|t| t.as_text() == Some(identity_type::ACCORD_HOLDER)));
        if holder {
            return Err(
                "refusing to admit an accord_holder key via claim — accord holders must go through \
                 the custody-gated POST /v1/accord/holder"
                    .to_string(),
            );
        }
        let out = engine
            .put_edition2_statement(&statement, None)
            .await
            .map_err(|e| format!("the target's key:record was refused at this node's door: {e}"))?;
        tracing::info!(target = %nc.key_id, outcome = ?out, "claim-remote: the target's key:record offered to this node's door");
        let rec = engine
            .federation_directory()
            .lookup_public_key(&nc.key_id)
            .await
            .map_err(|e| format!("lookup {}: {e}", nc.key_id))?
            .ok_or_else(|| format!("the target's key:record was not admitted for {} ({out:?})", nc.key_id))?;
        if rec.pubkey_ed25519_base64 != nc.pubkey_ed25519_base64 {
            return Err(
                "the admitted key:record's Ed25519 does not match the offered NodeCode Ed25519 \
                 (identity substitution?)"
                    .to_string(),
            );
        }
        return Ok(());
    }

    // A 0.5 node answers its `SignedKeyRecord`, which no 0.6 door admits.
    Err(format!(
        "{url} answered a 0.5 key record; that node must run 0.6 or newer before it can be claimed"
    ))
}

/// Append `addr` to the LOCAL node's `net.bootstrap_peers` config:* list (deduped),
/// so the local node dials the claimed target on its NEXT boot (the "≥1 node with
/// an IP" that makes the mesh reachable). Returns `Ok(true)` when a new entry was
/// added, `Ok(false)` when `addr` was already present (idempotent). `net.listen_addr`
/// is boot-structural, so this takes effect on restart.
async fn append_bootstrap_peer(
    engine: &Arc<Engine>,
    _node_key_id: &str,
    addr: &str,
) -> Result<bool, String> {
    use crate::graph_config::{get_config, set_config, ConfigScope, ConfigValue};

    let mut list: Vec<serde_json::Value> =
        match get_config(engine, crate::config_reconcile::KEY_BOOTSTRAP_PEERS)
            .await
            .map_err(|e| e.to_string())?
        {
            Some(entry) => match entry.value {
                ConfigValue::List(items) => items,
                // Any non-list stored value: start a fresh list (don't clobber-panic).
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
    if list.iter().any(|v| v.as_str() == Some(addr)) {
        return Ok(false);
    }
    list.push(serde_json::Value::String(addr.to_string()));
    set_config(
        engine,
        crate::config_reconcile::KEY_BOOTSTRAP_PEERS,
        ConfigValue::List(list),
        "claim-remote",
        ConfigScope::default(),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(true)
}

/// **Best-effort local directory update after a SUCCESSFUL remote claim (0.5.73).**
/// Records the just-claimed target into THIS node's corpus so the claimer keeps a
/// record of what it claimed AND can reach it over RNS:
///
///   1. the target's **key record** → `federation_keys` (so we KNOW the target);
///   2. the **owner-binding** `delegates_to(owner → target)` → local corpus (so
///      `GET /v1/setup/owned-nodes` / `nodes_stewarded_by(owner)` lists the target
///      on the claimer); and
///   3. the target's **RNS seed** → `net.bootstrap_peers` (so the local node can
///      dial the target — the mesh-reachability fix).
///
/// Returns `true` iff every applicable step succeeded. A failure is logged and
/// swallowed (the remote claim already succeeded — a local hiccup must not 500 it).
/// A loopback SELF-claim (target == this node) is a no-op success: `setup/root`
/// already persisted the binding on THIS same engine, and self-peering is pointless.
async fn record_claimed_target_locally(
    st: &ClaimRemoteState,
    user_signer: &LocalSigner,
    node_code: &str,
    cohort_scope: &str,
    target_url: Option<&str>,
) -> bool {
    // Re-derive the decoded NodeCode + a user-signed owner-binding for the target.
    // (A fresh envelope — the LOCAL record need not be byte-identical to the one the
    // target stored; it just has to be a valid user-signed delegates_to(owner→target).)
    let (nc, owner_binding) = match build_claim_for_target(&st.engine, user_signer, node_code, cohort_scope)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "claim-remote: could not rebuild target binding for the local directory record (non-fatal)");
            return false;
        }
    };

    // Loopback self-claim: the target IS this node, so setup/root already persisted
    // the key + owner-binding on THIS engine. Skip (avoid duplicate rows + self-peer).
    if nc.key_id == st.node_key_id {
        tracing::debug!(target = %nc.key_id, "claim-remote: self-claim — local directory already updated by setup/root");
        return true;
    }

    let mut ok = true;

    // The target's reachable base URL — the operator-supplied `target_url` wins
    // (an explicit address), else the NodeCode's own `transport_hint`. Used both
    // to fetch the full hybrid key record (1) and to seed `net.bootstrap_peers` (3).
    let base_url = target_url.or(nc.transport_hint.as_deref());

    // (1) target key record — fetched as a FULL HYBRID record from the target and
    // admitted through the strict PoP gate (never a hybrid-pending bookmark).
    if let Err(e) = register_target_key(&st.engine, &st.http, &nc, base_url).await {
        tracing::warn!(target = %nc.key_id, error = %e, "claim-remote: register target hybrid key locally FAILED (non-fatal)");
        ok = false;
    }

    // (2) owner-binding delegates_to(owner → target) into the LOCAL corpus.
    // CIRISServer#1043: a repeat claim of a target this node already reads as
    // the owner's adds no second binding here either.
    let recorded = match ownership::owners_repeat_claim(&st.engine, &nc.key_id, st.policy, &owner_binding).await {
        Ok(Some(held)) => Ok(held),
        Ok(None) => {
            ownership::apply_signed_owner_binding(
                &st.engine,
                &nc.key_id,
                cohort_scope,
                st.policy,
                &owner_binding,
            )
            .await
        }
        Err(e) => Err(e),
    };
    match recorded {
        Ok(applied) => {
            // The owner's pen is in hand: heal a pre-#659 registration record
            // now, before this node's first identity round carries it (#606).
            heal_owner_record_with(&st.engine, user_signer, &applied.responsible_user_key_id).await;
            accept_roots_as_owner_with(&st.engine, user_signer, &applied.responsible_user_key_id)
                .await;
            anchor_agent_after_claim(&st.engine).await;
            crate::compose::kick_replication("claim applied");
            tracing::info!(
            target = %nc.key_id,
            owner = %applied.responsible_user_key_id,
            attestation_id = %applied.attestation_id,
            "claim-remote: recorded owner-binding locally (owned-nodes now lists the claimed target)"
            );
        }
        Err(e) => {
            tracing::warn!(target = %nc.key_id, error = %e, "claim-remote: local owner-binding persist FAILED (non-fatal)");
            ok = false;
        }
    }

    // (3) transport: append the target's RNS seed to net.bootstrap_peers (dedup),
    // using the same reachable base URL resolved above.
    if let Some(raw) = base_url {
        if let Some(addr) = rns_seed_from_target(raw) {
            match append_bootstrap_peer(&st.engine, &st.node_key_id, &addr).await {
                Ok(true) => {
                    tracing::info!(addr = %addr, "claim-remote: added target RNS seed to net.bootstrap_peers (mesh-reachable next boot)")
                }
                Ok(false) => {
                    tracing::debug!(addr = %addr, "claim-remote: target RNS seed already in net.bootstrap_peers")
                }
                Err(e) => {
                    tracing::warn!(addr = %addr, error = %e, "claim-remote: net.bootstrap_peers update FAILED (non-fatal)");
                    ok = false;
                }
            }
        }
    }

    ok
}

/// Merge the `local_directory_updated` flag into the target's claim-result JSON so
/// the operator sees whether the LOCAL record + mesh-reachability update succeeded
/// (the remote claim itself already succeeded — this is the local side-effect flag).
/// When the target result is a JSON object we add the field in place; otherwise we
/// wrap it as `{ "target": <result>, "local_directory_updated": <bool> }`.
fn with_local_flag(target_result: serde_json::Value, updated: bool) -> serde_json::Value {
    match target_result {
        serde_json::Value::Object(mut map) => {
            map.insert(
                "local_directory_updated".to_string(),
                serde_json::Value::Bool(updated),
            );
            serde_json::Value::Object(map)
        }
        other => serde_json::json!({
            "target": other,
            "local_directory_updated": updated,
        }),
    }
}

/// `POST /v1/self/upgrade-owner` — **upgrade an existing (already-owned) node to a
/// fed-ID owner-binding** (the WAs-need-fed-IDs migration; the agent team's 2.9.7).
///
/// An existing node may be owned the legacy way — a ROOT WA with a password/OAuth
/// login but NO fed-ID `delegates_to` owner-binding. This binds that node to a
/// (already-minted) fed-ID by persisting `delegates_to(fed-ID-user → node, infra:*)`
/// — the SAME CC 3.2 owner-binding the first-run claim uses, but authorized by the
/// EXISTING owner's session (not first-run/PIN) and applied locally (no setup/root,
/// so the existing ROOT is untouched and the password/OAuth login is PRESERVED).
/// Non-destructive (owner-binding model). After it, `is_steward_bound(node)` resolves
/// to the fed-ID user, and the node appears in the CEG-native owned-nodes list.
///
/// Flow: client logs in as the existing admin → mints the fed-ID
/// (`POST /v1/self/identity`, owner-gated) → calls this. Loopback + owner-gated.
///
/// **Or with a STAGED binding** (CIRISServer#811): a body of
/// [`StagedOwnerBinding`] — what `POST /v1/setup/sign-owner-binding` returned on
/// the OWNER's own device — is applied instead of resolving a pen from this
/// node's disk. For a node whose owner's fed-ID was never on it: a managed
/// agent owned only by its legacy `admin` ROOT, or a node claimed remotely on
/// ≤0.5.188 whose binding stayed on the actor key across the split. The
/// existing admin's session authorizes it; the binding is the owner's own
/// signature over THIS node key; only an unowned node key takes one.
async fn upgrade_owner_handler(
    State(st): State<ClaimRemoteState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // ALWAYS owner-session-gated: a node must already be owned to upgrade how its
    // ownership is rooted. The existing admin's session authorizes the fed-ID bind.
    if let Err(resp) = require_owner(&st, &headers).await {
        return resp;
    }
    if !body.iter().all(u8::is_ascii_whitespace) {
        return match serde_json::from_slice::<StagedOwnerBinding>(&body) {
            Ok(staged) => {
                match apply_staged_owner_binding(&st.engine, &st.node_key_id, st.policy, &staged)
                    .await
                {
                    Ok(applied) => {
                        crate::federation_delivery::resume_if_held("staged owner-binding applied");
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "owner": applied.responsible_user_key_id,
                                "node_key_id": st.node_key_id,
                                "owner_binding_attestation_id": applied.attestation_id,
                                "staged": true,
                            })),
                        )
                            .into_response()
                    }
                    Err(refusal) => refusal.into_response(),
                }
            }
            Err(e) => crate::auth::refusal::refuse(
                StatusCode::BAD_REQUEST,
                "upgrade_owner.bad_request",
                format!(
                    "a body must be the staged binding POST /v1/setup/sign-owner-binding \
                     returned (or send none to use this node's own fed-ID): {e}"
                ),
            ),
        };
    }
    // Resolve the fed-ID signer the client just minted (POST /v1/self/identity).
    let user_signer = match crate::compose::resolve_user_signer(
        &st.engine,
        crate::compose::FedIdUse::OwnerSession,
        // Resolve the owner user alias at REQUEST TIME from the active-alias pointer
        // the mint wrote (CIRISServer 0.5.59) — the user's chosen name (e.g.
        // `eric-moore-v1`), NOT the boot-captured `<node>-user`. Falls back to the
        // boot value for an identity minted before the pointer existed.
        &crate::active_user_alias(&st.user_seed_dir, &st.user_key_id),
        st.user_seed_dir.clone(),
    )
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "no federation ID on this node yet — create one (POST /v1/self/identity) \
                 before upgrading this account to a fed-ID owner-binding",
            )
        }
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("resolve user signer: {e}"),
            )
        }
    };

    // Build + locally apply the user-signed owner-binding (registers the fed-ID as a
    // `user` identity + persists the delegates_to). Reuses the claim substrate path,
    // minus the node-to-node HTTP and the first-run ROOT creation.
    let infra: Vec<String> = OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let binding = match ownership::build_signed_owner_binding(
        &st.engine,
        &user_signer,
        &st.node_key_id,
        &infra,
        crate::gone::persist::federation::types::cohort_scope::SELF,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("build owner-binding: {e}"),
            )
        }
    };
    // CIRISServer#125: upgrade-owner re-roots an existing node on a fed-ID — bind
    // it self-scoped by default (no federation announce until the owner opts in).
    match ownership::apply_signed_owner_binding(
        &st.engine,
        &st.node_key_id,
        crate::gone::persist::federation::types::cohort_scope::SELF,
        st.policy,
        &binding,
    )
    .await
    {
        Ok(applied) => {
            heal_owner_record_with(&st.engine, &user_signer, &applied.responsible_user_key_id)
                .await;
            accept_roots_as_owner_with(&st.engine, &user_signer, &applied.responsible_user_key_id)
                .await;
            // CIRISServer#1079: the roots whose acceptance was withdrawn stay
            // withdrawn; the answer names them.
            let trust_roots_withdrawn = crate::mesh_genesis::roots_the_owner_withdrew(
                &st.engine,
                &applied.responsible_user_key_id,
            )
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "upgrade-owner: could not read which trust roots were withdrawn");
                Vec::new()
            });
            anchor_agent_after_claim(&st.engine).await;
            crate::compose::kick_replication("claim applied");
            tracing::info!(
                responsible_user = %applied.responsible_user_key_id,
                node_key_id = %st.node_key_id,
                attestation_id = %applied.attestation_id,
                "upgrade-owner: existing node re-rooted on a fed-ID owner-binding \
                 (delegates_to(user → node, infra:*) persisted; legacy login preserved)"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "owner": applied.responsible_user_key_id,
                    "node_key_id": st.node_key_id,
                    "owner_binding_attestation_id": applied.attestation_id,
                    "trust_roots_withdrawn": trust_roots_withdrawn,
                })),
            )
                .into_response()
        }
        Err(e) => {
            let code = match e {
                ownership::OwnershipError::AgencyScopeRefused
                | ownership::OwnershipError::Validation(_)
                | ownership::OwnershipError::Canonicalize(_) => StatusCode::BAD_REQUEST,
                ownership::OwnershipError::Verify(_) => StatusCode::UNAUTHORIZED,
                // A wait: the message leads with its flat token.
                ownership::OwnershipError::Held { .. }
                | ownership::OwnershipError::OwnedByAnother { .. }
                | ownership::OwnershipError::NoKeyRecord(_) => StatusCode::CONFLICT,
                ownership::OwnershipError::Sign(_) | ownership::OwnershipError::Persist(_) => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            };
            err(code, format!("upgrade-owner failed: {e}"))
        }
    }
}

/// **An owner-binding signed on the owner's device, for a node that never held
/// their fed-ID** (CIRISServer#811). `POST /v1/setup/sign-owner-binding` returns
/// it; `POST /v1/self/upgrade-owner` on the target takes it unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedOwnerBinding {
    /// The node key the binding attests (the target's `node_key_id` from
    /// `GET /v1/identity`). Informational: the binding itself names it and the
    /// target refuses a binding for any other key.
    pub node_key_id: String,
    /// The cohort the owner signed (`self` / `family` / `community`).
    pub cohort_scope: String,
    /// `delegates_to(owner → node_key_id, infra:*)`, owner-signed.
    pub owner_binding: SignedOwnerBinding,
    /// The fedID behind a roster-key signer (CIRISServer#806).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_roster_proof: Option<RosterProof>,
}

/// Why a [`StagedOwnerBinding`] was refused. Each maps to one literal reason id
/// in [`StagedRefusal::into_response`] (the localization guard reads them there).
#[derive(Debug)]
pub enum StagedRefusal {
    /// The node key already has an owner; a staged binding never re-points one.
    AlreadyOwned(String),
    /// `cohort_scope` is outside the closed set.
    CohortInvalid(String),
    /// The binding does not verify, or attests another node key.
    BindingRejected(String),
    /// The roster proof's occurrence row was refused by persist.
    RosterProofRefused(String),
    /// The directory read failed.
    Directory(String),
}

impl StagedRefusal {
    /// The door's answer.
    #[must_use]
    pub fn into_response(self) -> Response {
        use crate::auth::refusal::refuse;
        match self {
            Self::AlreadyOwned(m) => refuse(StatusCode::CONFLICT, "upgrade_owner.already_owned", m),
            Self::CohortInvalid(m) => {
                refuse(StatusCode::BAD_REQUEST, "upgrade_owner.cohort_invalid", m)
            }
            Self::BindingRejected(m) => {
                refuse(StatusCode::BAD_REQUEST, "upgrade_owner.binding_rejected", m)
            }
            Self::RosterProofRefused(m) => refuse(
                StatusCode::BAD_REQUEST,
                "upgrade_owner.roster_proof_refused",
                m,
            ),
            Self::Directory(m) => refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "upgrade_owner.directory",
                m,
            ),
        }
    }
}

/// **Apply a [`StagedOwnerBinding`] on THIS node** (the target; CIRISServer#811).
/// The caller's admin session is the authority and is checked by the handler;
/// this checks the binding: an unowned node key only, the owner's signature over
/// THIS node key, the roster proof through persist's own gates.
pub async fn apply_staged_owner_binding(
    engine: &Arc<Engine>,
    node_key_id: &str,
    policy: HybridPolicy,
    staged: &StagedOwnerBinding,
) -> Result<ownership::AppliedOwnerBinding, StagedRefusal> {
    let dir = engine.federation_directory();
    match crate::auth::ownership::owner_of(dir.as_ref(), node_key_id).await {
        Ok(None) => {}
        Ok(Some(owner)) => {
            return Err(StagedRefusal::AlreadyOwned(format!(
                "this node key is already owned by {owner:?} — a staged binding never re-points an owned node"
            )))
        }
        Err(e) => return Err(StagedRefusal::Directory(format!("owner_of({node_key_id}): {e:#}"))),
    }
    let binding = &staged.owner_binding;
    let cohort = validate_cohort_scope(&staged.cohort_scope)
        .map_err(|e| StagedRefusal::CohortInvalid(e.to_string()))?;
    // Signature and subject before any write: a binding for another node key (a
    // load-balanced sibling, say) is refused here and nothing is stored.
    ownership::verify_signed_owner_binding(node_key_id, policy, binding).map_err(|e| {
        StagedRefusal::BindingRejected(format!(
            "staged owner-binding rejected for node key {node_key_id}: {e}"
        ))
    })?;
    // A roster proof is 0.5 occurrence rows, which persist 63 has no door for:
    // refused by name rather than bound to the roster key that signed.
    if staged
        .owner_roster_proof
        .as_ref()
        .and_then(|p| roster_proof_about(p, &binding.attesting_key_id))
        .is_some()
    {
        return Err(StagedRefusal::RosterProofRefused(
            "the binding is signed by a roster key with a 0.5 roster proof, which this node \
             can't check; sign it with the owner's own key"
                .to_owned(),
        ));
    }
    let applied =
        ownership::apply_signed_owner_binding(engine, node_key_id, &cohort, policy, binding)
            .await
            .map_err(|e| {
                StagedRefusal::BindingRejected(format!("staged owner-binding rejected: {e}"))
            })?;
    anchor_agent_after_claim(engine).await;
    crate::compose::kick_replication("staged owner-binding applied");
    tracing::info!(
        responsible_user = %applied.responsible_user_key_id,
        signer = %binding.attesting_key_id,
        node_key_id = %node_key_id,
        attestation_id = %applied.attestation_id,
        "upgrade-owner: a STAGED owner-binding (signed on the owner's device) bound this \
         node key — owner_of(node) resolves; the legacy login is preserved (history: CIRISServer#811)"
    );
    Ok(applied)
}

/// **Stage an owner-binding for another node** (CIRISServer#811): sign
/// `delegates_to(owner → node_key_id, infra:*)` with `user_signer` and attach
/// the roster proof when the signer is a roster key. Nothing is sent.
pub async fn stage_owner_binding(
    engine: &Engine,
    user_signer: &LocalSigner,
    node_key_id: &str,
    cohort_scope: &str,
) -> Result<StagedOwnerBinding, ownership::OwnershipError> {
    let infra: Vec<String> = OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let owner_binding =
        ownership::build_signed_owner_binding(engine, user_signer, node_key_id, &infra, cohort_scope)
            .await?;
    Ok(StagedOwnerBinding {
        node_key_id: node_key_id.to_owned(),
        cohort_scope: cohort_scope.to_owned(),
        owner_binding,
        owner_roster_proof: roster_proof_for(engine, user_signer.key_id()).await,
    })
}

/// `POST /v1/setup/sign-owner-binding` request.
#[derive(Debug, Deserialize)]
struct SignOwnerBindingRequest {
    /// The TARGET's node key (`node_key_id` on its `GET /v1/identity`).
    node_key_id: String,
    /// `self` / `family` / `community` (default `self`).
    #[serde(default)]
    cohort_scope: Option<String>,
}

/// `POST /v1/setup/sign-owner-binding` — on the OWNER's device: sign
/// `delegates_to(owner → node_key_id, infra:*)` with the owner's pen and return
/// it as a [`StagedOwnerBinding`], WITHOUT sending it anywhere (CIRISServer#811).
/// The operator carries it to the target and applies it with
/// `POST /v1/self/upgrade-owner` under that node's admin session. Loopback +
/// owner-gated: it wields the owner's pen, as claim-remote does.
async fn sign_owner_binding_handler(
    State(st): State<ClaimRemoteState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    use crate::auth::refusal::refuse;
    match require_owner(&st, &headers).await {
        Ok(caller) => {
            if let Some(resp) = crate::auth::gate::require_verb(
                &caller,
                crate::auth::gate::CapabilityVerb::ClaimRemote,
            ) {
                return resp;
            }
        }
        Err(resp) => return resp,
    }
    let req: SignOwnerBindingRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "sign_owner_binding.bad_request",
                format!("bad request: {e}"),
            )
        }
    };
    let cohort = match validate_cohort_scope(req.cohort_scope.as_deref().unwrap_or("self")) {
        Ok(c) => c,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "sign_owner_binding.cohort_invalid",
                e.to_string(),
            )
        }
    };
    let user_signer = match crate::compose::resolve_user_signer(
        &st.engine,
        crate::compose::FedIdUse::OwnerSession,
        &crate::active_user_alias(&st.user_seed_dir, &st.user_key_id),
        st.user_seed_dir.clone(),
    )
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "sign_owner_binding.no_identity",
                "no federation ID on this device — the binding is signed by the owner's fed-ID or a roster key of it",
            )
        }
        Err(e) => {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sign_owner_binding.signer_unavailable",
                format!("resolve user signer: {e}"),
            )
        }
    };
    let node_key_id = req.node_key_id.trim().to_owned();
    match stage_owner_binding(&st.engine, &user_signer, &node_key_id, &cohort).await {
        Ok(staged) => {
            tracing::info!(
                signer = %user_signer.key_id(),
                node_key_id = %node_key_id,
                roster_proof = staged.owner_roster_proof.is_some(),
                "sign-owner-binding: staged an owner-binding for another node (not sent) — apply it \
                 there with POST /v1/self/upgrade-owner (history: CIRISServer#811)"
            );
            (StatusCode::OK, Json(staged)).into_response()
        }
        Err(e) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "sign_owner_binding.build_failed",
            format!("build owner-binding: {e}"),
        ),
    }
}

/// **Name an owned-but-unbound node at boot** (CIRISServer#811). A node with a
/// ROOT (so `setup/root` is closed) whose node key has no owner-binding holds its
/// agent as unclaimed, and nothing else says why. Two shapes, both from before
/// owner-bindings were universal: a managed agent owned only by its legacy
/// `admin` ROOT, and a node claimed remotely on ≤0.5.188 whose binding stayed on
/// the actor key across the 0.5.189 split. One WARN at boot, naming the state
/// and the remedy, so an operator who stood such agents up finds it in the log.
pub async fn warn_if_owned_but_unbound(
    engine: &Engine,
    node_key_id: &str,
    actor_key_id: Option<&str>,
) {
    use crate::auth::ownership::owner_of;
    if crate::auth::bootstrap::is_first_run(engine).await {
        return; // unclaimed: the claim PIN banner already says what to do
    }
    let dir = engine.federation_directory();
    if !matches!(owner_of(dir.as_ref(), node_key_id).await, Ok(None)) {
        return;
    }
    let actor_owner = match actor_key_id.filter(|a| *a != node_key_id) {
        Some(a) => owner_of(dir.as_ref(), a).await.ok().flatten(),
        None => None,
    };
    let state = if actor_owner.is_some() {
        "split_unfollowed: claimed remotely before 0.5.189; the owner-binding is on the actor key, not the node key"
    } else {
        "legacy_root: owned by a ROOT account (e.g. the setup `admin`) with no owner-binding at all"
    };
    tracing::warn!(
        node_key_id = %node_key_id,
        actor_key_id = actor_key_id.unwrap_or("<none>"),
        actor_owner = actor_owner.as_deref().unwrap_or("<none>"),
        state,
        "OWNED BUT UNBOUND — this node has a ROOT account but no owner-binding on its node key, so \
         owner_of(node) is empty and its agent holds as unclaimed. The owner's federation ID was \
         never on this node, and setup/root is closed (it has a ROOT). Remedy: on the OWNER's own \
         device, POST /v1/setup/sign-owner-binding {{\"node_key_id\": \"<this node_key_id>\"}}; then \
         here, POST /v1/self/upgrade-owner with that JSON as the body under this node's admin \
         session (loopback, e.g. docker exec … curl http://127.0.0.1:4243/...). (history: CIRISServer#811)"
    );
}

/// `GET /v1/self/owner-requests` — on a node: what it needs its owner to sign,
/// now (`crate::owner_requests::pending`). Owner-session-gated, like
/// upgrade-owner: the operator's tool reads it and carries it to the owner.
async fn owner_requests_handler(
    State(st): State<ClaimRemoteState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_owner(&st, &headers).await {
        return resp;
    }
    match crate::owner_requests::pending(&st.engine).await {
        Ok(requests) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "node_key_id": crate::node_key::this_node_id(&st.engine).await.ok(),
                "requests": requests,
            })),
        )
            .into_response(),
        Err(e) => crate::auth::refusal::refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "owner_requests.directory",
            format!("read what this node needs: {e:#}"),
        ),
    }
}

/// `POST /v1/self/owner-requests/sign` request: the node the owner is signing
/// for, and the requests that node listed.
#[derive(Debug, Deserialize)]
struct SignOwnerRequestsRequest {
    node_key_id: String,
    requests: Vec<crate::owner_requests::OwnerRequest>,
}

/// `POST /v1/self/owner-requests/sign` — on the OWNER's device: sign what a
/// node asked for (`crate::owner_requests::sign`), without sending anything.
/// Gated like sign-owner-binding: it wields the owner's pen.
async fn sign_owner_requests_handler(
    State(st): State<ClaimRemoteState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    use crate::auth::refusal::refuse;
    match require_owner(&st, &headers).await {
        Ok(caller) => {
            if let Some(resp) = crate::auth::gate::require_verb(
                &caller,
                crate::auth::gate::CapabilityVerb::ClaimRemote,
            ) {
                return resp;
            }
        }
        Err(resp) => return resp,
    }
    let req: SignOwnerRequestsRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "owner_requests.bad_request",
                format!("expected {{node_key_id, requests}}: {e}"),
            )
        }
    };
    let user_signer = match crate::compose::resolve_user_signer(
        &st.engine,
        crate::compose::FedIdUse::OwnerSession,
        &crate::active_user_alias(&st.user_seed_dir, &st.user_key_id),
        st.user_seed_dir.clone(),
    )
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "owner_requests.no_identity",
                "no federation ID on this device to sign with",
            )
        }
        Err(e) => {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "owner_requests.signer_unavailable",
                format!("resolve user signer: {e}"),
            )
        }
    };
    match crate::owner_requests::sign(
        &st.engine,
        &user_signer,
        req.node_key_id.trim(),
        &req.requests,
    )
    .await
    {
        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
        Err(e) => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "owner_requests.directory",
            format!("sign: {e:#}"),
        ),
    }
}

/// `POST /v1/self/owner-requests/apply` — on the node: apply what its owner
/// signed on their own device (`crate::owner_requests::apply`). Gated like
/// upgrade-owner; the rows' own signatures are the owner's authority.
async fn apply_owner_requests_handler(
    State(st): State<ClaimRemoteState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = require_owner(&st, &headers).await {
        return resp;
    }
    let bundle: crate::owner_requests::SignedOwnerRequests = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return crate::auth::refusal::refuse(
                StatusCode::BAD_REQUEST,
                "owner_requests.bad_request",
                format!("a body must be what POST /v1/self/owner-requests/sign returned: {e}"),
            )
        }
    };
    match crate::owner_requests::apply(&st.engine, st.policy, &bundle).await {
        Ok(applied) => {
            crate::federation_delivery::resume_if_held("owner requests applied");
            (StatusCode::OK, Json(applied)).into_response()
        }
        Err(refusal) => refusal.into_response(),
    }
}



/// Why a node was not announced.
fn announce_refused(e: &ownership::OwnershipError) -> Response {
    let (code, reason): (StatusCode, &str) = match e {
        ownership::OwnershipError::Validation(_) => (StatusCode::CONFLICT, "federation.announce_refused"),
        ownership::OwnershipError::Held { token, .. } => (StatusCode::CONFLICT, token),
        ownership::OwnershipError::Verify(_) => (StatusCode::CONFLICT, "federation.announce_refused"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "federation.announce_failed"),
    };
    let body = serde_json::json!({ "error": format!("announce (promote owner-binding) failed: {e}"), "reason_id": reason });
    (code, Json(body)).into_response()
}

/// `POST /v1/federation/announce` — **announce yourself to the federation**
/// (CIRISServer#125, owner-gated, loopback-only). The OPT-IN that turns a
/// self-scoped node into a federation participant. Two TIED effects:
///
///   1. **PROMOTE** this node's owner-binding `delegates_to(owner → node)` from
///      `cohort_scope: self` to `federation` ([`ownership::promote_owner_binding_to_federation`])
///      — public responsible-party accountability. The OWNER re-signs the claim at
///      the wider audience: since persist v31 (CIRISPersist#643) `cohort_scope`
///      lives inside the signed typed-column mirror, so re-filing the old
///      signature under a new label would have the owner's signature vouching for
///      an audience they never stated. Requires the owner's signer on this node.
///   2. **ENABLE the Reticulum identity announce** — set the boot-structural
///      `net.announce_ownership` config:* key to `true` (owner-authored CEG write).
///      On the NEXT boot [`crate::compose`] wires the federation signer into the
///      announce so it carries the AV-42 authenticated identity attestation (peers
///      can root `key_id → destination`). Until then the node stays
///      identity-silent on the mesh (transport bring-up is unaffected either way).
///
/// Idempotent (a re-announce no-ops the already-federation promote and re-affirms
/// the config). Owner-session-gated (SYSTEM_ADMIN) — and the promote itself errors
/// if the node is not yet owner-bound (you cannot announce an ownership you do not
/// hold). DEFAULT (no announce) = self-scoped + no identity announce; you only
/// promote if you want a federation role.
async fn announce_self_handler(State(st): State<ClaimRemoteState>, headers: HeaderMap) -> Response {
    // Always owner-session-gated: announcing your node to the federation is an apex
    // act, never reachable first-run/unowned (the promote below also enforces
    // owner-bound). No first-run bypass (unlike claim-remote, which BOOTSTRAPS
    // ownership — this op presupposes it).
    let caller = match require_owner(&st, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // A delegate may announce only if its grant permits the `announce` verb.
    if let Some(resp) =
        crate::auth::gate::require_verb(&caller, crate::auth::gate::CapabilityVerb::Announce)
    {
        return resp;
    }
    // CIRISServer#1059: the announce also keeps `announce: true` in the
    // first-run choices (below), which anonymous mode refuses: said before
    // anything is signed, by the id setup answers for the same pair.
    if crate::setup_options::anonymous_kept() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": crate::setup_options::TEXT_ANON_ANNOUNCED,
                "reason_id": crate::setup_options::REASON_ANON_ANNOUNCED,
                "field": "anonymous",
            })),
        )
            .into_response();
    }

    // (1) Promote the owner-binding self → FEDERATION.
    //
    // The owner's signer is REQUIRED (CIRISPersist#643): `cohort_scope` is inside
    // the signed typed-column mirror, so widening the audience means the owner
    // re-stating the claim at that audience — not this node re-filing their old
    // signature under a new label. See `promote_owner_binding_to_federation`.
    // Already announced ⇒ nothing to sign: answered before any signer is
    // looked for. A device joined by the add-device code holds no person key
    // (503 "no federation ID") or a key it held before the join (409 "not a
    // key of that person"): the device that let it in has signed the public
    // binding for it, and it is kept here until this moment. (Until 0.7.10 it
    // was applied at the join, whatever the owner chose.)
    let owner = ownership::node_owner(&st.engine, &st.node_key_id).await.ok().flatten();
    let already = match &owner {
        Some(owner) => matches!(ownership::owner_binding_is_announced(&st.engine, &st.node_key_id, owner).await, Ok(true)),
        None => false,
    };
    let kept = match &owner {
        Some(owner) if !already => match st.rooms.kept_announcement(&st.node_key_id).await {
            Ok(kept) => kept.filter(|st| ownership::binding_is_by(st, owner)),
            Err(e) => {
                tracing::warn!(error = %e.detail, "announce-self: the kept public binding could not be read");
                None
            }
        },
        _ => None,
    };
    let already = owner.filter(|_| already);
    let promoted = if let Some(owner) = already {
        tracing::info!(responsible_user = %owner, node_key_id = %st.node_key_id,
            "announce-self: the owner binding is already federation-scoped (no signer needed)");
        ownership::PromotedOwnerBinding { responsible_user_key_id: owner, attestation_id: None }
    } else if let Some(kept) = kept {
        match ownership::announce_by_kept_binding(&st.engine, &st.node_key_id, &kept).await {
            Ok(p) => p,
            Err(e) => return announce_refused(&e),
        }
    } else {
    let owner_signer = match crate::compose::resolve_user_signer(
        &st.engine,
        crate::compose::FedIdUse::OwnerSession,
        &crate::active_user_alias(&st.user_seed_dir, &st.user_key_id),
        st.user_seed_dir.clone(),
    )
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                "no federation ID on this node — announcing to the federation means the OWNER \
                 stating their ownership at a federation-wide audience, which requires their \
                 signing key here (POST /v1/self/identity)",
            )
        }
        Err(e) => {
            return err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("resolve owner signer for announce: {e}"),
            )
        }
    };
    match crate::auth::ownership::promote_owner_binding_to_federation(
        &st.engine,
        &owner_signer,
        &st.node_key_id,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return announce_refused(&e),
    }
    };

    // (2) Enable the boot-structural Reticulum identity announce (owner-authored
    // CEG write). Takes effect on the next boot (the announce attestation is built
    // once at transport construction).
    if let Err(e) = crate::graph_config::set_config(
        &st.engine,
        crate::config_reconcile::KEY_ANNOUNCE_OWNERSHIP,
        crate::graph_config::ConfigValue::Bool(true),
        &caller.wa_id,
        crate::graph_config::ConfigScope::default(),
    )
    .await
    {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("announce (enable Reticulum identity announce) failed: {e}"),
        );
    }

    // (2b) The mesh reads whether it is announced from the first-run choices
    // when it starts, and the contact code offers this node only once its
    // mesh started announced (CIRISServer#1059): keep the choice, so the
    // next start is announced.
    let kept = crate::setup_options::keep_announce();
    let mesh_announced_now = crate::mesh_runtime::current().is_some_and(|m| m.announced());
    let next_start_announced = matches!(
        kept,
        crate::setup_options::AnnounceKept::Kept | crate::setup_options::AnnounceKept::Already
    );
    if let crate::setup_options::AnnounceKept::NotKept(why) = &kept {
        tracing::warn!(error = %why, "announce-self: the first-run choice to announce was not kept; the mesh starts unannounced");
    }

    // The person's device occurrence is now due at `federation` too (the mail
    // pass writes it): run a pass now, not at the next idle poll.
    crate::room_mail::poke();
    tracing::info!(
        responsible_user = %promoted.responsible_user_key_id,
        node_key_id = %st.node_key_id,
        promoted_attestation_id = ?promoted.attestation_id,
        "announce-self: owner-binding promoted to FEDERATION + net.announce_ownership=true \
         (Reticulum identity announce takes effect on next boot)"
    );

    // (3) Say what the mesh will now be able to walk. The announce is the whole
    // identity bundle — owner key, node key, owner-binding, and for an agent
    // node the agent key and its stewardship binding — because federation
    // discovery walks exactly those rows. Enumerated and logged row by row so a
    // node that is "announced" but still unresolvable at its peers says which
    // row is short HERE, instead of three stages later as a withheld KeyPackage.
    let bundle = crate::auth::ownership::announce_bundle(
        &st.engine,
        &promoted.responsible_user_key_id,
        &st.node_key_id,
    )
    .await;
    // The owner-binding just became federation-visible: this is the row every
    // peer needs before it can place this node in any audience (the chat
    // ladder's `bound` stage). Cross it now, not at the next tick
    // (CIRISEdge#636, edge v26.1.0).
    //
    // The kick ADMITS THE OWNER ITSELF (`compose::kick_replication`), which is
    // what this path needs: a round publishes a self-plane row only if its
    // attester is in the publish-own set, and the rows here are attested by the
    // OWNER — resolvable only now, since claiming happens after boot. That
    // ordering used to be spelled at each call site, and the fold's post-claim
    // author door did not spell it; a call site cannot tell whether the rows it
    // just wrote are owner-attested, so the kick owns the ordering now and
    // there is nothing to remember here.
    crate::peer::consent_to_be_found(
        &st.engine,
        &st.node_key_id,
        &mut std::collections::BTreeSet::new(),
    )
    .await;
    crate::compose::kick_replication("owner-binding announced");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "owner": promoted.responsible_user_key_id,
            "node_key_id": st.node_key_id,
            "cohort_scope": crate::gone::persist::federation::types::cohort_scope::FEDERATION,
            // None ⇒ the binding was already federation-scoped (idempotent re-announce).
            "promoted_owner_binding_attestation_id": promoted.attestation_id,
            "announce_ownership": true,
            "announce_takes_effect": "next_boot",
            // CIRISServer#1059: whether the running mesh is announced (a
            // contact code offers this node only then), and whether the next
            // start is, as the kept first-run choice now says.
            "mesh_announced": mesh_announced_now,
            "next_start_announced": next_start_announced,
            "announce_choice_kept": matches!(kept, crate::setup_options::AnnounceKept::Kept),
            // The bundle federation discovery walks, row by row, with what a peer
            // can hold: 3 rows for a fabric node, 5 with an agent.
            "bundle": bundle.rows,
            "bundle_expected": bundle.expected,
            "federation_discoverable": bundle.federation_discoverable,
        })),
    )
        .into_response()
}

/// The claim-remote router — merge onto the control API listener. `user_signer`
/// is the responsible USER's signer (NOT the node steward signer); see the module
/// docs for how it is obtained and the keyring/YubiKey gap.
pub fn router(
    engine: Arc<Engine>,
    node_key_id: String,
    user_key_id: String,
    user_seed_dir: std::path::PathBuf,
    local_self_url: String,
    policy: HybridPolicy,
    // THIS node's self-signed key record as JSON (compose's
    // `self_key_record_json`), sent to every claimed target (CIRISServer#678).
    self_key_record_json: Option<String>,
    rooms: crate::rooms::RoomsHost,
) -> Router {
    // 0.6: a node with no split serves no 0.5 record (compose passes "null"
    // on purpose, #938); only a record that is there and does not parse warns.
    let self_key_record = self_key_record_json.filter(|j| j.trim() != "null").and_then(|j| {
        serde_json::from_str::<crate::gone::persist::federation::types::SignedKeyRecord>(&j)
            .map_err(|e| {
                tracing::warn!(
                    error = %e,
                    "claim-remote: this node's self key record does not parse — claims will not \
                     introduce this node to the targets it claims (tracked: CIRISServer#678)"
                )
            })
            .ok()
    });
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_default();
    let state = ClaimRemoteState {
        engine,
        rooms,
        node_key_id,
        user_key_id,
        user_seed_dir,
        local_self_url,
        policy,
        http,
        self_key_record,
    };
    Router::new()
        .route(
            "/v1/setup/claim-remote",
            axum::routing::post(claim_remote_handler),
        )
        .route(
            "/v1/self/upgrade-owner",
            axum::routing::post(upgrade_owner_handler),
        )
        .route(
            "/v1/setup/sign-owner-binding",
            axum::routing::post(sign_owner_binding_handler),
        )
        // What this node needs its owner to sign, the owner's device signing it,
        // and this node applying it (`crate::owner_requests`).
        .route(
            "/v1/self/owner-requests",
            axum::routing::get(owner_requests_handler),
        )
        .route(
            "/v1/self/owner-requests/apply",
            axum::routing::post(apply_owner_requests_handler),
        )
        .route(
            "/v1/self/owner-requests/sign",
            axum::routing::post(sign_owner_requests_handler),
        )
        .route(
            "/v1/federation/announce",
            axum::routing::post(announce_self_handler),
        )
        .with_state(state)
}

/// On a SPLIT home, anchor the agent to the human the claim just bound
/// (CIRISServer#601 items 7–8; CIRISServer#632). The login ceremony runs at
/// boot and at delivery start, and on every real install BOTH happen before the
/// claim — so the actor was never an occurrence of its owner, no grant could
/// name it, and persist's promotion sweep (`load_active_egress_grants`, keyed on
/// the ENGINE's key) lifted none of its traces: the production-shaped ladder
/// read `offerable=0 ship=0` with the pair Rooted (2026-09-24). Logged, never
/// fatal; a boot with the pen retries.
async fn anchor_agent_after_claim(engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>) {
    match crate::node_key::anchor_agent_to_owner(engine).await {
        Ok(Some(pair)) => tracing::info!(
            bilateral_pair_id = %pair,
            "claim: agent anchored to its owner — the human now stands behind the agent's rows"
        ),
        Ok(None) => {
            tracing::info!("claim: no agent to anchor (not a split home, or already anchored)")
        }
        Err(e) => tracing::warn!(
            error = %e,
            "claim: agent login ceremony FAILED (non-fatal) — the actor's rows stay uncovered \
             until a boot with the pen anchors it"
        ),
    }
}

/// The owner accepts every trust root this node accepted, with the pen the
/// claim just used (history: CIRISServer#632 step 2) — the edge peers walk for Rooted
/// (history: CIRISEdge#659). Logged, never fatal: the claim succeeded either way, and a
/// missing acceptance shows up as "not Rooted by any peer", named at boot.
async fn accept_roots_as_owner_with(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    user_signer: &crate::gone::persist::prelude::LocalSigner,
    owner_key_id: &str,
) {
    match crate::mesh_genesis::accept_trust_roots_as_owner(engine, user_signer, owner_key_id).await
    {
        Ok(newly) if !newly.is_empty() => tracing::info!(
            owner = %owner_key_id,
            roots = ?newly,
            "claim: the OWNER accepted this node's trust root(s) — peers sharing a valid root \
             now read this node Rooted (history: CIRISEdge#659)"
        ),
        Ok(_) => tracing::info!(
            owner = %owner_key_id,
            "claim: the owner's root acceptance was already on record (or this node has \
             accepted no root yet — it is written at boot once one is installed)"
        ),
        Err(e) => tracing::warn!(
            owner = %owner_key_id,
            error = %e,
            "claim: the owner's root acceptance FAILED (non-fatal) — this node stays \
             un-Rooted by every peer until it is written (a boot with the pen retries)"
        ),
    }
}

/// Heal the owner's registration record with the pen a claim just used
/// (history: CIRISServer#606). Logged, never fatal: the claim succeeded; a record the
/// door refuses stays as it is and `delivery_status.owner_key_record` says so.
async fn heal_owner_record_with(
    engine: &std::sync::Arc<crate::gone::persist::prelude::Engine>,
    user_signer: &crate::gone::persist::prelude::LocalSigner,
    owner_key_id: &str,
) {
    use crate::auth::ownership::OwnerKeyRecordState as S;
    match crate::auth::ownership::rebind_owner_key_record(engine, user_signer, owner_key_id).await {
        Ok(S::Rebound) => {
            tracing::info!(owner = %owner_key_id, "claim: the owner's registration record was rebound (history: #606)")
        }
        Ok(S::Unbound { refusal }) => {
            tracing::warn!(owner = %owner_key_id, %refusal, "claim: the owner's registration record is UNBOUND and could not be rebound (history: #606)")
        }
        // Every outcome is named: a silent arm here hid a heal that looked up
        // the wrong key on the production canonical (history: CIRISServer#606).
        Ok(S::Bound) => {
            tracing::info!(owner = %owner_key_id, "claim: the owner's registration record already binds its subject (history: #606)")
        }
        Ok(S::Absent) => {
            tracing::warn!(owner = %owner_key_id, "claim: no registration record for the owner on this node — nothing to heal (history: #606)")
        }
        Err(e) => {
            tracing::warn!(owner = %owner_key_id, error = %e, "claim: owner key record heal failed (non-fatal)")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        claim_refusal, rns_seed_from_target, validate_cohort_scope, with_local_flag,
        without_session, ClaimRemoteError, COHORT_SCOPES,
    };

    /// An owner-binding may carry any of the seven cohort scopes (CC 3.2,
    /// CIRISServer#666): `self` to claim, `federation` to announce, and a
    /// group's scope when an unannounced node joins it. The claim door used to
    /// accept three, citing a clause about the key-grant cascade.
    #[test]
    fn every_cohort_scope_is_a_binding_audience() {
        use crate::gone::persist::federation::types::cohort_scope;
        assert_eq!(COHORT_SCOPES, cohort_scope::ALL);
        for s in [
            cohort_scope::SELF,
            cohort_scope::FAMILY,
            cohort_scope::COMMUNITY,
            cohort_scope::AFFILIATIONS,
            cohort_scope::SPECIES,
            cohort_scope::BIOSPHERE,
            cohort_scope::FEDERATION,
        ] {
            assert_eq!(validate_cohort_scope(&format!(" {s} ")).unwrap(), s);
        }
        let refused = validate_cohort_scope("household").unwrap_err().to_string();
        assert!(
            refused.contains("self|family|community|affiliations|species|biosphere|federation"),
            "a refusal names the whole accepted set: {refused}"
        );
    }

    async fn body_of(r: axum::response::Response) -> (u16, serde_json::Value) {
        let status = r.status().as_u16();
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// Every way a claim fails comes back NAMED (CIRISServer#678, client review).
    /// A target's refusal is mapped onto the id a person can act on, by its own
    /// id when it names one and by its status when it is older.
    #[tokio::test]
    async fn every_claim_failure_is_named() {
        let named = |status: u16, body: &str| ClaimRemoteError::TargetRejected {
            status,
            body: body.to_string(),
        };
        let cases: Vec<(ClaimRemoteError, u16, &str)> = vec![
            (ClaimRemoteError::NoTransport, 400, "claim.no_route"),
            (
                ClaimRemoteError::Transport("refused".into()),
                502,
                "claim.target_unreachable",
            ),
            (
                ClaimRemoteError::BadNodeCode("x".into()),
                400,
                "claim.node_code_invalid",
            ),
            (
                ClaimRemoteError::BadCohortScope("x".into()),
                400,
                "claim.cohort_invalid",
            ),
            (
                named(401, r#"{"error":"x","reason_id":"auth.claim.pin_invalid"}"#),
                401,
                "auth.claim.pin_invalid",
            ),
            (
                named(401, "invalid one-time claim PIN"),
                401,
                "auth.claim.pin_invalid",
            ),
            (
                named(401, r#"{"error":"x","reason_id":"auth.claim.not_armed"}"#),
                401,
                "auth.claim.already_claimed",
            ),
            (
                named(409, "root already claimed"),
                409,
                "auth.claim.already_claimed",
            ),
            (
                named(400, r#"{"error":"x","reason_id":"auth.claim.wrong_node"}"#),
                400,
                "auth.claim.wrong_node",
            ),
            (
                named(
                    400,
                    r#"{"error":"x","reason_id":"auth.claim.cohort_missing"}"#,
                ),
                400,
                "claim.target_refused",
            ),
        ];
        for (e, status, id) in cases {
            let label = e.to_string();
            let (got_status, body) = body_of(claim_refusal(&e)).await;
            assert_eq!(got_status, status, "{label}: {body}");
            assert_eq!(body["reason_id"], id, "{label}: {body}");
        }
        let (_, body) = body_of(claim_refusal(&named(
            400,
            r#"{"error":"x","reason_id":"auth.claim.cohort_missing"}"#,
        )))
        .await;
        assert_eq!(body["target_reason_id"], "auth.claim.cohort_missing");
    }

    #[test]
    fn a_relayed_claim_result_carries_no_session() {
        let v = without_session(serde_json::json!({
            "wa_id": "w", "access_token": "t", "token_type": "bearer",
            "expires_in": 1, "user_id": "w", "role": "SYSTEM_ADMIN",
        }));
        assert!(v.get("access_token").is_none() && v.get("token_type").is_none());
        assert_eq!(v["wa_id"], "w");
        assert_eq!(v["role"], "SYSTEM_ADMIN");
    }

    #[test]
    fn rns_seed_derives_host_at_node_port_from_read_api_url() {
        // The read-API URL is HTTP on 4243; the RNS seed keeps the HOST + pins 4242.
        assert_eq!(
            rns_seed_from_target("http://108.61.242.236:4243").as_deref(),
            Some("108.61.242.236:4242")
        );
        assert_eq!(
            rns_seed_from_target("https://108.61.242.236:4243/").as_deref(),
            Some("108.61.242.236:4242")
        );
        // Bare host:port (no scheme) and a trailing path both reduce to host:4242.
        assert_eq!(
            rns_seed_from_target("108.61.242.236:4243").as_deref(),
            Some("108.61.242.236:4242")
        );
        assert_eq!(
            rns_seed_from_target("http://node.example.org:8080/v1/x").as_deref(),
            Some("node.example.org:4242")
        );
        // userinfo is stripped; the host is kept.
        assert_eq!(
            rns_seed_from_target("http://user@1.2.3.4:9000").as_deref(),
            Some("1.2.3.4:4242")
        );
        // IPv6 literal keeps its brackets so the result parses as a SocketAddr.
        assert_eq!(
            rns_seed_from_target("http://[2001:db8::1]:4243").as_deref(),
            Some("[2001:db8::1]:4242")
        );
        // Empty / whitespace ⇒ nothing to record.
        assert_eq!(rns_seed_from_target("   "), None);
    }

    #[test]
    fn with_local_flag_merges_into_object_or_wraps() {
        // Object result: the flag is added in place.
        let merged = with_local_flag(serde_json::json!({ "owner": "u1" }), true);
        assert_eq!(merged["owner"], "u1");
        assert_eq!(merged["local_directory_updated"], true);
        // Non-object result: wrapped under `target`.
        let wrapped = with_local_flag(serde_json::json!("ok"), false);
        assert_eq!(wrapped["target"], "ok");
        assert_eq!(wrapped["local_directory_updated"], false);
    }
}
