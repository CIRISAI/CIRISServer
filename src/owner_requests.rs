//! **What a node needs its owner to sign** — and the round trip that gets it
//! signed when the owner's pen is not on the node.
//!
//! A node claimed remotely (a managed agent; `upgrade-owner` with a staged
//! binding) is owned by a person whose key never touches it. Every owner act
//! the node would perform with the pen in hand is then impossible here, and
//! each used to end in a log line: the owner's root acceptance ("waits for the
//! claim"), the capture grant ("community-trust grant DEFERRED"), the
//! announcement. Nothing reached the owner, so nothing was ever signed, and the
//! node never shipped a trace.
//!
//! The steward's rule: anything a node needs the owner to sign goes to the
//! owner as a request to sign or decide; it is never skipped. This module is
//! that round trip:
//!
//! 1. **[`pending`]** — on the node: what is missing, computed from the node's
//!    own rows every time it is asked. There is no queue to drift from the
//!    truth: a request disappears when the row it asks for is held.
//! 2. **[`sign`]** — on the owner's device: each request is built and signed
//!    with the owner's pen. Only the kinds below, each built by the same
//!    builder the node would have used. It is not a signing oracle: the
//!    owner names the node they are signing for, and a request about any other
//!    node, or for an owner other than this device's self, is refused.
//! 3. **[`apply`]** — back on the node: every row must be signed by the node's
//!    owner (the fedID or a live roster key of it, proven by the bundle's
//!    roster proof) and be about this node; persist's own doors then admit it.
//!
//! The carriage between 2 and 3 is the owner's tool today (the manager client,
//! over each node's HTTP API). Delivering requests to the owner's devices over
//! the mesh is the next step (CIRISPersist#1140); the request and bundle shapes
//! stay the same.
//!
//! What the agent that runs on the node needs of its owner goes the same way
//! ([`crate::agent_requests`]).

use std::sync::Arc;

use crate::auth::ownership::owner_of;
use crate::gone::persist::federation::types::{attestation_type, cohort_scope, Attestation};
use crate::gone::persist::prelude::{Engine, HybridPolicy, LocalSigner};
use serde::{Deserialize, Serialize};

use crate::claim_remote::{roster_proof_for, RosterProof, StagedOwnerBinding};

/// The owner re-signs this node's owner-binding at `federation`, alongside the
/// `self` row (CC 3.2, CC 5.4.6). Without it no peer, the canonical included,
/// can resolve who owns the node, and the capture grant names an owner nobody
/// else can check.
pub const KIND_ANNOUNCE: &str = "announce";
/// The owner's own `delegates_to(owner → root, infra:*)` for a root this node
/// accepts (CIRISServer#632; CIRISEdge#659's Rooted walk reads the owner).
pub const KIND_ROOT_ACCEPTANCE: &str = "root_acceptance";
/// The owner's `consent:community_trust` grant: this node's sealed traces may
/// be captured (CC 3.3.1; CIRISPersist#1096).
pub const KIND_COMMUNITY_TRUST: &str = "community_trust";
/// The owner's acceptance of a pipeline grant the holders have counted
/// (0.7.7, CIRISServer#1051; CC 3.1.2.1: a grant confers nothing until the
/// owner of its key accepts it). Asked of the owner of this node when that
/// person is also the owner of the grant's key. Signed on the owner's device
/// as an edition-2 statement (`grant_acceptance_draft`), kept on the node
/// through persist's voice door, and it reaches every node from there
/// (persist 63.3, CIRISPersist#1357). Until 0.7.6 it was carried by hand.
pub const KIND_GRANT_ACCEPTANCE: &str = "grant_acceptance";
/// The conformance feature word for [`KIND_GRANT_ACCEPTANCE`].
pub const FEATURE_GRANT_ACCEPTANCE: &str = "owner-requests:grant-acceptance";
/// The owner states that the agent that runs on this node is theirs (0.7.11,
/// CIRISAgent#840): an owner binding of the agent's key at `self`, answered by
/// an edition-2 statement ([`crate::agent_requests`]). Without it a managed
/// agent has no owner: what it keeps goes to none of the owner's devices.
pub const KIND_AGENT_BINDING: &str = "agent_binding";
/// The owner states the key this node's agent signs with as a key of their
/// agent, with the content keys of this node's store (0.7.11, CC 3.3.6). For an
/// agent of its own that is what lets it read here what it wrote elsewhere; for
/// a key added to another agent it makes this node a place of that agent.
pub const KIND_AGENT_KEY: &str = "agent_key";
/// The owner's word on the analysis of the traces of the agent that runs on this node
/// (CIRISServer#1174): asked for only after they said it here, where their key is not.
pub const KIND_CAPACITY_ANALYSIS: &str = "capacity_analysis";
/// The conformance feature word for [`KIND_CAPACITY_ANALYSIS`], and for stating it on
/// any device of the owner's that has their key
/// (`/v1/self/consent/capacity-analysis?agent=`).
pub const FEATURE_CAPACITY_ANALYSIS: &str = "owner-requests:capacity-analysis";
/// The conformance feature word for both. A tool that carries a request hands
/// it on as it got it, the members it does not know among them.
pub const FEATURE_AGENT: &str = "owner-requests:agent";

/// One thing the node needs its owner to sign. Its `id` is stable for as long
/// as the need stands, so a client can de-duplicate across reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRequest {
    pub id: String,
    pub kind: String,
    pub node_key_id: String,
    /// `owner_of(node)`: the self that must sign (or a roster key of it).
    pub owner_key_id: String,
    /// The key that acts on the node (the agent on a split home), named in a
    /// capture grant's subjects. For an `agent_key`, the agent whose key it is
    /// to be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key_id: Option<String>,
    /// The root a `root_acceptance` is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_key_id: Option<String>,
    /// The grant a `grant_acceptance` accepts (its row id, hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_row: Option<String>,
    /// The key a `grant_acceptance`'s grant is about (the pipeline key); the
    /// key an `agent_key` states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_key_id: Option<String>,
    /// What the grant confers: its one scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The grant's projects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// What a `capacity_analysis` states for its `scope`: `granted`, or `revoked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<String>,
    /// Where an `agent_key` is placed, and the content keys it states.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key: Option<crate::agent_requests::AgentKey>,
    /// The signed rows the owner's device needs to judge the request, hex: it
    /// has not heard of the agent yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<String>,
    /// One sentence a person reads before signing.
    pub why: String,
}

impl OwnerRequest {
    /// A request of `kind` by the node `node` to its owner; `about` tells it
    /// from another one of its kind.
    pub(crate) fn new(kind: &str, node: &str, about: Option<&str>, owner: &str, why: &str) -> Self {
        Self {
            id: match about {
                Some(a) => format!("{kind}:{node}:{a}"),
                None => format!("{kind}:{node}"),
            },
            kind: kind.to_owned(),
            node_key_id: node.to_owned(),
            owner_key_id: owner.to_owned(),
            agent_key_id: None,
            root_key_id: None,
            grant_row: None,
            subject_key_id: None,
            scope: None,
            projects: Vec::new(),
            consent: None,
            agent_key: None,
            rows: Vec::new(),
            why: why.to_owned(),
        }
    }
}

/// What the owner's device hands back: one row per request it signed, the
/// staged announcement, and what proves the signer is the owner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedOwnerRequests {
    pub node_key_id: String,
    pub signer_key_id: String,
    /// The signer's own key record, so the node can verify the rows before it
    /// has seen the signer anywhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_record: Option<crate::gone::persist::federation::types::SignedKeyRecord>,
    /// The fedID behind a roster-key signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster_proof: Option<RosterProof>,
    /// The `announce` request, signed: a federation-scope owner-binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announce: Option<StagedOwnerBinding>,
    /// Every other request, signed.
    #[serde(default)]
    pub rows: Vec<SignedRequestRow>,
    /// The requests answered by an edition-2 statement (0.7.7: a
    /// `grant_acceptance`; 0.7.11: an `agent_binding`, an `agent_key`; 0.7.14: a
    /// `capacity_analysis`), signed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<SignedRequestStatement>,
    /// Requests this device would not sign, and why.
    #[serde(default)]
    pub refused: Vec<RequestOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRequestRow {
    pub request_id: String,
    pub kind: String,
    pub attestation: Attestation,
}

/// One request answered by an edition-2 statement: the statement, hex.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRequestStatement {
    pub request_id: String,
    pub kind: String,
    pub statement: String,
}

/// What happened to one request, on either side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOutcome {
    pub request_id: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl RequestOutcome {
    fn new(request_id: &str, outcome: &str, detail: impl Into<String>) -> Self {
        Self {
            request_id: request_id.to_owned(),
            outcome: outcome.to_owned(),
            detail: detail.into(),
        }
    }
}

/// Why a whole bundle was refused before any row was looked at.
#[derive(Debug)]
pub enum ApplyRefusal {
    /// The bundle is for another node.
    WrongNode(String),
    /// This node has no owner; claim it first.
    Unowned,
    /// The signer is not this node's owner, nor a roster key of it.
    NotTheOwner(String),
    Directory(String),
}

impl ApplyRefusal {
    #[must_use]
    pub fn into_response(self) -> axum::response::Response {
        use crate::auth::refusal::refuse;
        use axum::http::StatusCode;
        match self {
            Self::WrongNode(m) => refuse(StatusCode::BAD_REQUEST, "owner_requests.wrong_node", m),
            Self::Unowned => refuse(
                StatusCode::CONFLICT,
                "owner_requests.unowned",
                "this device has no owner yet; claim it before applying what its owner signed",
            ),
            Self::NotTheOwner(m) => {
                refuse(StatusCode::FORBIDDEN, "owner_requests.not_the_owner", m)
            }
            Self::Directory(m) => refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "owner_requests.directory",
                m,
            ),
        }
    }
}

/// The roots this node accepts, read the way the owner's acceptance is written
/// ([`crate::mesh_genesis::accept_trust_roots_as_owner`]).
async fn roots_of_this_node(engine: &Engine) -> anyhow::Result<Vec<String>> {
    crate::mesh_genesis::roots_this_node_accepts(engine)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// **What this node needs its owner to sign, now.** Empty on an unowned node
/// (there is nobody to ask; the claim comes first).
///
/// # Errors
/// A directory read failed.
pub async fn pending(engine: &Engine) -> anyhow::Result<Vec<OwnerRequest>> {
    let node = crate::node_key::this_node_id(engine).await?;
    pending_on(engine, &node).await
}

/// [`pending`], on the node `node`.
///
/// # Errors
/// As [`pending`].
pub async fn pending_on(engine: &Engine, node: &str) -> anyhow::Result<Vec<OwnerRequest>> {
    let dir = engine.federation_directory();
    let Some(owner) = owner_of(dir.as_ref(), node)
        .await
        .map_err(|e| anyhow::anyhow!("owner_of({node}): {e:#}"))?
    else {
        return Ok(Vec::new());
    };
    let agent = engine
        .local_derived_key_id()
        .await
        .map_err(|e| anyhow::anyhow!("derive the agent's key id: {e}"))?;
    let request = |kind: &str, about: Option<&str>, why: &str| OwnerRequest::new(kind, node, about, &owner, why);
    let mut out = Vec::new();

    if !crate::auth::ownership::owner_binding_is_announced(engine, node, &owner)
        .await
        .map_err(|e| anyhow::anyhow!("read the owner-binding: {e}"))?
    {
        out.push(request(
            KIND_ANNOUNCE,
            None,
            "Announce this node as yours, so peers and the canonical can see who it acts for. \
             It joins your public roster.",
        ));
    }
    for root in roots_of_this_node(engine).await? {
        if root == owner {
            continue;
        }
        if crate::mesh_genesis::owner_accepts_root(engine, &owner, &root)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
        {
            continue;
        }
        let mut r = request(
            KIND_ROOT_ACCEPTANCE,
            Some(&root),
            "Accept the trust root this node accepts, so peers sharing it read this node as \
             Rooted.",
        );
        r.root_key_id = Some(root);
        out.push(r);
    }
    if crate::gone::persist::federation::community_trust_consent::community_trust_consent_for(
        dir.as_ref(),
        node,
    )
    .await
    .map_err(|e| anyhow::anyhow!("community_trust_consent_for({node}): {e}"))?
    .is_none()
    {
        let mut r = request(
            KIND_COMMUNITY_TRUST,
            None,
            "Let this node's sealed reasoning traces be captured for the community-trust plane.",
        );
        r.agent_key_id = Some(agent);
        out.push(r);
    }
    for g in grants_awaiting_acceptance(engine, &owner).await? {
        let mut r = request(
            KIND_GRANT_ACCEPTANCE,
            Some(&g.grant_row),
            "Accept the accord holders' grant to a pipeline key you own, so the builds it signs \
             for its project count. Nothing is granted until you accept.",
        );
        r.grant_row = Some(g.grant_row);
        r.subject_key_id = Some(g.pipeline);
        r.scope = Some(g.scope);
        r.projects = g.projects;
        out.push(r);
    }
    match crate::agent_requests::asked(engine, node, &owner).await {
        Ok(asked) => out.extend(asked),
        // What it is judged by is still on its way: the next read asks again.
        Err(crate::agent_places::Refusal::Waiting(why)) => {
            tracing::info!(why = %why, "owner requests: what the agent that runs here needs can't be said yet");
        }
        Err(e) => anyhow::bail!("the agent that runs here: {e}"),
    }
    match crate::agent_requests::consent_asked(engine, node, &owner).await {
        Ok(asked) => out.extend(asked),
        Err(e) => tracing::info!(why = %e, "owner requests: the consent to analysis can't be asked for yet"),
    }
    Ok(out)
}

/// A pipeline grant whose count is met and that waits for its key's owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwaitingAcceptance {
    /// The grant's row id, hex.
    pub grant_row: String,
    /// The key it confers on.
    pub pipeline: String,
    /// Its one scope.
    pub scope: String,
    /// Its projects.
    pub projects: Vec<String>,
}

/// **The pipeline grants held here that wait only for `owner`'s
/// acceptance** (0.7.7, CIRISServer#1051): every row of the grant family the
/// kernel reads as a root grant, counted, whose refusal is the missing
/// acceptance (`root_grant_not_accepted`), and whose key's one live owner is
/// `owner`. A grant short of its holders' voices is not listed here: it waits
/// on the holders, not the owner. Read from the rows on every call.
///
/// # Errors
/// The root reader or the grant family cannot be read.
pub async fn grants_awaiting_acceptance(engine: &Engine, owner: &str) -> anyhow::Result<Vec<AwaitingAcceptance>> {
    use ciris_persist::ask::accord_root::{grant_confers, GrantRefusal};
    let dir = engine.federation_directory();
    let reader = engine
        .node_root_reader()
        .await
        .map_err(|e| anyhow::anyhow!("the node's root reader: {e}"))?;
    let ids = ciris_persist::ask::rows::rows_by_family(dir.as_ref(), ciris_persist::present::root::GRANT_FAMILY)
        .await
        .map_err(|e| anyhow::anyhow!("the grant rows: {e}"))?;
    let mut out = Vec::new();
    for id in ids {
        // An acceptance shares the family and is no grant: passed over.
        let Ok(g) = ciris_persist::ask::root::grant_in_force(dir.as_ref(), reader.as_ref(), &id).await else {
            continue;
        };
        if !matches!(
            grant_confers(dir.as_ref(), reader.as_ref(), &id, &g.duty, None).await,
            Err(GrantRefusal::NotAccepted(_))
        ) {
            continue;
        }
        let key_owner = ciris_persist::ask::accord_root::owner_of(dir.as_ref(), &g.to, ciris_persist::ask::seats::Reader::Everyone)
            .await
            .ok()
            .and_then(|r| r.owner);
        if key_owner.as_deref() != Some(owner) {
            continue;
        }
        out.push(AwaitingAcceptance { grant_row: id.hex(), pipeline: g.to, scope: g.duty, projects: g.projects });
    }
    Ok(out)
}

/// The self `signer` speaks for on this device: its fedID when it is a roster
/// key, else itself.
async fn self_of(engine: &Engine, signer_key_id: &str) -> String {
    crate::gone::persist::federation::self_roster::self_of_at(
        engine.federation_directory().as_ref(),
        signer_key_id,
        chrono::Utc::now(),
    )
    .await
    .unwrap_or_else(|_| signer_key_id.to_owned())
}

/// **Sign what a node asked for, on the owner's device.** `node_key_id` is the
/// node the OWNER says they are signing for; a request about any other node,
/// for another owner, or of an unknown kind, is refused and nothing is signed
/// for it.
///
/// # Errors
/// Never for a single request (each outcome is reported); only when the
/// device cannot read its own directory.
pub async fn sign(
    engine: &Engine,
    signer: &LocalSigner,
    node_key_id: &str,
    requests: &[OwnerRequest],
) -> anyhow::Result<SignedOwnerRequests> {
    let signer_key_id = signer.key_id().to_owned();
    let me = self_of(engine, &signer_key_id).await;
    // The pen's edition-2 identity reference (its composite key's): the name
    // an edition-2 owner reading gives the owner (0.7.7).
    let pen_ref = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .ok()
        .map(|k| ciris_persist::ceremony::identity_ref_of(&k));
    let mut out = SignedOwnerRequests {
        node_key_id: node_key_id.to_owned(),
        signer_key_id: signer_key_id.clone(),
        signer_key_record: engine
            .federation_directory()
            .lookup_public_key(&signer_key_id)
            .await
            .ok()
            .flatten()
            .map(|record| crate::gone::persist::federation::types::SignedKeyRecord { record }),
        roster_proof: roster_proof_for(engine, &signer_key_id).await,
        announce: None,
        rows: Vec::new(),
        statements: Vec::new(),
        refused: Vec::new(),
    };
    for r in requests {
        if r.node_key_id != node_key_id {
            out.refused.push(RequestOutcome::new(
                &r.id,
                "wrong_node",
                format!("asks about {}, not {node_key_id}", r.node_key_id),
            ));
            continue;
        }
        if r.owner_key_id != me && r.owner_key_id != signer_key_id && pen_ref.as_deref() != Some(r.owner_key_id.as_str()) {
            out.refused.push(RequestOutcome::new(
                &r.id,
                "not_this_owner",
                format!(
                    "the node is owned by {}, and this device signs for {me}",
                    r.owner_key_id
                ),
            ));
            continue;
        }
        match r.kind.as_str() {
            KIND_ANNOUNCE => match crate::claim_remote::stage_owner_binding(
                engine,
                signer,
                node_key_id,
                cohort_scope::FEDERATION,
            )
            .await
            {
                Ok(staged) => out.announce = Some(staged),
                Err(e) => {
                    out.refused
                        .push(RequestOutcome::new(&r.id, "sign_failed", e.to_string()))
                }
            },
            // The acceptance a node holds is an edition-2 `trust:accepts` edge,
            // written where the owner's pen opens
            // (`mesh_genesis::accept_trust_roots_as_owner`); this bundle's row
            // shape is 0.5's and no 0.6 door takes it.
            KIND_ROOT_ACCEPTANCE => out.refused.push(RequestOutcome::new(
                &r.id,
                "sign_failed",
                "a root acceptance can't be signed from a request yet; the owner accepts it on a \
                 node that holds their key",
            )),
            KIND_COMMUNITY_TRUST => {
                match community_trust_row(
                    signer,
                    node_key_id,
                    &r.owner_key_id,
                    r.agent_key_id.as_deref(),
                )
                .await
                {
                    Ok(row) => out.rows.push(SignedRequestRow {
                        request_id: r.id.clone(),
                        kind: r.kind.clone(),
                        attestation: row,
                    }),
                    Err(e) => out.refused.push(RequestOutcome::new(
                        &r.id,
                        "sign_failed",
                        format!("{e:#}"),
                    )),
                }
            }
            KIND_GRANT_ACCEPTANCE => match grant_acceptance_statement(engine, signer, r).await {
                Ok(statement) => out.statements.push(SignedRequestStatement {
                    request_id: r.id.clone(),
                    kind: r.kind.clone(),
                    statement: hex::encode(statement),
                }),
                Err(e) => out.refused.push(RequestOutcome::new(&r.id, "sign_failed", format!("{e:#}"))),
            },
            KIND_AGENT_BINDING | KIND_AGENT_KEY | KIND_CAPACITY_ANALYSIS => match crate::agent_requests::sign(engine, signer, r).await {
                Ok(statement) => out.statements.push(SignedRequestStatement {
                    request_id: r.id.clone(),
                    kind: r.kind.clone(),
                    statement: hex::encode(statement),
                }),
                Err(e) => out.refused.push(RequestOutcome::new(&r.id, "sign_failed", e.to_string())),
            },
            other => out.refused.push(RequestOutcome::new(
                &r.id,
                "unknown_kind",
                format!("this device does not sign {other:?} requests"),
            )),
        }
    }
    Ok(out)
}

/// The owner's acceptance of the grant `r` names, drafted on THIS device by
/// persist's own producer (`Engine::grant_acceptance_draft`: it cites the
/// one live owner binding of the grant's key and refuses a signer who is not
/// that owner) and signed with the owner's pen. The device must hold the
/// grant; grants are placed at federation, so it does once it has synced.
async fn grant_acceptance_statement(engine: &Engine, signer: &LocalSigner, r: &OwnerRequest) -> anyhow::Result<Vec<u8>> {
    let grant_row = r
        .grant_row
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("the request names no grant"))?;
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer)
        .await
        .map_err(|e| anyhow::anyhow!("this device's owner key: {e}"))?;
    let (iss, kid) = (ciris_persist::ceremony::identity_ref_of(&key), ciris_persist::ceremony::kid_of(&key));
    let d = engine
        .grant_acceptance_draft(&iss, &hex::encode(kid), grant_row)
        .await
        .map_err(|e| anyhow::anyhow!("the acceptance draft: {e}"))?;
    let sig = signer
        .sign_composite(&d.sig_structure)
        .await
        .map_err(|e| anyhow::anyhow!("sign: {e}"))?;
    Ok(d.assemble(sig))
}

/// The capture grant, in [`crate::federation_delivery::author_community_trust`]'s
/// shape: about the node, its subjects the node, its owner and the agent that
/// acts on it, at federation.
async fn community_trust_row(
    signer: &LocalSigner,
    node: &str,
    owner: &str,
    agent: Option<&str>,
) -> anyhow::Result<Attestation> {
    crate::federation_delivery::community_trust_grant(signer, signer.key_id(), node, owner, agent)
        .await
}

/// The dimension of an owner's acceptance of a grant
/// (`ciris_persist::ask::produce::grant_acceptance`).
const ACCEPTANCE_DIMENSION: &str = "membership:acceptance:v1";

/// One edition-2 statement of the bundle. A `grant_acceptance` is one whose
/// `iss` is this node's owner, admitted through persist's voice door, which
/// verifies the signature under the owner's key and checks the acceptance
/// against the grant and the key's owner binding. What the owner stated of the
/// agent that runs here is taken by [`crate::agent_requests::take`].
async fn apply_statement(engine: &Engine, owner: &str, st: &SignedRequestStatement) -> RequestOutcome {
    if ![KIND_GRANT_ACCEPTANCE, KIND_AGENT_BINDING, KIND_AGENT_KEY, KIND_CAPACITY_ANALYSIS].contains(&st.kind.as_str()) {
        return RequestOutcome::new(&st.request_id, "refused", format!("{} is answered by no statement", st.kind));
    }
    let Ok(bytes) = hex::decode(st.statement.trim()) else {
        return RequestOutcome::new(&st.request_id, "refused", "the statement is not hex");
    };
    if st.kind == KIND_CAPACITY_ANALYSIS {
        return match crate::traces::share::take_consent(engine, owner, &bytes).await {
            Ok(row) => RequestOutcome::new(&st.request_id, "applied", row),
            Err(e) => RequestOutcome::new(&st.request_id, "refused", format!("{}: {}", e.kind, e.detail)),
        };
    }
    if st.kind != KIND_GRANT_ACCEPTANCE {
        return match crate::agent_requests::take(engine, owner, &st.kind, &bytes).await {
            Ok(row) => {
                crate::mesh_runtime::wake_store().await;
                crate::agent_state::poke();
                RequestOutcome::new(&st.request_id, "applied", row)
            }
            Err(e) => RequestOutcome::new(&st.request_id, "refused", e.to_string()),
        };
    }
    let row = match ciris_persist::ask::rows::decode_statement(&bytes) {
        Ok(r) => r,
        Err(e) => return RequestOutcome::new(&st.request_id, "refused", format!("the statement does not read: {e}")),
    };
    let dimension = row.payload.get_text("dimension").and_then(ciris_verify_core::cde::Value::as_text);
    if row.iss != owner || dimension != Some(ACCEPTANCE_DIMENSION) {
        return RequestOutcome::new(
            &st.request_id,
            "refused",
            format!("not an acceptance signed by this node's owner {owner} (signed by {}, {dimension:?})", row.iss),
        );
    }
    match engine.submit_voice(&bytes).await {
        Ok(o) => {
            // Held here, the acceptance is offered to every peer (persist
            // 63.3: an acceptance reaches everyone, CIRISPersist#1357).
            crate::mesh_runtime::wake_store().await;
            RequestOutcome::new(&st.request_id, "applied", format!("{} {o:?}", row.row_id.hex()))
        },
        Err(e) => RequestOutcome::new(&st.request_id, "refused", format!("{e:?}")),
    }
}

/// What [`apply`] did with each row.
#[derive(Debug, Clone, Serialize)]
pub struct Applied {
    pub node_key_id: String,
    pub owner_key_id: String,
    pub outcomes: Vec<RequestOutcome>,
}

/// **Apply what the owner signed, on the node.** The bundle must be for this
/// node and signed by its owner (directly, or by a roster key the bundle's
/// proof ties to the owner); each row must be the kind it claims and about
/// this node. Persist's own doors admit each row.
///
/// # Errors
/// The whole bundle is refused ([`ApplyRefusal`]); a single row that fails is
/// reported in its outcome instead.
pub async fn apply(
    engine: &Arc<Engine>,
    policy: HybridPolicy,
    bundle: &SignedOwnerRequests,
) -> Result<Applied, ApplyRefusal> {
    let node = crate::node_key::this_node_id(engine)
        .await
        .map_err(|e| ApplyRefusal::Directory(format!("{e:#}")))?;
    apply_on(engine, &node, policy, bundle).await
}

/// [`apply`], on the node `node`.
///
/// # Errors
/// As [`apply`].
pub async fn apply_on(
    engine: &Arc<Engine>,
    node: &str,
    policy: HybridPolicy,
    bundle: &SignedOwnerRequests,
) -> Result<Applied, ApplyRefusal> {
    if bundle.node_key_id != node {
        return Err(ApplyRefusal::WrongNode(format!(
            "signed for {}, and this node is {node}",
            bundle.node_key_id
        )));
    }
    let dir = engine.federation_directory();
    let owner = owner_of(dir.as_ref(), node)
        .await
        .map_err(|e| ApplyRefusal::Directory(format!("owner_of({node}): {e:#}")))?
        .ok_or(ApplyRefusal::Unowned)?;
    let signer = bundle.signer_key_id.as_str();

    // The bundle's 0.5 key record and roster proof are read by no 0.6 door; the
    // signer counts as the owner by what this node already holds. A bundle of
    // edition-2 statements only is not judged by its signer's name: each
    // statement must be signed by the owner's own key, which persist's door
    // verifies (`apply_statement`).
    let statements_only = bundle.announce.is_none() && bundle.rows.is_empty() && !bundle.statements.is_empty();
    if !statements_only && signer != owner && !crate::auth::verify::signer_acts_for(engine, signer, &owner).await {
        return Err(ApplyRefusal::NotTheOwner(format!(
            "signed by {signer}, which is neither this node's owner {owner} nor a live roster \
             key of it"
        )));
    }

    let mut outcomes = Vec::new();
    if let Some(staged) = &bundle.announce {
        let id = format!("{KIND_ANNOUNCE}:{node}");
        let binding = &staged.owner_binding;
        let outcome = if binding.attesting_key_id != signer {
            RequestOutcome::new(&id, "refused", "the binding is signed by another key")
        } else if staged.cohort_scope != cohort_scope::FEDERATION {
            RequestOutcome::new(
                &id,
                "refused",
                "an announcement is a federation-scope binding",
            )
        } else {
            // The scope just checked to be `federation`, as the owner signed it.
            match crate::auth::ownership::apply_signed_owner_binding(
                engine,
                node,
                &staged.cohort_scope,
                policy,
                binding,
            )
            .await
            {
                Ok(a) => RequestOutcome::new(&id, "applied", a.attestation_id),
                Err(e) => RequestOutcome::new(&id, "refused", e.to_string()),
            }
        };
        outcomes.push(outcome);
    }
    for row in &bundle.rows {
        let a = &row.attestation;
        let shaped = a.attesting_key_id == signer
            && match row.kind.as_str() {
                KIND_COMMUNITY_TRUST => {
                    a.attested_key_id == node
                        && a.attestation_type == attestation_type::SCORES
                        && a.attestation_envelope
                            .get(crate::gone::persist::federation::envelope::paths::DIMENSION)
                            .and_then(serde_json::Value::as_str)
                            == Some(
                                crate::gone::persist::federation::community_trust_consent::COMMUNITY_TRUST_DIMENSION,
                            )
                }
                KIND_ROOT_ACCEPTANCE => {
                    a.attestation_type == attestation_type::DELEGATES_TO
                        && a.attestation_envelope
                            .get(crate::gone::persist::federation::envelope::paths::DIMENSION)
                            .and_then(serde_json::Value::as_str)
                            == Some(crate::gone::persist::federation::trust_root::TRUST_ACCEPTS_DIMENSION)
                }
                _ => false,
            };
        if !shaped {
            outcomes.push(RequestOutcome::new(
                &row.request_id,
                "refused",
                format!("not a {} row about this node signed by {signer}", row.kind),
            ));
            continue;
        }
        outcomes.push(match crate::attest::put(engine, a.clone()).await {
            Ok(id) => RequestOutcome::new(&row.request_id, "applied", id),
            Err(e) => RequestOutcome::new(&row.request_id, "refused", format!("{e:#}")),
        });
    }
    for st in &bundle.statements {
        outcomes.push(apply_statement(engine, &owner, st).await);
    }
    if outcomes.iter().any(|o| o.outcome == "applied") {
        crate::compose::kick_replication("owner-signed requests applied");
    }
    tracing::info!(
        node_key_id = %node,
        owner = %owner,
        signer,
        applied = outcomes.iter().filter(|o| o.outcome == "applied").count(),
        refused = outcomes.iter().filter(|o| o.outcome != "applied").count(),
        "owner requests: what the owner signed on their own device was applied here"
    );
    Ok(Applied {
        node_key_id: node.to_owned(),
        owner_key_id: owner,
        outcomes,
    })
}
