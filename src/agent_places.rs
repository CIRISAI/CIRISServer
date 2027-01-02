//! **The places an agent runs in** (0.7.11; CC 3.3.6, CIRISAgent#840).
//!
//! An agent has one key for each home it runs in. The first is its identity;
//! its owner adds each further one, and that key then signs as the agent
//! (`ciris_persist::ask::agent_keys`). What the agent keeps is placed at
//! `self`, so it travels between its owner's nodes as the owner's own things
//! do ([`crate::agent_state`]).
//!
//! Three things have to stand for a home, all of them the owner's words:
//!
//! 1. the node's owner owns the key its agent signs with (an owner binding at
//!    `self`, [`crate::auth::ownership::ensure_agent_owned`]). A further place's
//!    key needs one too: its traces are signed as itself, and the consent and
//!    the scores that belong to them are read for the key
//!    ([`crate::traces::share`]);
//! 2. the content keys of the home's store are stated for its key, so that
//!    what the agent wrote elsewhere can be sealed to it;
//! 3. a further place is stated at every cohort the agent itself is bound at.
//!
//! [`owed`] reads from the rows alone which of them are missing, and
//! [`settle`] states them with the owner's key or, on a device added later,
//! that device's. Where neither is on the home (a managed agent's), the owner
//! signs them on their own device ([`crate::agent_requests`]). It never makes
//! the home a place of another agent: that is [`join`], which only the owner
//! asks for, as [`end`] is.
//!
//! Two unlinked homes of one owner run two agents, as before (occurrences are
//! independent by default, `node_key::register_actor_occurrence`).
//!
//! The functions take the engine that signs as the agent and the node's key.
//! They do not read the process's wire identity, so two nodes in one process
//! each know their own.

use std::collections::BTreeSet;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ciris_persist::ask::agent_keys::{self, NewAgentKey};
use ciris_persist::ask::audience::AudienceError;
use ciris_persist::ask::occurrence_plan::{OwedScope, PlanError};
use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::ask::seats::AskError;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use serde::{Deserialize, Serialize};

use crate::auth::gate::CapabilityVerb;
use crate::auth::ownership::{self, OwnershipError};
use crate::auth::refusal::{refuse, refuse_with};
use crate::contacts_chat::{require_owner, require_verb, ChatState};
use crate::gone::persist::prelude::{Engine, LocalSigner};

/// The conformance feature word: an agent's places are listed, added and ended
/// (`/v1/self/agents`).
pub const FEATURE: &str = "agent:places";

/// Why nothing, or not all, was stated.
#[derive(Debug)]
pub enum Refusal {
    /// This home runs no agent of its own key.
    NoAgentHere,
    /// The agent is not one the pen's person owns, as this node reads it.
    NotYours(String),
    /// This home is a place of another agent already.
    PlaceOfAnother(String),
    /// The agent that runs here runs in other places too.
    HasPlaces,
    /// The agent named is itself a place of this one.
    ItselfAPlace(String),
    /// An agent's first key is its identity: it does not end alone.
    FirstPlace,
    /// The key is no place of the agent's.
    NotAPlace,
    /// Rows the answer needs are not held here yet. Nothing was written.
    Waiting(String),
    /// Written and held, and this node does not count it. Written again it
    /// would be one more row that does not count.
    NotCounted(String),
    /// A read, a signature or the door.
    Failed(String),
}

impl Refusal {
    /// The answer to a client: its code, its stable id and its English.
    #[must_use]
    pub fn said(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::NoAgentHere => (
                StatusCode::CONFLICT,
                "agent_places.no_agent_here",
                "No AI assistant runs on this device.",
            ),
            Self::NotYours(_) => (
                StatusCode::FORBIDDEN,
                "agent_places.not_yours",
                "That AI assistant isn't one of yours, or this device hasn't heard of it yet.",
            ),
            Self::PlaceOfAnother(_) => (
                StatusCode::CONFLICT,
                "agent_places.place_of_another",
                "The assistant on this device is already part of another one of yours. Take this device out of that one first.",
            ),
            Self::HasPlaces => (
                StatusCode::CONFLICT,
                "agent_places.has_places",
                "The assistant on this device also runs on other devices. Take those devices out first.",
            ),
            Self::ItselfAPlace(_) => (
                StatusCode::CONFLICT,
                "agent_places.itself_a_place",
                "That is a device your assistant runs on, not an assistant of its own. Choose the assistant.",
            ),
            Self::FirstPlace => (
                StatusCode::CONFLICT,
                "agent_places.first_place",
                "This assistant began on that device, and its identity is there, so that device can't be taken out.",
            ),
            Self::NotAPlace => (
                StatusCode::NOT_FOUND,
                "agent_places.not_a_place",
                "That assistant doesn't run there.",
            ),
            Self::Waiting(_) => (
                StatusCode::CONFLICT,
                "agent_places.waiting",
                "This device hasn't received everything about that assistant yet. Try again in a moment.",
            ),
            Self::NotCounted(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_places.not_counted",
                "This was signed, but this device doesn't count it yet. Try again later. If it stays this way, this device's log says why.",
            ),
            Self::Failed(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_places.failed",
                "This device couldn't do that right now. Try again. If it keeps failing, this device's log says why.",
            ),
        }
    }

    /// Whether a row was written that does not count: trying again soon would
    /// write another.
    #[must_use]
    pub fn wrote(&self) -> bool {
        matches!(self, Self::NotCounted(_))
    }

    fn detail(&self) -> &str {
        match self {
            Self::NotYours(s)
            | Self::PlaceOfAnother(s)
            | Self::ItselfAPlace(s)
            | Self::Waiting(s)
            | Self::NotCounted(s)
            | Self::Failed(s) => s,
            Self::NoAgentHere | Self::HasPlaces | Self::FirstPlace | Self::NotAPlace => "",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (_, id, _) = self.said();
        match self.detail() {
            "" => f.write_str(id),
            why => write!(f, "{id}: {why}"),
        }
    }
}

impl std::error::Error for Refusal {}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (code, id, said) = self.said();
        crate::auth::refusal::refuse_detail(code, id, said, self.detail())
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> Refusal {
    Refusal::Failed(format!("{what}: {e}"))
}

/// Who owns a key could not be read: the rows it needs may still be on their
/// way.
fn no_owner_read(what: &str, e: impl std::fmt::Display) -> Refusal {
    let why = format!("{what}: {e}");
    if ownership::is_wait(&why) {
        Refusal::Waiting(why)
    } else {
        Refusal::Failed(why)
    }
}

fn lacking(rows: &[RowId]) -> Refusal {
    let named: Vec<String> = rows.iter().take(4).map(RowId::hex).collect();
    Refusal::Waiting(format!("{} rows are not here, among them {}", rows.len(), named.join(", ")))
}

impl From<AskError> for Refusal {
    fn from(e: AskError) -> Self {
        match &e {
            AskError::Waiting { lacks, not_presentable } => {
                let mut rows = lacks.clone();
                rows.extend(not_presentable.iter().map(|(r, _)| *r));
                lacking(&rows)
            }
            _ => failed("read", e),
        }
    }
}

impl From<PlanError> for Refusal {
    fn from(e: PlanError) -> Self {
        match e {
            PlanError::Read(e) => match *e {
                AudienceError::Waiting { lacks } => lacking(&lacks),
                AudienceError::Seats(e) => Self::from(*e),
                e => failed("read", e),
            },
            e => failed("draft", e),
        }
    }
}

impl From<OwnershipError> for Refusal {
    fn from(e: OwnershipError) -> Self {
        match &e {
            OwnershipError::Held { .. } => Self::NotCounted(e.to_string()),
            OwnershipError::Validation(why) => Self::NotYours(why.clone()),
            _ => failed("own the agent", e),
        }
    }
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// The owner's key and who it signs as: the person, whichever of their keys it
/// is.
pub(crate) struct Owner<'a> {
    signer: &'a LocalSigner,
    pub(crate) pen: Pen,
}

impl<'a> Owner<'a> {
    pub(crate) async fn of(engine: &Engine, signer: &'a LocalSigner) -> Result<Self, Refusal> {
        let dir = engine.federation_directory();
        let (kid, iss) = ciris_persist::federation::edition2::produce::signer_pen(dir.as_ref(), signer, false)
            .await
            .map_err(|e| failed("who the owner's key signs as", e))?;
        Ok(Self { signer, pen: Pen { kid, iss } })
    }

    pub(crate) async fn sign(&self, draft: &Draft) -> Result<Vec<u8>, Refusal> {
        let sig = self.signer.sign_composite(&draft.sig_structure).await.map_err(|e| failed("sign", e))?;
        Ok(draft.assemble(sig))
    }

    /// Sign `draft` and put it through the door.
    async fn state(&self, engine: &Engine, draft: &Draft) -> Result<Vec<u8>, Refusal> {
        let statement = self.sign(draft).await?;
        engine.put_edition2_statement(&statement, None).await.map_err(|e| failed("the door", e))?;
        Ok(statement)
    }

    async fn owns(&self, engine: &Engine, agent: &str) -> Result<(), Refusal> {
        owns(engine, &self.pen.iss, agent).await
    }
}

/// That `agent` is an agent and `person` owns it, as this node reads it.
pub(crate) async fn owns(engine: &Engine, person: &str, agent: &str) -> Result<(), Refusal> {
    let dir = engine.federation_directory();
    let agents = ownership::is_agent_key(dir.as_ref(), agent).await.map_err(|e| failed("the agent's key", e))?;
    let owner = ownership::owner_of(dir.as_ref(), agent).await.map_err(|e| no_owner_read("the agent's owner", e))?;
    if agents && owner.as_deref() == Some(person) {
        Ok(())
    } else {
        Err(Refusal::NotYours(agent.to_owned()))
    }
}

// ---------------------------------------------------------------- what stands

/// The agent of a home, by the rows held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Here {
    /// The key the home's agent signs with.
    pub key: String,
    /// The agent it signs as: the key itself, or the agent its owner added it
    /// to.
    pub agent: String,
    /// The agent's owner.
    pub owner: Option<String>,
}

/// **The agent whose engine this is.** `None` where the engine signs with no
/// agent's key: a node that runs none, or one whose key is both.
///
/// # Errors
/// [`Refusal::Waiting`] where the rows held do not say yet; a read.
pub async fn here(engine: &Engine) -> Result<Option<Here>, Refusal> {
    let key = engine.local_derived_key_id().await.map_err(|e| failed("the engine's key", e))?;
    let dir = engine.federation_directory();
    if !ownership::is_agent_key(dir.as_ref(), &key).await.map_err(|e| failed("the engine's key", e))? {
        return Ok(None);
    }
    let agent = agent_keys::agent_of_key(dir.as_ref(), &key, now_ms())
        .await?
        .map_or_else(|| key.clone(), |(agent, _)| agent);
    let owner = ownership::owner_of(dir.as_ref(), &agent).await.map_err(|e| no_owner_read("the agent's owner", e))?;
    Ok(Some(Here { key, agent, owner }))
}

/// One thing the owner has yet to state for a home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owed {
    /// That the key its agent signs with is theirs.
    Binding,
    /// The home's key at this cohort, with the content keys of its store.
    Key(OwedScope),
}

/// **What the owner has yet to state** for `here`, on the node `node`. Nothing
/// on a node nobody owns, and nothing the owner has taken back since they own
/// the node.
///
/// # Errors
/// As [`here`].
pub async fn owed(engine: &Engine, node: &str, here: &Here) -> Result<Vec<Owed>, Refusal> {
    let dir = engine.federation_directory();
    let dir = dir.as_ref();
    let mut owed = Vec::new();
    let bound = ownership::owner_of(dir, &here.key).await.map_err(|e| no_owner_read("the key's owner", e))?;
    if bound.is_none() {
        let person = ownership::node_owner(engine, node).await.map_err(|e| no_owner_read("the node's owner", e))?;
        // A place of somebody else's agent is not for this node's owner to claim.
        let theirs = here.key == here.agent || here.owner == person;
        if let Some(person) = person.filter(|_| theirs) {
            let taken_back = crate::owner_binding_ends::taken_back(dir, &person, &here.key, node)
                .await
                .map_err(Refusal::Failed)?;
            if !taken_back {
                owed.push(Owed::Binding);
            }
        }
    }
    if here.owner.is_none() {
        return Ok(owed);
    }
    let now = now_ms();
    let mut at = BTreeSet::new();
    let stated = agent_keys::content_keys_of_agent(dir, &here.agent, now).await?;
    let stated = stated.keys.into_iter().find(|k| k.key == here.key).map(StoreKeys::from);
    if stated != own_content_keys(engine).await? {
        at.insert(OwedScope::SelfScope);
    }
    if here.key != here.agent {
        let placed = agent_keys::keys_of_agent(dir, &here.agent, now)
            .await?
            .into_iter()
            .find(|k| k.key == here.key)
            .map(|k| k.placed_at)
            .unwrap_or_default();
        let scopes = agent_keys::scopes_owed(dir, &here.agent).await?;
        at.extend(scopes.into_iter().filter(|s| s.binding_scope().is_some() && !placed.contains(s)));
    }
    owed.extend(at.into_iter().map(Owed::Key));
    Ok(owed)
}

/// The content keys of a home's store, base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreKeys {
    /// X25519.
    pub x25519: String,
    /// ML-KEM-768.
    pub ml_kem_768: String,
}

impl From<agent_keys::ContentKey> for StoreKeys {
    fn from(k: agent_keys::ContentKey) -> Self {
        Self { x25519: k.x25519, ml_kem_768: k.ml_kem_768 }
    }
}

/// The content keys of this home's store.
pub(crate) async fn own_content_keys(engine: &Engine) -> Result<Option<StoreKeys>, Refusal> {
    let kem = crate::backend::content_kem_pubkeys(engine).await.map_err(Refusal::Failed)?;
    Ok(kem.map(|k| StoreKeys { x25519: k.x25519_base64, ml_kem_768: k.ml_kem_768_base64 }))
}

// ------------------------------------------------------------------- stating

/// What the owner states of a home's key.
pub(crate) struct KeyAt<'a> {
    /// The key its agent signs with.
    pub key: &'a str,
    /// The agent it is a key of. The key itself: its content keys alone are
    /// stated.
    pub agent: &'a str,
    /// The cohort the row is placed at.
    pub at: &'a OwedScope,
    /// The content keys of the home's store.
    pub kem: Option<&'a StoreKeys>,
}

/// The draft of the owner's row, for `pen` to sign, over the rows `engine`
/// holds.
pub(crate) async fn key_draft(engine: &Engine, pen: &Pen, new: &KeyAt<'_>) -> Result<Draft, Refusal> {
    let bytes = |s: &str| B64.decode(s).map_err(|e| failed("the store's content keys", e));
    let kem = match new.kem {
        Some(k) => Some((bytes(&k.x25519)?, bytes(&k.ml_kem_768)?)),
        None => None,
    };
    let row = NewAgentKey {
        agent: new.agent,
        key: new.key,
        at: new.at,
        asserted_at_ms: now_ms(),
        valid_until_ms: None,
        encryption_pubkeys: kem.as_ref().map(|(x, m)| (x.as_slice(), m.as_slice())),
    };
    Ok(agent_keys::add(engine.federation_directory().as_ref(), pen, &row).await?)
}

/// **This home takes the owner's `statement` of its key**: the key states the
/// same, which shows that whoever runs this home has it, and the row is read
/// back.
pub(crate) async fn take_key(engine: &Engine, statement: &[u8], new: &KeyAt<'_>) -> Result<String, Refusal> {
    let dir = engine.federation_directory();
    let (key, agent) = (new.key, new.agent.to_owned());
    engine.put_edition2_statement(statement, None).await.map_err(|e| failed("the door", e))?;
    let kid = ciris_verify_core::edition2::identity_ref_thumbprint(key)
        .ok_or_else(|| Refusal::Failed(format!("{key} is no key's reference")))?;
    let own = further_voice(statement, &Pen { kid, iss: key.to_owned() }).map_err(|e| failed("draft the key's word", e))?;
    let own = engine.sign_draft(&own).await.map_err(|e| failed("sign the key's word", e))?;
    engine.put_edition2_statement(&own, None).await.map_err(|e| failed("the door", e))?;
    let row = RowId::of_statement(statement).map(|r| r.hex()).unwrap_or_default();
    let stated = agent_keys::content_keys_of_agent(dir.as_ref(), &agent, now_ms()).await?;
    let reads = stated.keys.into_iter().any(|k| k.key == key && new.kem == Some(&StoreKeys::from(k)));
    let counts = if key == agent {
        reads
    } else {
        let keys = agent_keys::keys_of_agent(dir.as_ref(), &agent, now_ms()).await?;
        keys.iter().any(|k| k.key == key && k.live && k.placed_at.contains(new.at))
    };
    if !counts {
        return Err(Refusal::NotCounted(format!("row {row} states the key {key} of the agent {agent} at {:?}", new.at)));
    }
    tracing::info!(agent = %agent, key = %key, at = ?new.at, row = %row, reads,
        "the owner stated this home's key as a key of their agent");
    Ok(row)
}

/// The owner states this home's key as a key of `agent` at `at`, and the home
/// takes it.
async fn state_key(engine: &Engine, by: &Owner<'_>, key: &str, agent: &str, at: &OwedScope) -> Result<String, Refusal> {
    let kem = own_content_keys(engine).await?;
    let new = KeyAt { key, agent, at, kem: kem.as_ref() };
    let statement = by.sign(&key_draft(engine, &by.pen, &new).await?).await?;
    take_key(engine, &statement, &new).await
}

/// One home states at a time.
pub(crate) static STATING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// **State what the owner of `node` has yet to state for the agent that runs
/// here** ([`owed`]), signed with `signer`, a key of theirs. The rows written:
/// none where nothing is owed.
///
/// # Errors
/// [`Refusal::NotYours`] for a pen that is not the owner's; as [`Refusal`]
/// otherwise. After [`Refusal::wrote`] the caller does not try again soon.
pub async fn settle(engine: &Engine, node: &str, signer: &LocalSigner) -> Result<Vec<String>, Refusal> {
    let _one = STATING.lock().await;
    let by = Owner::of(engine, signer).await?;
    let mut rows = Vec::new();
    // Twice: the content keys can be stated once the agent has its owner.
    for _ in 0..2 {
        let Some(at) = here(engine).await? else { break };
        let owed = owed(engine, node, &at).await?;
        if owed.is_empty() {
            break;
        }
        for one in owed {
            match one {
                Owed::Binding => rows.extend(ownership::bind_agent(engine, node, signer).await?),
                Owed::Key(scope) => {
                    by.owns(engine, &at.agent).await?;
                    rows.push(state_key(engine, &by, &at.key, &at.agent, &scope).await?);
                }
            }
        }
    }
    if !rows.is_empty() {
        crate::mesh_runtime::wake_store().await;
    }
    Ok(rows)
}

/// **Where this home's key has to be stated to be a place of `agent`**, another
/// agent of `person`'s: with the key, every cohort that agent is bound at. None
/// where it is a place of it already.
///
/// # Errors
/// [`Refusal`]: what stands in the way.
pub(crate) async fn to_join(engine: &Engine, person: &str, agent: &str) -> Result<(String, Vec<OwedScope>), Refusal> {
    let at = here(engine).await?.ok_or(Refusal::NoAgentHere)?;
    if at.agent == agent {
        return Ok((at.key, Vec::new()));
    }
    if at.agent != at.key {
        return Err(Refusal::PlaceOfAnother(at.agent));
    }
    let dir = engine.federation_directory();
    let agent = agent.to_owned();
    if let Some((of, _)) = agent_keys::agent_of_key(dir.as_ref(), &agent, now_ms()).await? {
        return Err(Refusal::ItselfAPlace(of));
    }
    owns(engine, person, &agent).await?;
    if agent_keys::keys_of_agent(dir.as_ref(), &at.key, now_ms()).await?.iter().any(|k| k.live) {
        return Err(Refusal::HasPlaces);
    }
    let scopes = agent_keys::scopes_owed(dir.as_ref(), &agent).await?;
    Ok((at.key, scopes.into_iter().filter(|s| s.binding_scope().is_some()).collect()))
}

/// **Make this home a place of `agent`**, another agent of the same owner: from
/// then on its key signs as that agent, and what the two keep is one. What this
/// home's agent kept as itself gives way to what the agent says
/// (`ciris_persist::Engine::agent_graph_sync`). Nothing to do where it is one
/// already.
///
/// # Errors
/// [`Refusal`].
pub async fn join(engine: &Engine, signer: &LocalSigner, agent: &str) -> Result<Vec<String>, Refusal> {
    let _one = STATING.lock().await;
    let by = Owner::of(engine, signer).await?;
    let (key, scopes) = to_join(engine, &by.pen.iss, agent).await?;
    let mut rows = Vec::new();
    for scope in &scopes {
        rows.push(state_key(engine, &by, &key, agent, scope).await?);
    }
    if !rows.is_empty() {
        crate::mesh_runtime::wake_store().await;
    }
    Ok(rows)
}

/// **End a place of `agent`**, from any node of its owner. What the key wrote
/// as the agent until now stands where `keep` says so. Without it nothing the
/// key signed counts any more: for a device that is lost, or was in somebody
/// else's hands. The home that has the key runs an agent of its own again.
///
/// # Errors
/// [`Refusal`].
pub async fn end(engine: &Engine, signer: &LocalSigner, agent: &str, key: &str, keep: bool) -> Result<Vec<String>, Refusal> {
    let _one = STATING.lock().await;
    if key == agent {
        return Err(Refusal::FirstPlace);
    }
    let by = Owner::of(engine, signer).await?;
    by.owns(engine, agent).await?;
    let dir = engine.federation_directory();
    let place = |keys: Vec<agent_keys::AgentKey>| keys.into_iter().find(|k| k.key == key);
    let agent_id = agent.to_owned();
    match place(agent_keys::keys_of_agent(dir.as_ref(), &agent_id, now_ms()).await?) {
        None => return Err(Refusal::NotAPlace),
        Some(k) if !k.live => return Ok(Vec::new()),
        Some(_) => {}
    }
    let trusted: Option<&[RowId]> = if keep { None } else { Some(&[]) };
    let mut rows = Vec::new();
    for draft in agent_keys::end(dir.as_ref(), &by.pen, agent, key, trusted, now_ms()).await? {
        let statement = by.state(engine, &draft).await?;
        rows.extend(RowId::of_statement(&statement).map(|r| r.hex()));
    }
    crate::mesh_runtime::wake_store().await;
    if place(agent_keys::keys_of_agent(dir.as_ref(), &agent_id, now_ms()).await?).is_some_and(|k| k.live) {
        return Err(Refusal::NotCounted(format!("rows {rows:?} end the key {key} of the agent {agent}")));
    }
    tracing::info!(agent = %agent, key = %key, keep, rows = ?rows, owner = %by.pen.iss, "the owner ended a place of their agent");
    Ok(rows)
}

/// The signed rows that end `key` as a place of `agent`, holding good what it
/// wrote there. Nothing is stored: a reset keeps them with its own ends
/// ([`crate::owner_binding_ends::sign_agent_ends`]).
pub(crate) async fn signed_ends(
    engine: &Engine,
    signer: &LocalSigner,
    agent: &str,
    key: &str,
) -> Result<Vec<Vec<u8>>, Refusal> {
    let by = Owner::of(engine, signer).await?;
    let dir = engine.federation_directory();
    let mut out = Vec::new();
    for draft in agent_keys::end(dir.as_ref(), &by.pen, agent, key, None, now_ms()).await? {
        out.push(by.sign(&draft).await?);
    }
    Ok(out)
}

// ------------------------------------------------------------------- reading

/// A place an agent runs in, as `GET /v1/self/agents` names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Place {
    /// The key the agent signs with there.
    pub key: String,
    /// Where it began: the key is the agent's identity.
    pub first: bool,
    /// Whether it is the home that answers.
    pub here: bool,
    /// Whether what the key signs as the agent counts.
    pub live: bool,
    /// Whether what the agent writes elsewhere can be read there.
    pub reads: bool,
    /// When the owner added it, POSIX ms. Absent for the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_at_ms: Option<u64>,
}

/// An agent of the owner's, with every place it runs in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Agent {
    /// Its identity: its first key.
    pub agent: String,
    /// Whether it is the one that runs on the node that answers.
    pub here: bool,
    /// Its places, the first one first.
    pub places: Vec<Place>,
}

/// **The agents `person` owns, by the rows held here**, and where each runs. A
/// key that is a place of one of them is not listed as an agent of its own.
///
/// # Errors
/// As [`here`].
pub async fn agents_of(engine: &Engine, person: &str) -> Result<Vec<Agent>, Refusal> {
    let dir = engine.federation_directory();
    let dir = dir.as_ref();
    let now = now_ms();
    let own = here(engine).await?;
    let own_key = own.as_ref().map(|h| h.key.as_str());
    let mut out = Vec::new();
    for agent in ownership::agents_owned_by(dir, person).await.map_err(|e| no_owner_read("the owner's agents", e))? {
        if agent_keys::agent_of_key(dir, &agent, now).await?.is_some() {
            continue;
        }
        let reads = agent_keys::content_keys_of_agent(dir, &agent, now).await?;
        let reads = |key: &str| reads.keys.iter().any(|k| k.key == key);
        let mut places = vec![Place {
            key: agent.clone(),
            first: true,
            here: own_key == Some(agent.as_str()),
            live: true,
            reads: reads(&agent),
            added_at_ms: None,
        }];
        for k in agent_keys::keys_of_agent(dir, &agent, now).await? {
            places.push(Place {
                first: false,
                here: own_key == Some(k.key.as_str()),
                live: k.live,
                reads: k.live && reads(&k.key),
                added_at_ms: Some(k.added_at_ms),
                key: k.key,
            });
        }
        out.push(Agent { here: own.as_ref().is_some_and(|h| h.agent == agent), agent, places });
    }
    Ok(out)
}

// -------------------------------------------------------------------- routes

async fn list(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = require_verb(&owner, CapabilityVerb::ReadNodeState, "agent_places.delegate_may_not_read") {
        return r;
    }
    match agents_of(&st.engine, &owner.key_id).await {
        Ok(agents) => Json(serde_json::json!({ "agents": agents })).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The owner in person. Which keys speak for an agent is never a delegate's to
/// say.
async fn in_person(st: &ChatState, headers: &HeaderMap) -> Result<crate::contacts_chat::Owner, Response> {
    let owner = require_owner(st, headers).await?;
    match require_verb(&owner, CapabilityVerb::Delegate, "agent_places.delegate_may_not") {
        Some(r) => Err(r),
        None => Ok(owner),
    }
}

/// Where the owner's key does not open on this home (a managed agent's), the
/// answer names what to sign on the device that has it
/// ([`crate::owner_requests`]).
async fn join_route(State(st): State<ChatState>, headers: HeaderMap, Path(agent): Path<String>) -> Response {
    let owner = match in_person(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let joined = match crate::communities::chat_pen_of(&st, &headers, &owner).await {
        Ok(pen) => join(&st.engine, pen.signer(), &agent).await,
        Err(no_pen) => match crate::agent_requests::to_join(&st.engine, &owner.key_id, &agent).await {
            Ok(requests) if requests.is_empty() => Ok(Vec::new()),
            Ok(requests) => {
                tracing::info!(agent = %agent, no_pen = %no_pen.status(), "the owner's key does not open here: they sign on another device");
                return refuse_with(
                    StatusCode::CONFLICT,
                    "agent_places.sign_elsewhere",
                    "Your key isn't on this device. Approve this on a device that has it.",
                    serde_json::json!({ "agent": agent, "requests": requests }),
                );
            }
            Err(e) => Err(e),
        },
    };
    match joined {
        Ok(rows) => {
            crate::agent_state::poke();
            Json(serde_json::json!({ "agent": agent, "rows": rows })).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// `keep` has no default: whether a lost device's words stand is the owner's to
/// say each time.
#[derive(Deserialize)]
struct EndRequest {
    keep: bool,
}

async fn end_route(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((agent, key)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    let owner = match in_person(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let pen = match crate::communities::chat_pen_of(&st, &headers, &owner).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(EndRequest { keep }) = serde_json::from_slice(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "agent_places.keep_required",
            "Say whether what your assistant did on that device stands: {\"keep\": true} or {\"keep\": false}.",
        );
    };
    match end(&st.engine, pen.signer(), &agent, &key, keep).await {
        Ok(rows) => {
            crate::agent_state::poke();
            Json(serde_json::json!({ "agent": agent, "key": key, "rows": rows })).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// The routes, merged into the chat router (they share its state).
pub(crate) fn routes() -> Router<ChatState> {
    use axum::routing::{get, post};
    Router::new()
        .route("/v1/self/agents", get(list))
        .route("/v1/self/agents/{agent_key_id}/places", post(join_route))
        .route("/v1/self/agents/{agent_key_id}/places/{key_id}/end", post(end_route))
}
