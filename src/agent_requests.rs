//! **An agent on a home where its owner's key is not** (0.7.11;
//! CIRISAgent#840).
//!
//! A managed agent is claimed from its owner's own device, and their key never
//! comes to it. What [`crate::agent_places`] has the owner state is then asked
//! of them as a request ([`crate::owner_requests`]):
//!
//! 1. on the home, [`asked`] names what is owed, and [`to_join`] what makes the
//!    home a place of another agent of theirs;
//! 2. on the owner's device, [`sign`] drafts each row with the producers the
//!    home would have used, from the rows that device holds, and signs it;
//! 3. back on the home, [`take`] puts it, adds the agent's own word, and reads
//!    it back.
//!
//! The owner's device has not heard of a new agent: its record is at the home
//! alone until its owner is stated. So a request carries the signed rows its
//! draft is judged by ([`rows_of`]), and the device takes them through the same
//! door as rows from a peer. It takes only rows that say whose a key is.
//!
//! A new home needs two rounds. The content keys of its store can be stated
//! once the agent has its owner.

use std::collections::{BTreeSet, VecDeque};

use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::ask::produce::Pen;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use serde::{Deserialize, Serialize};

use crate::agent_places::{self as places, KeyAt, Owed, Refusal, StoreKeys};
use crate::auth::ownership::{self, OWNERSHIP_FAMILY};
use crate::gone::persist::prelude::{Engine, LocalSigner};
use crate::owner_requests::{OwnerRequest, KIND_AGENT_BINDING, KIND_AGENT_KEY, KIND_CAPACITY_ANALYSIS};
use crate::traces::share;

/// The families that say whose a key is: all a request may carry.
const KEY_FAMILIES: [&str; 4] =
    ["key:record", "identity:occurrence", "identity:occurrence_revocation", OWNERSHIP_FAMILY];

/// The words of [`OwnerRequest::consent`].
const ALLOW: &str = "granted";
const TAKE_BACK: &str = "revoked";

/// The most signed rows one request carries.
const MOST_ROWS: usize = 128;

/// What an `agent_key` request has stated, beside the agent and the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentKey {
    /// The cohort the row is placed at: a `cohort_scope` word.
    pub cohort_scope: String,
    /// The group of that cohort, where it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// The content keys of the home's store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_keys: Option<StoreKeys>,
}

impl AgentKey {
    /// `None` for a scope no such row is placed at.
    fn at(scope: &OwedScope, content_keys: Option<StoreKeys>) -> Option<Self> {
        let (word, group) = match scope {
            OwedScope::SelfScope => ("self", None),
            OwedScope::Federation => ("federation", None),
            OwedScope::Family(g) => ("family", Some(g)),
            OwedScope::Community(g) => ("community", Some(g)),
            OwedScope::Affiliations(g) => ("affiliations", Some(g)),
            OwedScope::Species => ("species", None),
            OwedScope::Biosphere => ("biosphere", None),
            OwedScope::Addressed(_) => return None,
        };
        Some(Self { cohort_scope: word.to_owned(), group_id: group.cloned(), content_keys })
    }

    fn scope(&self) -> Option<OwedScope> {
        OwedScope::from_members(Some(&self.cohort_scope), self.group_id.as_deref(), None)
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> Refusal {
    Refusal::Failed(format!("{what}: {e}"))
}

// ------------------------------------------------------------------ the home

/// **What this home needs its owner to sign for the agent that runs here**, by
/// the rows held. Nothing for an agent somebody else owns.
///
/// # Errors
/// [`Refusal::Waiting`] where rows it needs are still to come; a read.
pub(crate) async fn asked(engine: &Engine, node: &str, owner: &str) -> Result<Vec<OwnerRequest>, Refusal> {
    let Some(at) = places::here(engine).await? else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for one in places::owed(engine, node, &at).await? {
        match one {
            Owed::Binding => {
                let mut r = OwnerRequest::new(
                    KIND_AGENT_BINDING,
                    node,
                    Some(&at.key),
                    owner,
                    "Say that the AI assistant that runs on this node is yours. Until you do, what it \
                     remembers stays on this node alone.",
                );
                r.agent_key_id = Some(at.key.clone());
                r.rows = records_of(engine, &[&at.key]).await?;
                out.push(r);
            }
            Owed::Key(scope) if at.owner.as_deref() == Some(owner) => {
                out.push(key_request(engine, node, owner, &at.key, &at.agent, &scope).await?);
            }
            Owed::Key(_) => {}
        }
    }
    Ok(out)
}

/// **What the owner said here of the traces of the agent that runs here**, and has
/// still to sign on a device that has their key (CIRISServer#1174). Nothing that
/// nobody said: whether traces are analysed is the owner's own decision.
///
/// # Errors
/// [`Refusal::Waiting`] until the agent has its owner; a read.
pub(crate) async fn consent_asked(engine: &Engine, node: &str, owner: &str) -> Result<Option<OwnerRequest>, Refusal> {
    let Some((agent, grant)) = share::asked_of_owner(engine, node).await.map_err(no_consent)? else {
        return Ok(None);
    };
    let kid = ciris_verify_core::edition2::identity_ref_thumbprint(owner)
        .ok_or_else(|| Refusal::Failed(format!("{owner} is no key's reference")))?;
    let pen = Pen { kid, iss: owner.to_owned() };
    let draft = share::consent_draft(engine, &pen, &agent, grant).await.map_err(no_consent)?;
    let word = if grant { ALLOW } else { TAKE_BACK };
    let mut r = OwnerRequest::new(
        KIND_CAPACITY_ANALYSIS,
        node,
        Some(&format!("{agent}:{word}")),
        owner,
        if grant {
            "Let the records of how your AI assistant on this node decides be analysed. From then on \
             a filtered copy of each new record goes to other nodes of the CIRIS network. You can \
             take this back at any time; copies sent by then stay there."
        } else {
            "No longer let the records of how your AI assistant on this node decides be analysed. \
             New records stay on this node."
        },
    );
    r.agent_key_id = Some(agent.clone());
    r.scope = Some(share::ANALYZE_SCOPE.to_owned());
    r.consent = Some(word.to_owned());
    r.rows = rows_of(engine, &draft).await?;
    r.rows.extend(records_of(engine, &[&agent]).await?);
    r.rows.sort_unstable();
    r.rows.dedup();
    Ok(Some(r))
}

fn no_consent(e: crate::traces::seal::SealError) -> Refusal {
    match e.kind.as_str() {
        // Whose the agent is comes first, and is asked of its own.
        "consent_signer_not_owner" => Refusal::Waiting(e.detail),
        _ => Refusal::Failed(format!("the consent: {} ({})", e.detail, e.kind)),
    }
}

/// **What makes this home a place of `agent`**, another agent of `owner`'s,
/// signed on the device that has their key. Nothing where it is one already.
///
/// # Errors
/// As [`places::join`].
pub(crate) async fn to_join(engine: &Engine, owner: &str, agent: &str) -> Result<Vec<OwnerRequest>, Refusal> {
    let node = crate::node_key::this_node_id(engine).await.map_err(|e| failed("this node's key", e))?;
    let (key, scopes) = places::to_join(engine, owner, agent).await?;
    let mut out = Vec::new();
    for scope in &scopes {
        out.push(key_request(engine, &node, owner, &key, agent, scope).await?);
    }
    Ok(out)
}

/// The request that `owner` state `key`, this home's, as a key of `agent` at
/// `at`.
async fn key_request(
    engine: &Engine,
    node: &str,
    owner: &str,
    key: &str,
    agent: &str,
    at: &OwedScope,
) -> Result<OwnerRequest, Refusal> {
    let kem = places::own_content_keys(engine).await?;
    let kid = ciris_verify_core::edition2::identity_ref_thumbprint(owner)
        .ok_or_else(|| Refusal::Failed(format!("{owner} is no key's reference")))?;
    let pen = Pen { kid, iss: owner.to_owned() };
    let draft = places::key_draft(engine, &pen, &KeyAt { key, agent, at, kem: kem.as_ref() }).await?;
    let stated = AgentKey::at(at, kem).ok_or_else(|| Refusal::Failed(format!("no row is placed at {at:?}")))?;
    let about = format!("{agent}:{key}:{}", stated.group_id.as_deref().unwrap_or(&stated.cohort_scope));
    let why = if key == agent {
        "Let your AI assistant's memory be locked with this node's keys too, so that it can read \
         here what it writes on your other devices."
    } else {
        "Make this node one of the places your AI assistant runs in. From then on it is one \
         assistant with one memory here and there."
    };
    let mut r = OwnerRequest::new(KIND_AGENT_KEY, node, Some(&about), owner, why);
    r.agent_key_id = Some(agent.to_owned());
    r.subject_key_id = Some(key.to_owned());
    r.agent_key = Some(stated);
    r.rows = rows_of(engine, &draft).await?;
    r.rows.extend(records_of(engine, &[agent, key]).await?);
    r.rows.sort_unstable();
    r.rows.dedup();
    Ok(r)
}

/// The signed rows `draft` names, and what those name: what it is judged by on
/// a device that holds none of them. Hex.
async fn rows_of(engine: &Engine, draft: &Draft) -> Result<Vec<String>, Refusal> {
    let dir = engine.federation_directory();
    // A draft reads as a statement; it has no signature yet.
    let named = decode_statement(&draft.assemble(Vec::new())).map_err(|e| failed("the draft", e))?;
    let mut next: VecDeque<RowId> = named.names.iter().map(|n| n.row).collect();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    while let Some(id) = next.pop_front() {
        if !seen.insert(id) {
            continue;
        }
        for statement in dir.edition2_voices(&id).await.map_err(|e| failed("a row the draft names", e))? {
            let row = decode_statement(&statement).map_err(|e| failed("a row the draft names", e))?;
            next.extend(row.names.iter().map(|n| n.row));
            out.push(hex::encode(statement));
        }
        if out.len() > MOST_ROWS {
            return Err(Refusal::Failed(format!("the draft stands on more than {MOST_ROWS} rows")));
        }
    }
    Ok(out)
}

/// The key records held about each of `keys`: a key's record ends, and a later
/// one says until when it goes on. Hex.
async fn records_of(engine: &Engine, keys: &[&str]) -> Result<Vec<String>, Refusal> {
    let dir = engine.federation_directory();
    let mut out = Vec::new();
    for key in keys {
        let records = dir
            .edition2_statements_about(&family_id("key:record"), key)
            .await
            .map_err(|e| failed("a key's records", e))?;
        out.extend(records.iter().map(hex::encode));
    }
    Ok(out)
}

/// **This home takes what its owner signed**, and its agent's key says the same.
/// `kind` is the request it answers.
///
/// # Errors
/// [`Refusal::NotYours`] for a row that `owner` did not sign, or that is not
/// about this home's agent; [`Refusal::NotCounted`] for one that was kept and
/// does not count.
pub(crate) async fn take(engine: &Engine, owner: &str, kind: &str, statement: &[u8]) -> Result<String, Refusal> {
    let _one = places::STATING.lock().await;
    let key = engine.local_derived_key_id().await.map_err(|e| failed("the engine's key", e))?;
    let row = decode_statement(statement).map_err(|e| failed("the statement", e))?;
    let family = if kind == KIND_AGENT_BINDING { OWNERSHIP_FAMILY } else { "identity:occurrence" };
    if row.iss != owner || row.sub != key || row.family != family_id(family) {
        return Err(Refusal::NotYours(format!(
            "a row of {} by {} about {}, and this home's agent signs with {key} for {owner}",
            row.family, row.iss, row.sub
        )));
    }
    if kind == KIND_AGENT_BINDING {
        return Ok(ownership::take_agent_binding(engine, &key, statement).await?);
    }
    let text = |member: &str| row.payload.get_text(member).and_then(Value::as_text);
    let at = OwedScope::from_members(
        text("cohort_scope"),
        text("family_id").or_else(|| text("community_id")),
        text("for_key_id"),
    );
    let (Some(at), Some(agent)) = (at, text("identity_key_id")) else {
        return Err(Refusal::Failed("the statement names no agent, or no cohort".to_owned()));
    };
    // The store may have been made anew since it asked.
    let kem = places::own_content_keys(engine).await?;
    places::take_key(engine, statement, &KeyAt { key: &key, agent, at: &at, kem: kem.as_ref() }).await
}

// --------------------------------------------------------- the owner's device

/// **Sign what an agent's home asked for**, on the owner's device: the row is
/// drafted here, from the rows held here and the ones the request carries.
///
/// The key that is stated as the owner's has to be an agent's by its own record.
/// A binding also makes a NODE one of the owner's, which gets all that is placed
/// at `self`: no home may ask for that in the name of its agent.
///
/// # Errors
/// [`Refusal`]; nothing is signed then.
pub(crate) async fn sign(engine: &Engine, signer: &LocalSigner, r: &OwnerRequest) -> Result<Vec<u8>, Refusal> {
    let none = |what: &str| Refusal::Failed(format!("the request names no {what}"));
    let agent = r.agent_key_id.as_deref().ok_or_else(|| none("agent"))?;
    let by = places::Owner::of(engine, signer).await?;
    hold(engine, &r.rows, &by.pen.iss).await?;
    if r.kind == KIND_CAPACITY_ANALYSIS {
        let grant = match (r.consent.as_deref(), r.scope.as_deref()) {
            (Some(ALLOW), Some(share::ANALYZE_SCOPE)) => true,
            (Some(TAKE_BACK), Some(share::ANALYZE_SCOPE)) => false,
            _ => return Err(none("consent this device knows")),
        };
        places::owns(engine, &by.pen.iss, agent).await?;
        return by.sign(&share::consent_draft(engine, &by.pen, agent, grant).await.map_err(no_consent)?).await;
    }
    if r.kind == KIND_AGENT_BINDING {
        let dir = engine.federation_directory();
        if !ownership::is_agent_key(dir.as_ref(), agent).await.map_err(|e| failed("the agent's key", e))? {
            return Err(Refusal::NotYours(format!("no key record held here says {agent} is an agent's")));
        }
        return Ok(ownership::agent_binding_statement(engine, signer, (by.pen.kid, &by.pen.iss), agent).await?);
    }
    let key = r.subject_key_id.as_deref().ok_or_else(|| none("key"))?;
    let stated = r.agent_key.as_ref().ok_or_else(|| none("cohort"))?;
    let at = stated.scope().ok_or_else(|| none("cohort"))?;
    let new = KeyAt { key, agent, at: &at, kem: stated.content_keys.as_ref() };
    by.sign(&places::key_draft(engine, &by.pen, &new).await?).await
}

/// Put the signed rows a request carries through the door: those that say whose a key
/// is, and what `me` said of an agent before. All of them are read before the first is
/// put.
async fn hold(engine: &Engine, rows: &[String], me: &str) -> Result<(), Refusal> {
    if rows.len() > 2 * MOST_ROWS {
        return Err(Refusal::Failed(format!("the request carries {} rows", rows.len())));
    }
    let families: Vec<String> = KEY_FAMILIES.iter().map(|f| family_id(f)).collect();
    // What the owner said before of the same: the next word names it, and a device that
    // is not in touch with the node may not have it.
    let consents = share::consent_families();
    let mut signed = Vec::with_capacity(rows.len());
    for row in rows {
        let statement = hex::decode(row.trim()).map_err(|e| failed("a row the request carries", e))?;
        let read = decode_statement(&statement).map_err(|e| failed("a row the request carries", e))?;
        let mine = read.iss == me && consents.contains(&read.family);
        if !mine && !families.contains(&read.family) {
            return Err(Refusal::Failed(format!("the request carries a row of {}", read.family)));
        }
        signed.push(statement);
    }
    for statement in signed {
        engine
            .put_edition2_statement(&statement, None)
            .await
            .map_err(|e| failed("a row the request carries", e))?;
    }
    Ok(())
}
