//! **A reset ends the owner's binding of this node** (CIRISServer#1092).
//!
//! The owner's ruling (2026-12-22): Reset takes the person back through
//! first-time setup on this device with the node key kept, so after a reset
//! the device stays UNCLAIMED until somebody claims it in that setup. Wipe
//! clears everything, the keys included.
//!
//! Until 0.7.7 a reset cleared the store and kept the node key, and the
//! owner's binding of that key is a signed row other nodes hold: within a
//! minute it came back over the mesh and the node read as owned again with
//! nobody claiming (the agent's runs: unclaimed at 19:42:07, owned again at
//! 19:43:03). Ignoring the binding here would not do: after a reset someone
//! else may claim the device, and the old owner's other devices would still
//! count it as theirs and could send it that person's own rows.
//!
//! So Start over (`reset-account`) and Erase everything (`wipe-signing-key`),
//! made with the owner's session, sign the END of every live owner binding of
//! this node by that owner, before anything is removed, and node key stays
//! live and unowned, so a later claim makes a new binding that stands.
//!
//! **Each end has the audience of the binding it ends** (round 5). Only a
//! public binding is ended by persist's `revoke_owner_binding`: that row is a
//! revocation of the node's KEY, and it goes wherever the key's record is held,
//! whatever its placement says. A binding at `self` was ended by it too until
//! 0.7.10, and so told every node on the hub whose device an unannounced one
//! had been, at the moment its person erased it. It is WITHDRAWN now
//! (`claim_withdraw`, signed as the owner), which stays with the person's own
//! devices. So is one addressed to one contact (`for_key_id`, as
//! `RoomsHost::end_contact` withdraws a contact's binding): from persist
//! 63.3.1 the withdrawal carries the binding's `for_key_id`, so the contact
//! learns it and nobody else does. An end placed wider than its binding
//! reached nodes that never held the binding, and they could no longer read
//! this node's key at all (persist's key lane waits on every row a
//! `key:revocation` names).
//!
//! **The ends keep their bindings** (round 5). Persist's key lane of a node
//! (`ask::route_read::key_state_of`) gathers every `key:revocation` about the
//! key AND every row those name, and waits while one is missing. An end put
//! alone in the cleared store named a binding nobody had: the node could not
//! read its own route, its mesh did not start, and the binding could never
//! arrive over it (seen in all three reset runs of the harness). So [`Ends`]
//! keeps the signed statements of each binding it ends and of the rows that
//! binding names, and the start puts them, the owner's key record first, then
//! the bindings and their past, then the ends: the end concludes at the first
//! start with nobody else there.
//!
//! **One instant.** Every row one reset signs states the same `asserted_at`
//! ([`Ends::at_ms`]). `RoomsHost::contact_ends` relies on it: a withdrawal of
//! an addressed binding on node N that states the instant of another end by
//! the person of N itself ([`instant_of_node_end`]: a `key:revocation` about N,
//! or the withdrawal of a binding of N that is addressed to nobody) is a
//! reset's, not a contact removed. A device on 0.7.7 to 0.7.10 knows only the
//! first of the two.
//!
//! The signed rows are put in the store at once, and kept in [`FILE`] in the
//! home. At the next start they are put in the (cleared) store before
//! anything reads who owns the node, and again until they conclude; an entry
//! is dropped then.
//!
//! **Neither act removes the file.** After Erase everything the node key the
//! ends are about is gone, so this node can never sign them again: the file
//! is how they still leave it (the next start, on the new key, puts them in
//! its store and the mesh carries them). What it holds is public signed rows,
//! the rows the person's own nodes and the bindings' audiences hold anyway:
//! each end, each binding it ends with the rows that binding names, and the
//! owner's own `key:record`. No secret, and nothing of the person's data. An
//! entry about a key that is gone is kept until this store reads the end
//! concluded, which, now that the binding is kept with it, is at once.
//!
//! **No flash.** While the file is held, every binding it ends is left out of
//! this node's owner reading ([`is_ended`], read by
//! `ownership::node_owner_in`), so the node cannot read as owned between the
//! old binding's arrival and the end's conclusion at the door.
//!
//! **The agent of this home goes with it** (0.7.11, [`sign_agent_ends`]). Its
//! key stays in the home as the node's does, and since 0.7.11 the owner's
//! binding of it is a row their other nodes hold: it would be that person's
//! agent still, on a device somebody else claims. So the same act ends that
//! binding, and the key's place in an agent that runs on other devices. They
//! are kept as one more entry of [`FILE`], about the agent's key.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{LazyLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::gone::persist::prelude::{Engine, LocalSigner};

/// `<home>/owner_binding_ends.json`: a JSON list of [`Ends`]. Outside `data/`,
/// and removed by neither Start over nor Erase everything (see the module
/// docs: public signed rows only).
pub const FILE: &str = "owner_binding_ends.json";

/// How often a start that holds the file puts the rows again and asks whether
/// they have concluded.
const SETTLE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The ends a reset signed, as kept in [`FILE`]. Every byte field is hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ends {
    /// The node whose bindings end; in the entry of the home's agent, its key.
    pub node: String,
    /// The owner who signed the ends.
    pub owner: String,
    /// The row ids of the bindings ended.
    pub bindings: Vec<String>,
    /// The signed ends, one per binding: a `key:revocation:v1`, or for a
    /// binding addressed to a contact a `withdraws`. For an agent's key also the
    /// `identity:occurrence_revocation` of its place in another agent.
    pub statements: Vec<String>,
    /// Round 5: the statements of each binding ended (all its voices) and of
    /// the rows it names, transitively, as far as this store held them, put
    /// before the ends so the ends never name a row the store lacks. A file
    /// written before round 5 has none and still loads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub past: Vec<String>,
    /// The owner's own `key:record`, so the door can check the ends in a
    /// store the reset cleared (it is put first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_key_record: Option<String>,
    /// When they were signed (POSIX ms).
    pub at_ms: u64,
}

impl Ends {
    fn binding_ids(&self) -> Vec<ciris_persist::federation::edition2::names::RowId> {
        self.bindings
            .iter()
            .filter_map(|h| hex::decode(h).ok())
            .filter_map(|b| <[u8; 32]>::try_from(b).ok())
            .map(ciris_persist::federation::edition2::names::RowId)
            .collect()
    }
    fn statement_bytes(&self) -> Vec<Vec<u8>> {
        self.statements.iter().filter_map(|h| hex::decode(h).ok()).collect()
    }
}

/// The bindings ended by a reset of this home, while its file is held or since
/// this process loaded it.
static ENDED: LazyLock<RwLock<BTreeSet<[u8; 32]>>> = LazyLock::new(|| RwLock::new(BTreeSet::new()));

/// Leave these bindings out of this node's owner reading from now on.
pub fn note_ended(ends: &Ends) {
    let mut set = ENDED.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    for id in ends.binding_ids() {
        set.insert(id.0);
    }
}

/// Did a reset of this home end `binding`? Read by the owner reading, so a
/// binding that comes back over the mesh never reads as an owner here.
#[must_use]
pub fn is_ended(binding: &ciris_persist::federation::edition2::names::RowId) -> bool {
    ENDED
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&binding.0)
}

/// `owned` (persist's `ask::audience::owned_nodes`) without the nodes whose
/// every live binding a reset or erase of this home ended: the person's own
/// notes and mail must not count this device while the ends are held
/// (CIRISServer#1092; the same rule as the owner reading's).
#[must_use]
pub fn without_ended(
    mut owned: Vec<ciris_persist::ask::audience::OwnedNode>,
) -> Vec<ciris_persist::ask::audience::OwnedNode> {
    owned.retain(|n| n.bindings.is_empty() || n.bindings.iter().any(|b| !is_ended(b)));
    owned
}

/// How long a contact's end that may be half of a reset waits (round 5): a
/// reset's withdrawal can arrive before its revocation.
pub const RESET_RACE_MS: u64 = 120_000;

/// **The contacts a person ended, a reset's ends left out** (CIRISServer#1092,
/// round 5), for `RoomsHost::contact_ends`. `ends`: `(contact, node, at_ms)`
/// of each end persist lists (`Engine::contact_ends`); `reset_at`: per node,
/// the instants of the person's own `key:revocation` rows about it; `live`:
/// `(contact, node)` of the person's live addressed bindings. Answers the
/// latest end per contact and whether the reading is complete.
///
/// - An end on node N at the instant of the person's own revocation about N
///   is a reset's (a reset dates all its rows with one instant), not a
///   contact removed: left out, or every other device of the person drops
///   every contact once N is claimed again by the same person.
/// - A real removal ends the bindings to the contact on ALL the person's
///   nodes; a reset ends one node's. An end younger than [`RESET_RACE_MS`]
///   while the contact still has a live binding on another node may be a
///   reset whose revocation has not arrived: left out this pass, and the
///   reading is incomplete. Past that it counts, so a device whose own
///   binding the remover did not know of still drops the contact.
pub fn contact_ends_latest<'a>(
    ends: impl IntoIterator<Item = (&'a str, &'a str, u64)>,
    reset_at: &std::collections::BTreeMap<String, BTreeSet<u64>>,
    live: &[(String, String)],
    now_ms: u64,
) -> (std::collections::BTreeMap<String, u64>, bool) {
    let mut complete = true;
    let mut latest: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for (contact, node, at) in ends {
        if reset_at.get(node).is_some_and(|s| s.contains(&at)) {
            continue;
        }
        let elsewhere = live.iter().any(|(c, n)| c == contact && n != node);
        if elsewhere && now_ms.saturating_sub(at) < RESET_RACE_MS {
            complete = false;
            continue;
        }
        let e = latest.entry(contact.to_owned()).or_insert(at);
        *e = (*e).max(at);
    }
    (latest, complete)
}

/// Whether a binding was told to everybody, so that its end may be too. One at
/// `self`, or addressed to a contact, was not. A binding that states no scope is
/// one of the first bundle's and public.
fn told_to_everybody(cohort_scope: Option<&str>, for_key_id: Option<&str>) -> bool {
    for_key_id.is_none() && cohort_scope != Some("self")
}

/// The instant at which `person` ended a binding of a node ITSELF, if `row`
/// (held about that node) is such an end: a revocation of its key, or the
/// withdrawal of a binding of it that is addressed to nobody. The withdrawal of
/// one addressed to a contact says nothing about the node.
#[must_use]
pub fn instant_of_node_end(row: &ciris_persist::federation::edition2::door::AdmittedRow, person: &str) -> Option<u64> {
    if row.author.as_deref() != Some(person) {
        return None;
    }
    let addressed = row.payload.get_text("for_key_id").is_some();
    (row.family == "key:revocation" || (row.row_type == "withdraws" && !addressed)).then_some(row.asserted_at_ms)
}

/// What a person has stated of owning a key, as far as this store holds it.
pub(crate) struct Stated {
    /// Their bindings of it that nothing ended, each with their own statement.
    pub(crate) live: std::collections::BTreeMap<
        ciris_persist::federation::edition2::names::RowId,
        (Vec<u8>, ciris_persist::federation::edition2::door::AdmittedRow),
    >,
    /// When they last ended one of them (POSIX ms).
    pub(crate) ended_at_ms: Option<u64>,
}

/// `owner`'s bindings of `key`: `delegates_to` rows about it that `owner`
/// authored. A `withdraws` copies its target's family and `sub`, so it is in the
/// same list and is left out; an in-room binding is a room's delivery row, not
/// the key's owner.
///
/// Ended are the targets of every withdrawal of this family about the key, and
/// what the owner's revocations about it name.
///
/// # Errors
/// A directory read.
pub(crate) async fn stated_by<D>(dir: &D, owner: &str, key: &str) -> Result<Stated, String>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    use ciris_persist::federation::edition2::names::RowId;
    let family = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    let held = dir
        .edition2_statements_about(&family, key)
        .await
        .map_err(|e| format!("read the owner bindings of {key}: {e}"))?;
    let revocations = dir.edition2_statements_about("key:revocation", key).await.unwrap_or_default();
    let mut ended: BTreeSet<RowId> = BTreeSet::new();
    let mut ended_at_ms = None;
    for st in held.iter().chain(revocations.iter()) {
        if let Ok(r) = ciris_persist::ask::rows::decode_statement(st) {
            let owners = r.author.as_deref() == Some(owner);
            let withdrawal = r.row_type == "withdraws";
            let owners_revocation = r.family == "key:revocation" && owners;
            for n in &r.names {
                if (withdrawal && n.role == "target") || (owners_revocation && n.role == "head") {
                    ended.insert(n.row);
                    if owners {
                        ended_at_ms = ended_at_ms.max(Some(r.asserted_at_ms));
                    }
                }
            }
        }
    }
    let mut live = std::collections::BTreeMap::new();
    for st in &held {
        if crate::room_binding::in_room_binding_of(st).is_some() {
            continue;
        }
        let Ok(r) = ciris_persist::ask::rows::decode_statement(st) else { continue };
        if r.row_type != "delegates_to" || r.author.as_deref() != Some(owner) || ended.contains(&r.row_id) {
            continue;
        }
        if r.iss == owner || !live.contains_key(&r.row_id) {
            live.insert(r.row_id, (st.clone(), r));
        }
    }
    Ok(Stated { live, ended_at_ms })
}

/// **Whether `owner` took `key` back since they claimed `node`**, the node it
/// signs on. The server states the owner's binding of an agent's key by itself
/// ([`crate::agent_places::owed`]), and never one the owner ended: that is
/// theirs to undo. The end a Start over signs is older than the claim that
/// follows it, and stands in nobody's way.
///
/// # Errors
/// A directory read.
pub(crate) async fn taken_back<D>(dir: &D, owner: &str, key: &str, node: &str) -> Result<bool, String>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    let Some(ended) = stated_by(dir, owner, key).await?.ended_at_ms else {
        return Ok(false);
    };
    // The claim is the first of the node's bindings: announcing the node or
    // adding a contact makes more of them later.
    let claimed = stated_by(dir, owner, node).await?.live.values().map(|(_, r)| r.asserted_at_ms).min();
    Ok(claimed.is_none_or(|claimed| ended >= claimed))
}

/// The most rows kept as an end's past (the binding and what it names).
const PAST_MAX: usize = 256;

/// The row by which an owner ends a key's place in an agent (CC 3.3.6).
const PLACE_END: &str = "identity:occurrence_revocation";

/// Sign the end of every live owner binding of `node` by its owner, with the
/// owner's pen `owner_signer` (opened for the act). `Ok(None)`: the node reads
/// no owner, so there is nothing to end. Nothing is stored here.
///
/// The pen is persist's (`signer_pen`): a key bound under the person (a
/// joined device) signs as the person. A binding told to everybody is ended by
/// `revoke_owner_binding` at its placement; one at `self` or addressed to a
/// contact by a withdrawal of the person's statement of it
/// (`claim_withdraw`; `claim_withdraw_voiced` naming the device's voice head
/// where the pen's key is not the person's own identity key). Rows the
/// person's statements already ended are skipped ([`stated_by`]). Every row
/// states one instant.
///
/// # Errors
/// The pen is not a key of the node's owner; a read; a draft or signature.
pub async fn sign_ends(engine: &Engine, owner_signer: &LocalSigner, node: &str) -> Result<Option<Ends>, String> {
    use ciris_persist::ask::produce::{
        claim_withdraw, claim_withdraw_voiced, revoke_owner_binding, GrantPlacement, KeyRevocation, Pen,
    };
    use ciris_persist::federation::edition2::names::RowId;
    let Some(owner) = crate::auth::ownership::node_owner(engine, node).await? else {
        return Ok(None);
    };
    let dir = engine.federation_directory();
    let (kid, iss) = ciris_persist::federation::edition2::produce::signer_pen(dir.as_ref(), owner_signer, false)
        .await
        .map_err(|e| format!("the owner's pen: {e}"))?;
    let own_ref = ciris_verify_core::edition2::identity_ref(&kid);
    let pen = Pen { kid, iss };
    if !crate::auth::verify::signer_is_owner(engine, &pen.iss, &owner).await {
        return Err(format!("{} is not a key of {owner}, the owner of this node", pen.iss));
    }
    let bindings = stated_by(dir.as_ref(), &owner, node).await?.live;
    // A bound key (a joined device) names its voice head, so the withdrawal
    // is read as the person and not as the bare key.
    let voice = if own_ref == pen.iss {
        None
    } else {
        match ciris_persist::ask::consent::consent_refs(dir.as_ref(), &own_ref, &node.to_owned()).await {
            Ok(r) => Some((r.voice, r.voice_cites)),
            Err(e) => return Err(format!("the voice head of {own_ref}: {e}")),
        }
    };
    let at_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
    let mut statements = Vec::with_capacity(bindings.len());
    for (id, (owner_statement, row)) in &bindings {
        let text = |k: &str| row.payload.get_text(k).and_then(ciris_verify_core::cde::Value::as_text).map(str::to_owned);
        let draft = if !told_to_everybody(text("cohort_scope").as_deref(), text("for_key_id").as_deref()) {
            match &voice {
                // `refs.head` names the binding itself, as persist's own test of
                // ending a contact does (`tests/owner_ends_contacts.rs`).
                None => claim_withdraw(&pen, owner_statement, Some(&id.0), at_ms),
                Some((v, cites)) => {
                    let cites: Vec<_> = cites.iter().map(|c| c.0).collect();
                    claim_withdraw_voiced(&pen, owner_statement, Some(&id.0), v.as_ref().map(|v| &v.0), &cites, at_ms)
                }
            }
        } else {
            let placement = match text("cohort_scope").as_deref() {
                Some("species") => GrantPlacement::Species,
                Some("biosphere") => GrantPlacement::Biosphere,
                _ => GrantPlacement::Federation,
            };
            revoke_owner_binding(
                &pen,
                &KeyRevocation {
                    revoked_key: node,
                    // persist reads no `revoked_after` on an owner's end of a
                    // binding (and will refuse one that carries it).
                    revoked_after_ms: None,
                    placement,
                    cites: &[],
                    trusted_through: &[],
                    asserted_at_ms: at_ms,
                },
                &id.0,
            )
        }
        .map_err(|e| format!("draft the end of binding {}: {e}", id.hex()))?;
        let sig = owner_signer
            .sign_composite(&draft.sig_structure)
            .await
            .map_err(|e| format!("sign the end of binding {}: {e}", id.hex()))?;
        statements.push(hex::encode(draft.assemble(sig)));
    }
    let signers = [node.to_owned(), owner.clone(), pen.iss.clone(), own_ref.clone()];
    let past = past_of(dir.as_ref(), bindings.keys().copied(), signers).await?;
    let owner_key_record = crate::auth::ownership::held_own_key_record(engine, &owner).await.map(hex::encode);
    Ok(Some(Ends {
        node: node.to_owned(),
        owner,
        bindings: bindings.keys().map(RowId::hex).collect(),
        statements,
        past,
        owner_key_record,
        at_ms,
    }))
}

/// The statements of `rows` and of what they name, as far as held, each after
/// what it names, behind the key records of every key that signed one of them
/// and of `signers`.
///
/// A signature counts only where a held record of its key covers its instant
/// (CC 2.4.1.1), and the cleared store makes the node a NEW record, dated after
/// the node's own voice on the old binding: without the old record that voice
/// is not covered, the binding is not read, and its end concludes nothing.
///
/// What an end holds good of a key (`refs.trusted_through`) is left out: that is
/// what the agent wrote, and the end stands without it.
pub(crate) async fn past_of<D>(
    dir: &D,
    rows: impl IntoIterator<Item = ciris_persist::federation::edition2::names::RowId>,
    signers: impl IntoIterator<Item = String>,
) -> Result<Vec<String>, String>
where
    D: crate::gone::persist::federation::FederationDirectory + ?Sized,
{
    let mut past: Vec<String> = Vec::new();
    let mut signers: BTreeSet<String> = signers.into_iter().collect();
    let mut seen = BTreeSet::new();
    let mut queue: std::collections::VecDeque<_> = rows.into_iter().collect();
    // Deepest last, so that the reverse puts a row after what it names.
    while let Some(id) = queue.pop_front() {
        if !seen.insert(id) || seen.len() > PAST_MAX {
            continue;
        }
        for v in dir.edition2_voices(&id).await.unwrap_or_default() {
            past.push(hex::encode(&v));
            if let Ok(r) = ciris_persist::ask::rows::decode_statement(&v) {
                queue.extend(r.names.iter().filter(|n| n.role != "trusted_through").map(|n| n.row));
                signers.insert(ciris_verify_core::edition2::identity_ref(&r.kid));
                signers.insert(r.iss);
            }
        }
    }
    past.reverse();
    let mut records: Vec<String> = Vec::new();
    for key in &signers {
        let held = dir
            .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, key)
            .await
            .map_err(|e| format!("read the key records of {key}: {e}"))?;
        records.extend(held.iter().map(hex::encode).filter(|h| !past.contains(h)));
    }
    records.append(&mut past);
    Ok(records)
}

/// What a reset does about the agent that runs on this home.
#[derive(Debug, Clone)]
pub enum AgentEnds {
    /// None of the node owner's runs here.
    Nobody,
    /// Its key is no agent's of theirs from now on: the ends, signed.
    Ended(Ends),
    /// The key is the identity of an agent that runs on other devices of theirs
    /// as well. To end it would end the agent on all of them, so nothing is
    /// signed and it stays theirs.
    RunsElsewhere,
    /// The ends could not be signed. The owner can end the place from another
    /// device of theirs, so this is said and stops no reset.
    NotEnded(String),
}

/// **The same for the agent whose engine this is**, on the node `node` of the
/// person `owner_signer` signs for: the end of their binding of its key, and
/// where the key is a further place of an agent that runs elsewhere, the end of
/// that place, holding good what was written here. Nothing is stored.
///
/// An agent of somebody else's is left alone, whoever owns the node.
pub async fn sign_agent_ends(engine: &Engine, owner_signer: &LocalSigner, node: &str) -> AgentEnds {
    match agent_ends(engine, owner_signer, node).await {
        Ok(ends) => ends,
        Err(why) => AgentEnds::NotEnded(why),
    }
}

async fn agent_ends(engine: &Engine, owner_signer: &LocalSigner, node: &str) -> Result<AgentEnds, String> {
    let Some(person) = crate::auth::ownership::node_owner(engine, node).await? else {
        return Ok(AgentEnds::Nobody);
    };
    let Some(at) = crate::agent_places::here(engine).await.map_err(|e| e.to_string())? else {
        return Ok(AgentEnds::Nobody);
    };
    let further = at.agent != at.key;
    let dir = engine.federation_directory();
    if !further {
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0);
        let places = ciris_persist::ask::agent_keys::keys_of_agent(dir.as_ref(), &at.key, now)
            .await
            .map_err(|e| format!("the places of {}: {e}", at.key))?;
        if at.owner.as_ref() == Some(&person) && places.iter().any(|k| k.live) {
            return Ok(AgentEnds::RunsElsewhere);
        }
    }
    let bound = crate::auth::ownership::node_owner(engine, &at.key).await?;
    let mut ends = if bound.as_ref() == Some(&person) {
        sign_ends(engine, owner_signer, &at.key).await?
    } else {
        None
    };
    if further && at.owner.as_ref() == Some(&person) {
        let signed = crate::agent_places::signed_ends(engine, owner_signer, &at.agent, &at.key)
            .await
            .map_err(|e| e.to_string())?;
        // What the end of the place needs to be read: the rows that made it one.
        let named = signed
            .iter()
            .filter_map(|s| ciris_persist::ask::rows::decode_statement(s).ok())
            .flat_map(|r| r.names)
            .filter(|n| n.role != "trusted_through")
            .map(|n| n.row);
        let past = past_of(dir.as_ref(), named, [at.key.clone(), at.agent.clone(), person.clone()]).await?;
        let owner_key_record = crate::auth::ownership::held_own_key_record(engine, &person).await.map(hex::encode);
        let e = ends.get_or_insert_with(|| Ends {
            node: at.key.clone(),
            owner: person,
            bindings: Vec::new(),
            statements: Vec::new(),
            past: Vec::new(),
            owner_key_record,
            at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        });
        e.statements.extend(signed.iter().map(hex::encode));
        let new: Vec<String> = past.into_iter().filter(|h| !e.past.contains(h)).collect();
        e.past.extend(new);
    }
    Ok(ends.map_or(AgentEnds::Nobody, AgentEnds::Ended))
}

/// Add `ends` to the list kept in the home.
///
/// # Errors
/// The kept list cannot be read (it is never overwritten on a guess), or the
/// file cannot be written.
pub fn save(home: &Path, ends: &Ends) -> std::io::Result<()> {
    let mut all = load(home)?;
    all.retain(|e| e.node != ends.node || e.bindings != ends.bindings);
    all.push(ends.clone());
    write_all(home, &all)
}

/// Write the list whole: to a second file, synced, renamed over the name (the
/// process exits 800 ms after Start over or Erase everything answers). An
/// empty list removes the file.
fn write_all(home: &Path, all: &[Ends]) -> std::io::Result<()> {
    use std::io::Write as _;
    if all.is_empty() {
        return match std::fs::remove_file(home.join(FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let body = serde_json::to_vec(all).map_err(std::io::Error::other)?;
    let tmp = home.join(format!("{FILE}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, home.join(FILE))?;
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(home) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// The ends kept in the home (empty when there is no file).
///
/// # Errors
/// The file is there and cannot be read or parsed.
pub fn load(home: &Path) -> std::io::Result<Vec<Ends>> {
    match std::fs::read(home.join(FILE)) {
        Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Put what [`past_of`] gave, twice: a row that waits on another finds it the second
/// time. A further voice of a row already held goes in as a voice.
pub(crate) async fn put_past(engine: &Engine, past: &[String]) {
    let past: Vec<Vec<u8>> = past.iter().filter_map(|h| hex::decode(h).ok()).collect();
    for _ in 0..2 {
        for st in &past {
            if engine.put_edition2_statement(st, None).await.is_err() {
                let _ = engine.submit_voice(st).await;
            }
        }
    }
}

/// Put the owner's key record, then each end, through the door. A row the
/// door does not take yet (its binding or key not held) is put again later.
/// Returns how many ends the door took.
pub async fn put_all(engine: &Engine, ends: &Ends) -> usize {
    if let Some(rec) = ends.owner_key_record.as_deref().and_then(|h| hex::decode(h).ok()) {
        if let Err(e) = engine.put_edition2_statement(&rec, None).await {
            tracing::debug!(error = %e, owner = %ends.owner, "owner binding ends: the owner's key record was not put");
        }
    }
    // The bindings and the rows they name, before the ends.
    put_past(engine, &ends.past).await;
    let mut taken = 0usize;
    for st in ends.statement_bytes() {
        match engine.put_edition2_statement(&st, None).await {
            Ok(_) => taken += 1,
            Err(e) => tracing::info!(error = %e, node = %ends.node, "owner binding ends: the store does not take this end now"),
        }
    }
    if taken > 0 {
        crate::mesh_runtime::wake_store().await;
    }
    taken
}

/// The contacts these ends are addressed to: whoever a binding they end names.
fn contacts_told(ends: &Ends) -> BTreeSet<String> {
    ends.past
        .iter()
        .filter_map(|h| hex::decode(h).ok())
        .filter_map(|b| ciris_persist::ask::rows::decode_statement(&b).ok())
        .filter(|r| ends.bindings.contains(&r.row_id.hex()))
        .filter_map(|r| r.payload.get_text("for_key_id").and_then(ciris_verify_core::cde::Value::as_text).map(str::to_owned))
        .collect()
}

/// Who can be told of an end at this moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// A link stands to somebody the ends are for: another device of the person's
    /// own, a node of a contact, or anybody where a binding was public.
    pub somebody: bool,
    /// Contacts the ends are for and no link stands to. They learn of it from
    /// another device of the person's, if there is one, and else not.
    pub contacts_not_connected: usize,
}

/// `linked`: the person each linked node belongs to (`None`: it reads none).
fn reach_of(told: &BTreeSet<String>, owner: &str, to_everybody: bool, linked: &[Option<String>]) -> Reach {
    let here = |who: &str| linked.iter().flatten().any(|p| p == who);
    let not = told.iter().filter(|c| !here(c)).count();
    Reach { somebody: here(owner) || not < told.len() || (to_everybody && !linked.is_empty()), contacts_not_connected: not }
}

/// [`Reach`] of `ends` over the nodes a link stands to (`mesh_runtime`,
/// `attributed_peers`).
pub async fn reach(engine: &Engine, ends: &Ends, linked: &[String]) -> Reach {
    let mut persons = Vec::with_capacity(linked.len());
    for node in linked.iter().filter(|n| **n != ends.node) {
        persons.push(crate::auth::ownership::node_owner(engine, node).await.ok().flatten());
    }
    let to_everybody = ends
        .statement_bytes()
        .iter()
        .filter_map(|b| ciris_persist::ask::rows::decode_statement(b).ok())
        .any(|r| r.family == "key:revocation");
    reach_of(&contacts_told(ends), &ends.owner, to_everybody, &persons)
}

/// Have these ends concluded? Every end is held, and either (for this node's
/// own key) a claim made here stands, the node having a ROOT again, or every
/// binding they name is held and persist's owner reading over those bindings
/// names no owner. `this_node`: this node's key id, when it can be read; ends
/// about another key (a key Erase everything destroyed) never conclude by a
/// claim here.
pub async fn concluded(engine: &Engine, ends: &Ends, this_node: Option<&str>) -> bool {
    let dir = engine.federation_directory();
    let family = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    let mut held = dir
        .edition2_statements_about("key:revocation", &ends.node)
        .await
        .unwrap_or_default();
    // A withdrawal (of an addressed binding) is kept in its target's family.
    held.extend(dir.edition2_statements_about(&family, &ends.node).await.unwrap_or_default());
    let place_ends = ciris_verify_core::namespace_match::family_id(PLACE_END);
    held.extend(dir.edition2_statements_about(&place_ends, &ends.node).await.unwrap_or_default());
    if !ends.statement_bytes().iter().all(|s| held.contains(s)) {
        return false;
    }
    if this_node == Some(ends.node.as_str()) && !crate::auth::bootstrap::is_first_run(engine).await {
        return true;
    }
    let ids = ends.binding_ids();
    for id in &ids {
        if dir.edition2_voices(id).await.unwrap_or_default().is_empty() {
            return false;
        }
    }
    // The withdrawals are read with what they withdraw: persist finds a revocation
    // of the node's key by the key, and takes the other rows from the caller. Over
    // the bindings alone a withdrawn one still names its owner.
    let mut over = ids;
    over.extend(
        ends.statement_bytes()
            .iter()
            .filter_map(|s| ciris_persist::ask::rows::decode_statement(s).ok())
            .filter(|r| r.family == family)
            .map(|r| r.row_id),
    );
    matches!(crate::auth::ownership::owner_reading_of(dir.as_ref(), &ends.node, &over).await, Ok(None))
}

/// What one settling step found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settle {
    /// No file: nothing ended here is waiting.
    Nothing,
    /// Ends about THIS node's key wait; they are put again shortly.
    Waiting,
    /// Only ends about a key that is gone are left: put at every start.
    Kept,
    /// Every entry concluded; the file is removed.
    Done,
}

/// Load the file, leave its bindings out of the owner reading, put its rows,
/// and drop each entry once it has concluded.
pub async fn settle_once(engine: &Engine, home: &Path) -> Settle {
    let all = match load(home) {
        Ok(a) if a.is_empty() => return Settle::Nothing,
        Ok(a) => a,
        Err(e) => {
            // Kept, never guessed away: without it the old owner comes back.
            tracing::error!(error = %e, file = %home.join(FILE).display(), "owner binding ends: the file does not read; it is kept");
            return Settle::Waiting;
        }
    };
    let this_node = crate::node_key::this_node_id(engine).await.ok();
    let mut left = Vec::new();
    for ends in all {
        note_ended(&ends);
        put_all(engine, &ends).await;
        if concluded(engine, &ends, this_node.as_deref()).await {
            tracing::info!(node = %ends.node, owner = %ends.owner, "owner binding ends concluded; dropped from the file");
        } else {
            left.push(ends);
        }
    }
    if let Err(e) = write_all(home, &left) {
        tracing::warn!(error = %e, "owner binding ends: the file could not be rewritten");
    }
    if left.is_empty() {
        Settle::Done
    } else if left.iter().any(|e| this_node.as_deref() == Some(e.node.as_str())) {
        Settle::Waiting
    } else {
        Settle::Kept
    }
}

/// At the node's start, right after its own key record is put and before
/// anything reads who owns the node: settle once, and keep settling in the
/// background while ends about this node's key wait.
pub async fn apply_at_start(engine: &std::sync::Arc<Engine>, home: &Path) {
    match settle_once(engine, home).await {
        Settle::Waiting => {}
        Settle::Kept => {
            tracing::info!(file = %home.join(FILE).display(),
                "owner binding ends of an erased node key are put in the store for the mesh to carry; kept until they conclude");
            return;
        }
        Settle::Nothing | Settle::Done => return,
    }
    tracing::warn!(
        file = %home.join(FILE).display(),
        "owner binding ends of Start over are waiting: this node reads UNOWNED until somebody claims it; \
         the ends are put again until they conclude"
    );
    let engine = std::sync::Arc::clone(engine);
    let home = home.to_path_buf();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SETTLE_EVERY).await;
            if settle_once(&engine, &home).await != Settle::Waiting {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 5: one person, two devices N1 and N2, one contact bob.
    #[test]
    fn a_reset_of_one_device_is_not_a_contact_removed_and_a_real_removal_is() {
        use std::collections::BTreeMap;
        let t = 1_000_000u64;
        let live_on_n2 = vec![("bob".to_owned(), "n2".to_owned())];
        // Start over of N1 (its withdrawal and its revocation at one instant),
        // and N1 claimed again by the same person: the end is listed again.
        let mut reset_at = BTreeMap::new();
        reset_at.insert("n1".to_owned(), BTreeSet::from([t]));
        let (latest, complete) = contact_ends_latest([("bob", "n1", t)], &reset_at, &live_on_n2, t + 1);
        assert!(latest.is_empty(), "a reset dropped bob on the other device");
        assert!(complete);
        // The withdrawal before the revocation: not yet counted, read again.
        let (latest, complete) = contact_ends_latest([("bob", "n1", t)], &BTreeMap::new(), &live_on_n2, t + 1);
        assert!(latest.is_empty() && !complete);
        // ...and past the race window with no revocation, it counts.
        let (latest, _) = contact_ends_latest([("bob", "n1", t)], &BTreeMap::new(), &live_on_n2, t + RESET_RACE_MS);
        assert_eq!(latest.get("bob"), Some(&t));
        // A real removal ends bob on both devices: nothing live elsewhere, so
        // it counts at once.
        let (latest, complete) =
            contact_ends_latest([("bob", "n1", t), ("bob", "n2", t)], &BTreeMap::new(), &[], t + 1);
        assert_eq!(latest.get("bob"), Some(&t));
        assert!(complete);
    }

    #[test]
    fn who_can_be_told_is_whoever_a_link_stands_to() {
        let told: BTreeSet<String> = ["ben", "cleo"].map(str::to_owned).into();
        let l = |who: &[Option<&str>]| who.iter().map(|w| w.map(str::to_owned)).collect::<Vec<_>>();
        let of = |everybody, who: &[Option<&str>]| {
            let r = reach_of(&told, "ada", everybody, &l(who));
            (r.somebody, r.contacts_not_connected)
        };
        assert_eq!(of(false, &[]), (false, 2));
        assert_eq!(of(false, &[Some("ben"), Some("ben"), None]), (true, 1));
        assert_eq!(of(false, &[Some("ada")]), (true, 2), "an own other device hands it on");
        assert_eq!(of(false, &[None, Some("dora")]), (false, 2), "a relay and a stranger are told nothing");
        assert_eq!(of(true, &[None]), (true, 2), "what was public is ended in public, over the relay");
        assert_eq!(reach_of(&BTreeSet::new(), "ada", false, &l(&[Some("ben")])), Reach::default());
    }

    #[test]
    fn only_a_public_binding_is_ended_in_public() {
        assert!(told_to_everybody(Some("federation"), None));
        assert!(told_to_everybody(None, None), "the first bundle's bindings state no scope");
        assert!(!told_to_everybody(Some("self"), None), "an unannounced device's end told strangers whose it was");
        assert!(!told_to_everybody(Some("self"), Some("bob")));
        assert!(!told_to_everybody(Some("federation"), Some("bob")));
    }

    #[test]
    fn the_file_keeps_a_list_and_a_missing_file_is_empty() {
        let home = std::env::temp_dir().join(format!(
            "ciris-ends-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&home).unwrap();
        assert!(load(&home).unwrap().is_empty());
        let ends = Ends {
            node: "urn:node-alice".into(),
            owner: "urn:alice".into(),
            bindings: vec!["ab".repeat(32)],
            statements: vec!["cd".repeat(8)],
            past: Vec::new(),
            owner_key_record: None,
            at_ms: 1,
        };
        save(&home, &ends).unwrap();
        let other = Ends { node: "urn:node-alice-2".into(), bindings: vec!["ef".repeat(32)], ..ends.clone() };
        save(&home, &other).unwrap();
        save(&home, &ends).unwrap();
        assert_eq!(load(&home).unwrap(), vec![other.clone(), ends.clone()], "one entry per node and bindings");
        note_ended(&ends);
        assert!(is_ended(&ciris_persist::federation::edition2::names::RowId([0xab; 32])));
        assert!(!is_ended(&ciris_persist::federation::edition2::names::RowId([0xac; 32])));
        write_all(&home, &[]).unwrap();
        assert!(!home.join(FILE).exists(), "an empty list removes the file");
        let _ = std::fs::remove_dir_all(&home);
    }
}
