//! **A block holds on every device of the person who made it** (CIRISServer#1112).
//!
//! CC 3.4 knows a node's refusal of a peer: one `config:refused_peer` row about that
//! node, signed by the node "or its live owner". Until 0.7.13 the device somebody
//! pressed on signed one about itself, and their other devices went on letting the
//! blocked person in. Now the PERSON signs one about each of their devices. The rows
//! are at the person's self, so each device learns its own and nobody else learns any;
//! the store refuses by them, also on a device whose release is older.
//!
//! - **The last act counts.** What the person signed about any of their devices is a
//!   press, its withdrawal a lift. A peer is blocked while a press stands that is
//!   younger than the last lift. So a device that comes back late neither brings an
//!   old block back nor lifts a newer one.
//! - **A device added later**, or one the press did not know, writes its own copy, as
//!   the node. A copy is no press: it is dated when it was made, and goes with the
//!   last press ([`BLOCK_COPIES`]).
//! - **A block of an earlier release** is a row the node signed that is no copy. The
//!   device makes it a press of its person, once.
//! - **Devices only.** A server the person owns serves others too: whom a person does
//!   not want to hear from is no reason for it to refuse them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ciris_persist::ask::claims::{refusals_in_force, REFUSED_PEER_KEY};
use ciris_persist::ask::produce::{config_set_citing, ClaimScope, ConfigSet};
use ciris_persist::ask::rows::{load_row, rows_about_in_family, Loaded};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;

use crate::gone::persist::prelude::Engine;
use crate::own_facts::kept::{here, ALL, BLOCK_COPIES};
use crate::rooms::Writer;

/// The word in `features`: a block and its end reach all of the person's devices.
pub const FEATURE: &str = "peer:block-on-all-devices";

/// How often a device looks whether its copies are what they should be.
const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// A press: a refusal the person signed about one of their devices.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Press {
    at_ms: u64,
    stands: bool,
}

/// What a person did about one peer, and what stands on THIS device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Acts {
    presses: Vec<Press>,
    /// The last time the person took a refusal of the peer back.
    lifted_at_ms: u64,
    /// The refusals standing on this device: when, and whether the node signed it.
    here: Vec<(RowId, u64, bool)>,
}

/// What this device does about one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Nothing,
    /// It refuses the peer too, by its own copy.
    Copies,
    /// What stands here is over.
    Lifts,
    /// A block of an earlier release, or of an older app: it becomes a press.
    Presses,
}

impl Acts {
    /// `copies`: the rows this device wrote as copies.
    fn does(&self, copies: &BTreeSet<String>) -> Does {
        let blocked = self.presses.iter().any(|p| p.stands && p.at_ms > self.lifted_at_ms);
        let of_before = |(id, at, by_node): &(RowId, u64, bool)| *by_node && *at > self.lifted_at_ms && !copies.contains(&id.hex());
        match (blocked, self.here.is_empty()) {
            (true, true) => Does::Copies,
            (true, false) | (false, true) => Does::Nothing,
            (false, false) if self.here.iter().any(of_before) => Does::Presses,
            // Without a word of the person's it stays: nobody has lifted it.
            (false, false) if self.presses.is_empty() => Does::Nothing,
            (false, false) => Does::Lifts,
        }
    }
}

/// What can be read of the person's acts: per peer, over `devices`, `this` among them.
async fn acts_of(engine: &Engine, person: &str, devices: &BTreeSet<String>, this: &str) -> Result<BTreeMap<String, Acts>, String> {
    let dir = engine.federation_directory();
    let family = ciris_verify_core::namespace_match::family_id("config:x:v1");
    let said = |v: Option<&Value>| v.and_then(Value::as_u64).unwrap_or(0);
    let mut out: BTreeMap<String, Acts> = BTreeMap::new();
    for n in devices {
        let standing: BTreeSet<RowId> = refusals_in_force(dir.as_ref(), n)
            .await
            .map_err(|e| format!("the refusals of {n}: {e}"))?
            .standing
            .into_values()
            .flatten()
            .collect();
        for id in rows_about_in_family(dir.as_ref(), &family, n).await.map_err(|e| format!("the settings of {n}: {e}"))? {
            // Only what a key of whom it names has signed is a row here.
            let Loaded::Row(r) = load_row(dir.as_ref(), &id).await.map_err(|e| format!("a setting of {n}: {e}"))? else { continue };
            let Some(p) = r.payload.as_ref() else { continue };
            if p.get_text("dimension").and_then(Value::as_text) != Some("config:refused_peer:v1") {
                continue;
            }
            let Some(peer) = p.get_text("body").and_then(|b| b.get_text(REFUSED_PEER_KEY)).and_then(Value::as_text) else { continue };
            let (by_person, by_node) = (r.author.as_deref() == Some(person), r.author.as_deref() == Some(n));
            if !by_person && !by_node {
                continue;
            }
            let at_ms = said(p.get_text("asserted_at"));
            let stands = standing.contains(&id);
            let acts = out.entry(peer.to_owned()).or_default();
            if by_person {
                acts.presses.push(Press { at_ms, stands });
            }
            if stands && n == this {
                acts.here.push((id, at_ms, by_node));
            }
            for w in ciris_persist::ask::withdrawals::withdrawals_naming(dir.as_ref(), &id).await.map_err(|e| format!("the end of a refusal: {e}"))? {
                if !stands && w.author.as_deref() == Some(person) {
                    acts.lifted_at_ms = acts.lifted_at_ms.max(said(w.payload.as_ref().and_then(|p| p.get_text("asserted_at"))));
                }
            }
        }
    }
    Ok(out)
}

/// The devices a key of the person lives on, this one among them. A node with none is
/// a server of theirs, or a device this one knows too little of: that one copies.
async fn devices_of(engine: &Engine, rooms: &crate::rooms::RoomsHost, person: &str, this: &str) -> Result<BTreeSet<String>, String> {
    let dir = engine.federation_directory();
    let nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), person).await.map_err(|e| format!("nodes_owned_by: {e}"))?;
    let key = rooms.own_device_key(person).await.ok().flatten();
    let dev = crate::own_devices::read(engine, person, &nodes, key.as_deref().map(|k| (this, k))).await?;
    let mut out: BTreeSet<String> = nodes.into_iter().filter(|n| !dev.live_on(person, n).is_empty()).collect();
    out.insert(this.to_owned());
    Ok(out)
}

/// The owner binding a row of the person's about `node` stands on.
async fn binding_of(engine: &Engine, person: &str, node: &str) -> Result<RowId, String> {
    let said = crate::owner_binding_ends::stated_by(engine.federation_directory().as_ref(), person, node).await?;
    let open = said.live.iter().filter(|(_, (_, r))| r.payload.get_text("for_key_id").is_none());
    open.max_by_key(|(_, (_, r))| r.asserted_at_ms).map(|(id, _)| *id).ok_or_else(|| format!("no ownership of {node} by the person is held"))
}

/// What a press came to.
#[derive(Clone, Debug, Default)]
pub(crate) struct Told {
    /// Devices, this one among them, that refuse the peer by a row of the person's.
    pub devices: usize,
    /// Those it could not be written for now. They copy it when they hear of it.
    pub not_written: usize,
}

/// **The person refuses `peer` on all their devices**: one row about each, in one
/// instant. A device that has one of this act already gets no second.
///
/// # Errors
/// Nothing could be written about this device.
pub(crate) async fn press(engine: &Arc<Engine>, rooms: &crate::rooms::RoomsHost, pen: &Writer, peer: &str) -> Result<Told, String> {
    let person = pen.iss().to_owned();
    let this = crate::node_key::this_node_id(engine).await.map_err(|e| format!("this node's key: {e:#}"))?;
    let dir = engine.federation_directory();
    let at_ms = crate::rooms::now_ms();
    let mut told = Told::default();
    // What seats a key that signs as the person (an added device's) has to be in the row's past.
    let cites = ciris_persist::ask::party::seating_cites(dir.as_ref(), &pen.pen).await.map_err(|e| format!("seating_cites: {e}"))?;
    let cites: Vec<_> = cites.iter().map(|c| c.0).collect();
    let body = Value::Map(vec![(Value::Text(REFUSED_PEER_KEY.to_owned()), Value::Text(peer.to_owned()))]);
    let mut first_error = None;
    for n in devices_of(engine, rooms, &person, &this).await? {
        let written = async {
            let held = refusals_in_force(dir.as_ref(), &n).await.map_err(|e| format!("the refusals of {n}: {e}"))?;
            for id in held.standing.get(peer).into_iter().flatten() {
                if let Ok(Loaded::Row(r)) = load_row(dir.as_ref(), id).await {
                    if r.author.as_deref() == Some(person.as_str()) {
                        return Ok(());
                    }
                }
            }
            let head = binding_of(engine, &person, &n).await?;
            let set = ConfigSet {
                node: &n,
                key: REFUSED_PEER_KEY,
                value: &body,
                scope: ClaimScope::SelfCollective,
                head: Some(&head.0),
                replaces: None,
                asserted_at_ms: at_ms,
            };
            let d = config_set_citing(&pen.pen, &set, &cites).map_err(|e| format!("a refusal about {n}: {e}"))?;
            rooms.sign_put_with(pen, &d, "a block, about one of the person's devices").await.map_err(|r| r.detail.to_string())?;
            Ok::<_, String>(())
        };
        match written.await {
            Ok(()) => told.devices += 1,
            Err(e) => {
                tracing::info!(device = %n, error = %e, "block: not written about one of the person's devices now");
                told.not_written += 1;
                if n == this {
                    first_error = Some(e);
                }
            }
        }
    }
    crate::graph_config::invalidate_engine(engine);
    crate::mesh_runtime::wake_store().await;
    tracing::info!(devices = told.devices, not_written = told.not_written, "block: the person's devices refuse somebody");
    first_error.map_or(Ok(told), Err)
}

/// **The person takes every refusal of `peer` back**, on all their devices. Answers
/// the rows withdrawn.
///
/// # Errors
/// A read; the first signature that fails.
pub(crate) async fn lift(engine: &Arc<Engine>, rooms: &crate::rooms::RoomsHost, pen: &Writer, peer: &str) -> Result<Vec<RowId>, String> {
    let person = pen.iss().to_owned();
    let this = crate::node_key::this_node_id(engine).await.map_err(|e| format!("this node's key: {e:#}"))?;
    let dir = engine.federation_directory();
    let at_ms = crate::rooms::now_ms();
    let mut out = Vec::new();
    for n in devices_of(engine, rooms, &person, &this).await? {
        let held = refusals_in_force(dir.as_ref(), &n).await.map_err(|e| format!("the refusals of {n}: {e}"))?;
        for id in held.standing.get(peer).into_iter().flatten() {
            let Ok(Loaded::Row(r)) = load_row(dir.as_ref(), id).await else { continue };
            let by_node = r.author.as_deref() != Some(person.as_str());
            let st = dir.edition2_voices(id).await.map_err(|e| format!("the refusal {}: {e}", id.hex()))?.into_iter().next();
            let Some(st) = st else { continue };
            // A row the node signed is ended by its owner, who names what they own it by.
            let head = if by_node { Some(binding_of(engine, &person, &n).await?) } else { None };
            let d = crate::rooms::addressed_binding_withdrawal(dir.as_ref(), &pen.pen, &n, &st, head.as_ref().map(|h| &h.0), at_ms).await?;
            rooms.sign_put_with(pen, &d, "a block taken back").await.map_err(|r| r.detail.to_string())?;
            out.push(*id);
        }
    }
    crate::graph_config::invalidate_engine(engine);
    crate::mesh_runtime::wake_store().await;
    Ok(out)
}

fn copies() -> BTreeSet<String> {
    here().get(BLOCK_COPIES, ALL).unwrap_or_default()
}

/// One look at what stands here against what the person did last. Answers how many
/// peers it did something about.
///
/// # Errors
/// A read.
pub(crate) async fn settle(engine: &Arc<Engine>, rooms: &crate::rooms::RoomsHost, person: &str, pen: Option<&Writer>) -> Result<usize, String> {
    let this = crate::node_key::this_node_id(engine).await.map_err(|e| format!("this node's key: {e:#}"))?;
    // A server of theirs holds no key of the person's and refuses nobody for them.
    if rooms.own_device_key(person).await.ok().flatten().is_none() {
        return Ok(0);
    }
    let devices = devices_of(engine, rooms, person, &this).await?;
    let mut done = 0;
    for (peer, acts) in acts_of(engine, person, &devices, &this).await? {
        let does = acts.does(&copies());
        let went = match does {
            Does::Nothing => continue,
            Does::Copies => crate::peer_block::copy_here(engine, &peer).await.map(|id| {
                let mut all = copies();
                all.insert(id.hex());
                here().put(BLOCK_COPIES, ALL, &all);
            }),
            Does::Lifts => crate::peer_block::lift_here(engine, &peer).await,
            Does::Presses => match pen {
                Some(pen) => press(engine, rooms, pen, &peer).await.map(drop),
                None => continue,
            },
        };
        match went {
            Ok(()) => {
                tracing::info!(?does, "block: this device does as the person's other devices do");
                if does == Does::Copies {
                    let _ = crate::connect_requests::stop(rooms, person, &peer, crate::connect_requests::reason::BLOCKED).await;
                }
                done += 1;
            }
            Err(e) => tracing::info!(?does, error = %e, "block: this device could not follow now; tried again"),
        }
    }
    Ok(done)
}

/// [`settle`], at the start and every [`EVERY`].
pub(crate) fn spawn(engine: Arc<Engine>, rooms: crate::rooms::RoomsHost, seeds: std::path::PathBuf) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("block_everywhere", async move {
        loop {
            tokio::select! {
                () = crate::node_control::stopping() => break,
                () = tokio::time::sleep(EVERY) => {}
            }
            let Ok(node) = crate::node_key::this_node_id(&engine).await else { continue };
            let Ok(Some(person)) = crate::auth::ownership::node_owner(&engine, &node).await else { continue };
            let pen = pen_here(&engine, &rooms, &seeds, &node, &person).await;
            if let Err(e) = settle(&engine, &rooms, &person, pen.as_ref()).await {
                tracing::debug!(error = %e, "block: looked at again later");
            }
        }
    })
}

/// The pen that signs as the person here: their own, else this device's.
pub(crate) async fn pen_here(engine: &Arc<Engine>, rooms: &crate::rooms::RoomsHost, seeds: &std::path::Path, node: &str, person: &str) -> Option<Writer> {
    if let Ok(c) = crate::owner_signer_capsule::for_owned_node_in(engine, node, seeds.to_owned()).await {
        if let Some(w) = Writer::of(c.local_signer_arc()).await.ok().filter(|w| w.iss() == person) {
            return Some(w);
        }
    }
    rooms.seated_device_pen(person).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u8) -> RowId {
        RowId([n; 32])
    }
    fn press_at(at_ms: u64, stands: bool) -> Press {
        Press { at_ms, stands }
    }

    /// The table of what one device does, by what its person did last.
    #[test]
    fn the_last_act_of_the_person_counts_on_each_device() {
        let none = BTreeSet::new();
        let copy = BTreeSet::from([row(7).hex()]);
        let acts = |presses: Vec<Press>, lifted_at_ms, here: Vec<(RowId, u64, bool)>| Acts { presses, lifted_at_ms, here };
        // Blocked elsewhere; this device was added later, or was not known.
        assert_eq!(acts(vec![press_at(10, true)], 0, vec![]).does(&none), Does::Copies);
        // The row about this device came by itself.
        assert_eq!(acts(vec![press_at(10, true)], 0, vec![(row(1), 10, false)]).does(&none), Does::Nothing);
        // Lifted elsewhere; the copy here is dated after the lift, which came late.
        assert_eq!(acts(vec![press_at(10, false)], 20, vec![(row(7), 30, true)]).does(&copy), Does::Lifts);
        // An old block that a device brings along after it was lifted.
        assert_eq!(acts(vec![press_at(10, true)], 20, vec![(row(1), 10, false)]).does(&none), Does::Lifts);
        assert_eq!(acts(vec![press_at(10, true)], 20, vec![]).does(&none), Does::Nothing);
        // Blocked again after the lift.
        assert_eq!(acts(vec![press_at(10, false), press_at(30, true)], 20, vec![]).does(&none), Does::Copies);
        // A block of an earlier release, before anything was pressed and after a lift.
        assert_eq!(acts(vec![], 0, vec![(row(2), 5, true)]).does(&none), Does::Presses);
        assert_eq!(acts(vec![press_at(10, false)], 20, vec![(row(2), 30, true)]).does(&none), Does::Presses);
        // A copy whose press is not held any more stays as it is.
        assert_eq!(acts(vec![], 0, vec![(row(7), 5, true)]).does(&copy), Does::Nothing);
    }
}
