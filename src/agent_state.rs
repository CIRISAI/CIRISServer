//! **What an agent keeps, the same in every place it runs in** (0.7.11;
//! CIRISAgent#840).
//!
//! The nodes and edges an agent keeps, and its other durable records, are
//! signed rows of its own at `self`, sealed to its keys
//! (`ciris_persist::ask::agent_records`). The brain writes them through
//! persist's `agent_graph_put_node` and its siblings, and the mesh carries them
//! between its owner's nodes as it carries the owner's own. This loop is the
//! rest of it, on a home that runs an agent:
//!
//! - what the owner has yet to state for the home is stated with the owner's
//!   key where it opens here ([`crate::agent_places::settle`]): at the start, on
//!   a [`poke`] (a claim, a device added), and on the loop's own beat while
//!   something is missing;
//! - the agent's graph in this store is brought to the rows that came
//!   (`Engine::agent_graph_sync`), as they come;
//! - the mesh is woken for rows the brain wrote: they go straight to the store,
//!   which the mesh looks at only every so often;
//! - the nodes that changed are listed for the brain, which holds some of what
//!   it read in memory ([`AgentState::changes`]).
//!
//! It keeps nothing of its own: what it needs after a restart is in the rows,
//! and persist holds how far it has read them.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use ciris_persist::{AgentRecordsError, AgentSync, GraphNodeAt};
use serde::Serialize;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::agent_decisions::Heard;
use crate::agent_places;
use crate::gone::persist::prelude::Engine;
use crate::mesh_runtime::MeshRuntime;
use crate::node_lifecycle::{foreground, phase, PassGuard, Phase};
use crate::room_mail::PenSource;
use crate::rooms::RoomsHost;

/// The loop's own beat, where nothing told it to look.
pub const PERIOD: Duration = Duration::from_secs(60);
/// Rows come in bursts: this long after the first, they are read together.
const SETTLES: Duration = Duration::from_millis(500);
/// Between two syncs that look at every record. Versions that were replaced are
/// cleared only by such a one (persist, 24 and 48 hours after).
const FULL_EVERY: Duration = Duration::from_secs(6 * 3600);
/// The same, after a sync that left a record undone.
const FULL_AFTER_FAILED: Duration = Duration::from_secs(600);
/// The owner's key is asked for again this long after it did not open, twice
/// as long each time up to [`PEN_AGAIN_MOST`]: each time is a use of the key
/// store (CIRISServer#1084).
const PEN_AGAIN: Duration = Duration::from_secs(5);
const PEN_AGAIN_MOST: Duration = Duration::from_secs(600);
/// The same, where a row was signed and does not count: each try writes one.
const PEN_AFTER_NOT_COUNTED: Duration = Duration::from_secs(6 * 3600);
/// The most changed nodes kept for the brain. One that has not asked for longer
/// is told to read everything again.
const KEPT: usize = 4096;

/// Numbers every change in the process, so that a number from before a node was
/// started again is never taken for one from after.
static COUNT: AtomicU64 = AtomicU64::new(0);

/// Counts the [`poke`]s: every loop of the process hears each one.
static POKED: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

/// Look now, and ask for the owner's key again: a claim, a device added, a place
/// joined or ended.
pub fn poke() {
    POKED.send_modify(|n| *n += 1);
}

static CURRENT: RwLock<Weak<AgentState>> = RwLock::new(Weak::new());

/// The agent of the node that runs in this process, for the brain. `None` where
/// none runs, and on a node whose key is its agent's too.
#[must_use]
pub fn current() -> Option<Arc<AgentState>> {
    CURRENT.read().unwrap_or_else(PoisonError::into_inner).upgrade()
}

/// The agent's nodes as they change.
struct Seen {
    /// The changes with their numbers, oldest first.
    changed: VecDeque<(u64, GraphNodeAt)>,
    /// A reader that has read less than this reads everything again.
    whole_from: u64,
    /// When something of a former owner's went last.
    other_owner_at: Option<u64>,
    about: About,
}

impl Seen {
    fn new() -> Self {
        let about = About { not_ready: Some("not_synced"), ..About::default() };
        Self { changed: VecDeque::new(), whole_from: COUNT.load(Ordering::Relaxed), other_owner_at: None, about }
    }

    fn note(&mut self, out: &AgentSync) {
        for n in &out.nodes {
            let at = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            self.changed.push_back((at, n.clone()));
        }
        while self.changed.len() > KEPT {
            if let Some((at, _)) = self.changed.pop_front() {
                self.whole_from = at;
            }
        }
        if out.of_another_owner > 0 {
            // Numbered as a change of its own: a reader hears it with the next call,
            // also where no node went with it.
            self.other_owner_at = Some(COUNT.fetch_add(1, Ordering::Relaxed) + 1);
        }
        // A pass that could not read the agent's keys leaves what was known.
        let known = if out.not_ready.is_some() { (0, 0) } else { (self.about.places, self.about.keyless) };
        self.about = About {
            agent: out.agent.clone(),
            not_ready: out.not_ready,
            places: out.places.unwrap_or(known.0),
            keyless: out.keyless.unwrap_or(known.1),
            owner: self.about.owner.take().filter(|_| out.of_another_owner == 0),
        };
    }

    fn since(&self, since: u64) -> Changes {
        let mut nodes: Vec<GraphNodeAt> = Vec::new();
        for (_, n) in self.changed.iter().filter(|(at, _)| *at > since) {
            if !nodes.contains(n) {
                nodes.push(n.clone());
            }
        }
        Changes {
            next: self.changed.back().map_or(self.whole_from, |(at, _)| *at).max(self.other_owner_at.unwrap_or(0)).max(since),
            all: since < self.whole_from,
            nodes,
            of_another_owner: self.other_owner_at.is_some_and(|at| at > since),
            about: self.about.clone(),
        }
    }
}

/// What the last sync said of the agent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct About {
    /// The agent whose records these are. A brain that has not put what it keeps
    /// as this agent does so now: the first time, and after a change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Why nothing is recorded yet, as persist says it (`agent_without_owner`,
    /// `key_record_ended`, `waiting`); `not_synced` before the first sync.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_ready: Option<&'static str>,
    /// The places it runs in, this one among them.
    pub places: u64,
    /// Those of them that cannot read what the others write.
    pub keyless: u64,
    /// The agent's owner, for a brain that keeps things beside these records: what
    /// it kept for one owner is never another's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// What changed since a reader asked last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Changes {
    /// To ask with next time.
    pub next: u64,
    /// `nodes` does not name every change: read again whatever was read before.
    pub all: bool,
    /// The nodes that were written or deleted by another place, each once.
    pub nodes: Vec<GraphNodeAt>,
    /// Somebody else owned the agent when some of what it kept was written, and it
    /// is gone since the reader asked last (persist `AgentSync::of_another_owner`):
    /// what the brain kept beside the records is the former owner's too.
    pub of_another_owner: bool,
    /// The agent, now.
    #[serde(flatten)]
    pub about: About,
}

/// One home's agent.
pub struct AgentState {
    /// The engine that signs as the agent.
    pub(crate) engine: Arc<Engine>,
    /// The key of the node the home is.
    pub(crate) node: String,
    /// The node's mesh, where it has one.
    pub(crate) mesh: Option<Arc<MeshRuntime>>,
    /// When the node was started.
    pub(crate) begun: Instant,
    /// What is decided once for all places ([`crate::agent_decisions`]).
    pub(crate) heard: tokio::sync::Mutex<Heard>,
    seen: Mutex<Seen>,
}

impl AgentState {
    /// The agent of the home whose engine and node key these are, on the node's
    /// own `mesh`.
    #[must_use]
    pub fn new(engine: Arc<Engine>, node: String, mesh: Option<Arc<MeshRuntime>>) -> Self {
        Self { engine, node, mesh, begun: Instant::now(), heard: Default::default(), seen: Mutex::new(Seen::new()) }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What other places changed since `since`, the [`Changes::next`] of the
    /// call before (0 for the first).
    #[must_use]
    pub fn changes(&self, since: u64) -> Changes {
        self.seen().since(since)
    }

    /// What the last sync said of the agent.
    pub(crate) fn about(&self) -> About {
        self.seen().about.clone()
    }

    /// Bring this store's graph to the agent's rows.
    ///
    /// # Errors
    /// Persist's; the next call reads from the same place.
    pub async fn sync(&self, full: bool) -> Result<AgentSync, AgentRecordsError> {
        let out = self.engine.agent_graph_sync(full).await?;
        let (was, is) = {
            let mut seen = self.seen();
            let was = seen.about.clone();
            seen.note(&out);
            (was, seen.about.clone())
        };
        if is.agent.is_some() && is.owner.is_none() {
            // Read where it is not known, and again when something of another
            // owner's went or the agent's places are looked at.
            if let Ok(Some(at)) = agent_places::here(&self.engine).await {
                self.seen().about.owner = at.owner;
            }
        }
        if (was.agent, was.not_ready, was.places, was.keyless) != (is.agent.clone(), is.not_ready, is.places, is.keyless) {
            tracing::info!(agent = is.agent.as_deref().unwrap_or("-"), not_ready = is.not_ready.unwrap_or("-"),
                places = is.places, keyless = is.keyless, "agent state: the agent and the places it runs in");
        }
        if out.shown + out.deleted + out.taken_over + out.given + out.failed > 0 {
            tracing::info!(shown = out.shown, deleted = out.deleted, taken_over = out.taken_over, given = out.given,
                failed = out.failed, sealed = out.sealed, unrecorded = out.unrecorded, more = out.more,
                "agent state: brought to its rows");
        }
        Ok(out)
    }

    /// State what the owner has yet to state for this home, with their key where
    /// it opens here.
    async fn settle(&self, owner: &mut OwnersKey, pens: &PenSource, rooms: &RoomsHost) {
        let owed = match agent_places::here(&self.engine).await {
            Ok(Some(at)) => agent_places::owed(&self.engine, &self.node, &at).await,
            Ok(None) => Ok(Vec::new()),
            Err(e) => Err(e),
        };
        let done = match owed {
            Ok(owed) if owed.is_empty() => Ok(()),
            Ok(_) => match pens.open(rooms).await {
                Ok(pen) => agent_places::settle(&self.engine, &self.node, pen.signer()).await.map(|_| ()),
                Err(why) => Err(agent_places::Refusal::Failed(format!("the owner's key does not open here: {why}"))),
            },
            Err(e) => Err(e),
        };
        owner.tried(done);
    }

    /// Run the loop until `stop` turns true.
    #[must_use]
    pub fn spawn(
        self: Arc<Self>,
        pens: PenSource,
        rooms: RoomsHost,
        stop: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&self);
        if let Some(mesh) = self.mesh.clone() {
            crate::workload::spawn_loop("agent_rows", wake_the_mesh(mesh, stop.clone()));
        }
        crate::workload::spawn_loop("agent_state", self.run(pens, rooms, stop))
    }

    async fn run(self: Arc<Self>, pens: PenSource, rooms: RoomsHost, mut stop: watch::Receiver<bool>) {
        self.hear_others().await;
        tracing::info!(node = %self.node, "agent state loop started");
        let mut schedule = crate::loop_cadence::Cadence::new("agent_state", PERIOD);
        let mut poked = POKED.subscribe();
        let mut came: Option<watch::Receiver<u64>> = None;
        let mut owner = OwnersKey::default();
        let mut full_at = Instant::now();
        while !*stop.borrow() {
            if came.is_none() {
                if let Some(mesh) = &self.mesh {
                    came = mesh.rows_admitted().await;
                }
            }
            // What woke it decides whether the owner's words are looked at too:
            // rows come all day, and those need no look at each.
            let look = tokio::select! {
                () = schedule.tick() => true,
                () = owner.due() => true,
                r = poked.changed() => {
                    owner = OwnersKey::default();
                    r.is_ok()
                }
                r = arrival(&mut came) => {
                    if !r {
                        came = None;
                        continue;
                    }
                    false
                }
                r = stop.changed() => {
                    if r.is_err() { break; }
                    continue;
                }
            };
            tokio::select! {
                () = foreground() => {}
                _ = stop.changed() => continue,
            }
            let _pass = PassGuard::begin();
            if look {
                self.seen().about.owner = None;
            }
            if look && owner.is_due() {
                self.settle(&mut owner, &pens, &rooms).await;
            }
            let mut full = Instant::now() >= full_at;
            loop {
                let begun = Instant::now();
                let more = match self.sync(full).await {
                    Ok(out) => {
                        if full {
                            full_at = Instant::now() + FULL_EVERY;
                        }
                        if out.failed > 0 {
                            schedule.pass_failed();
                            full_at = full_at.min(Instant::now() + FULL_AFTER_FAILED);
                        }
                        out.more
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "agent state: the graph was not brought to the agent's rows; the next pass goes on from there");
                        schedule.pass_failed();
                        false
                    }
                };
                full = false;
                // As long off as on: the first catch-up of a large memory leaves
                // half the time to whoever else uses the store.
                tokio::select! {
                    () = tokio::time::sleep(begun.elapsed().min(PERIOD)) => {}
                    _ = stop.changed() => break,
                }
                // Backgrounded, the rest waits: the beat that came due meanwhile
                // brings it as soon as the app is back.
                if !more || phase() != Phase::Foreground {
                    break;
                }
            }
        }
        tracing::info!(node = %self.node, "agent state loop stopped");
    }
}

/// Rows came in, and the burst is over. `false` once the mesh stopped. Never
/// ready where there is no mesh.
async fn arrival(came: &mut Option<watch::Receiver<u64>>) -> bool {
    let Some(came) = came else { return std::future::pending().await };
    if came.changed().await.is_err() {
        return false;
    }
    tokio::time::sleep(SETTLES).await;
    came.borrow_and_update();
    true
}

/// Tell `mesh` of the rows of an agent's that this process wrote.
async fn wake_the_mesh(mesh: Arc<MeshRuntime>, mut stop: watch::Receiver<bool>) {
    let mut written = ciris_persist::agent_rows_written();
    loop {
        tokio::select! {
            r = written.changed() => if r.is_err() { break },
            r = stop.changed() => {
                if r.is_err() || *stop.borrow() { break; }
                continue;
            }
        }
        tokio::time::sleep(SETTLES).await;
        written.borrow_and_update();
        mesh.store_changed().await;
    }
}

/// When the owner's key is asked for next.
#[derive(Default)]
struct OwnersKey {
    /// `None`: now, or as soon as something is owed.
    next: Option<Instant>,
    wait: Duration,
    /// What was logged last, once each.
    said: Option<String>,
}

impl OwnersKey {
    fn is_due(&self) -> bool {
        self.is_due_at(Instant::now())
    }

    fn is_due_at(&self, now: Instant) -> bool {
        self.next.is_none_or(|at| now >= at)
    }

    /// Ready when a try that failed is due again.
    async fn due(&self) {
        match self.next {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    fn tried(&mut self, done: Result<(), agent_places::Refusal>) {
        let Err(why) = done else {
            *self = Self::default();
            return;
        };
        self.wait = if why.wrote() {
            PEN_AFTER_NOT_COUNTED
        } else {
            (self.wait * 2).clamp(PEN_AGAIN, PEN_AGAIN_MOST)
        };
        self.next = Some(Instant::now() + self.wait);
        let why = why.to_string();
        if self.said.as_deref() != Some(&why) {
            tracing::info!(why = %why, again_in_secs = self.wait.as_secs(),
                "agent state: the owner has yet to state something for the agent on this device, and it was not stated now");
            self.said = Some(why);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_persist::graph::types::GraphScope;

    fn node(id: &str) -> GraphNodeAt {
        GraphNodeAt { scope: GraphScope::Local, node_id: id.to_owned() }
    }

    /// The owner's key is not asked for at every beat, and a row that does not
    /// count is not written again soon.
    #[test]
    fn the_owners_key_is_asked_for_less_and_less_often() {
        let mut key = OwnersKey::default();
        assert!(key.is_due(), "at the start");
        let mut waits = Vec::new();
        for _ in 0..9 {
            key.tried(Err(agent_places::Refusal::Failed("closed".into())));
            assert!(!key.is_due());
            assert!(key.is_due_at(Instant::now() + key.wait));
            waits.push(key.wait.as_secs());
        }
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 600, 600]);
        key.tried(Err(agent_places::Refusal::NotCounted("row".into())));
        assert_eq!(key.wait, PEN_AFTER_NOT_COUNTED);
        key.tried(Ok(()));
        assert!(key.is_due(), "nothing is missing: what is missing next is stated at once");
    }

    /// A reader gets each change once, and is told where it missed some.
    #[test]
    fn a_reader_is_told_of_each_change_and_of_what_it_missed() {
        let mut seen = Seen::new();
        assert_eq!(seen.about.not_ready, Some("not_synced"));
        let begun = seen.whole_from;
        let some = |ids: &[&str]| AgentSync {
            agent: Some("urn:agent".into()),
            nodes: ids.iter().map(|id| node(id)).collect(),
            places: Some(2),
            keyless: Some(0),
            ..AgentSync::default()
        };
        seen.note(&some(&["a", "b", "a"]));
        let first = seen.since(begun);
        assert_eq!((first.all, first.nodes), (false, vec![node("a"), node("b")]), "each once");
        assert_eq!((first.about.agent.as_deref(), first.about.places), (Some("urn:agent"), 2));
        assert_eq!(seen.since(first.next).nodes, []);
        // One pass wrote a node and could not read the agent's keys after that.
        seen.note(&AgentSync { places: None, keyless: None, failed: 1, ..some(&["c"]) });
        assert_eq!(seen.since(first.next).nodes, [node("c")]);
        assert_eq!(seen.about.places, 2, "as far as is known");

        let many: Vec<String> = (0..KEPT).map(|n| format!("n{n}")).collect();
        seen.note(&some(&many.iter().map(String::as_str).collect::<Vec<_>>()));
        assert_eq!(seen.changed.len(), KEPT);
        assert!(seen.since(first.next).all, "\"c\" is no longer in the list");
        assert!(!seen.since(seen.whole_from).all);
        // The node was started again: numbers from before it say nothing of it.
        assert!(Seen::new().since(first.next).all);
        // What a former owner's agent kept goes, and the brain hears so once.
        let before = seen.since(0).next;
        assert!(!seen.since(before).of_another_owner);
        seen.about.owner = Some("urn:alice".into());
        seen.note(&AgentSync { of_another_owner: 3, ..some(&[]) });
        let told = seen.since(before);
        assert!(told.of_another_owner && told.nodes.is_empty() && told.about.owner.is_none());
        assert!(!seen.since(told.next).of_another_owner, "once");
        // An agent that nobody owns has no records, and so no places.
        seen.note(&AgentSync { not_ready: Some("agent_without_owner"), ..AgentSync::default() });
        assert_eq!((seen.about.agent.as_deref(), seen.about.places), (None, 0));
    }
}
