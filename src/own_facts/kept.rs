//! **Own facts that are asked for without waiting**: read from the store at the start
//! and held, each change written behind it. What was one file each until 0.7.13.
//!
//! A change is held at once and is in the store some milliseconds later; a clean stop
//! waits for the last ([`Kept::written`]). One that cannot be written holds until the
//! node stops, and is tried again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use super::OwnFacts;

/// The removals of own devices a press began.
pub const DEVICE_REMOVALS: &str = "device_removals";
/// The refusals this device wrote because another one of its person's has them
/// ([`crate::block_everywhere`]), by row id.
pub const BLOCK_COPIES: &str = "block_copies";
/// What the owner said of an agent's traces on a node that their key is not on, by the
/// agent's key, until they sign it ([`crate::traces::share::ask_owner`]).
pub const CONSENT_ASKED: &str = "consent_asked";
/// The calls that are over.
pub const CALLS_OVER: &str = "calls_over";
/// The owner each node key was last confirmed to have.
pub const LAST_OWNERS: &str = "owner_last_confirmed";
/// When build rows arrived.
pub const ARRIVALS: &str = "registry_arrivals";
/// A phone this gateway wakes, by its node.
pub const PHONE: &str = "phone";
/// A proposed trust root, by its object id.
pub const PROPOSAL: &str = "trust_root_proposal";
/// A message a push spoke of and that is not here yet, by its room.
pub const WAITING: &str = "waiting_message";
/// The accord holder's keys a person signed with on this device, by the person
/// ([`crate::accord_waiting::holder_keys_of`]).
pub const HOLDER_KEYS: &str = "holder_keys";
/// The key of a kind that has one fact.
pub const ALL: &str = "all";

const KINDS: [&str; 10] = [HOLDER_KEYS, DEVICE_REMOVALS, BLOCK_COPIES, CONSENT_ASKED, CALLS_OVER, LAST_OWNERS, ARRIVALS, PHONE, PROPOSAL, WAITING];
/// A write that failed is tried again after this.
const AGAIN: Duration = Duration::from_secs(5);

type Key = (String, String);
type Held = Arc<Mutex<BTreeMap<Key, Value>>>;

enum Job {
    /// Bring the store up to what is held under this key.
    Write(Key),
    /// Everything before this is written.
    Said(oneshot::Sender<()>),
}

/// The facts held.
#[derive(Clone, Default)]
pub struct Kept {
    held: Held,
    /// `None`: they live only as long as this.
    jobs: Option<mpsc::UnboundedSender<Job>>,
}

fn lock(h: &Held) -> std::sync::MutexGuard<'_, BTreeMap<Key, Value>> {
    h.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn bring_up(facts: &OwnFacts, held: &Held, (what, key): &Key) {
    loop {
        let now = lock(held).get(&(what.clone(), key.clone())).cloned();
        let done = match now {
            Some(v) => facts.put(what, key, &v).await,
            None => facts.delete(what, key).await,
        };
        match done {
            Ok(()) => return,
            Err(e) => tracing::warn!(what = %what, error = %e, "own facts: a change is not in the store yet; tried again"),
        }
        tokio::time::sleep(AGAIN).await;
    }
}

impl Kept {
    /// What `facts` holds.
    ///
    /// # Errors
    /// The store does not open or read.
    pub async fn open(facts: Arc<OwnFacts>) -> Result<Self, String> {
        let mut all = BTreeMap::new();
        for what in KINDS {
            for (key, v) in facts.all::<Value>(what).await? {
                all.insert((what.to_owned(), key), v);
            }
        }
        let held: Held = Arc::new(Mutex::new(all));
        let (jobs, mut todo) = mpsc::unbounded_channel();
        let of = Arc::clone(&held);
        tokio::spawn(async move {
            while let Some(job) = todo.recv().await {
                match job {
                    Job::Write(key) => bring_up(&facts, &of, &key).await,
                    Job::Said(done) => drop(done.send(())),
                }
            }
        });
        Ok(Self { held, jobs: Some(jobs) })
    }

    /// The fact; one that does not read is none.
    #[must_use]
    pub fn get<T: DeserializeOwned>(&self, what: &str, key: &str) -> Option<T> {
        let v = lock(&self.held).get(&(what.to_owned(), key.to_owned())).cloned()?;
        serde_json::from_value(v).map_err(|e| tracing::warn!(what, error = %e, "own facts: one does not read")).ok()
    }

    /// Every fact of the kind, by its key.
    #[must_use]
    pub fn all<T: DeserializeOwned>(&self, what: &str) -> Vec<(String, T)> {
        let of: Vec<(String, Value)> = lock(&self.held).iter().filter(|((w, _), _)| w == what).map(|((_, k), v)| (k.clone(), v.clone())).collect();
        of.into_iter().filter_map(|(k, v)| Some((k, serde_json::from_value(v).ok()?))).collect()
    }

    fn write(&self, key: Key) {
        if let Some(j) = &self.jobs {
            let _ = j.send(Job::Write(key));
        }
    }

    pub fn put<T: Serialize>(&self, what: &str, key: &str, fact: &T) {
        match serde_json::to_value(fact) {
            Ok(v) => {
                let k = (what.to_owned(), key.to_owned());
                lock(&self.held).insert(k.clone(), v);
                self.write(k);
            }
            Err(e) => tracing::warn!(what, error = %e, "own facts: one can't be written down"),
        }
    }

    pub fn delete(&self, what: &str, key: &str) {
        let k = (what.to_owned(), key.to_owned());
        if lock(&self.held).remove(&k).is_some() {
            self.write(k);
        }
    }

    /// Resolves when every change so far is in the store.
    pub async fn written(&self) {
        let Some(j) = &self.jobs else { return };
        let (done, said) = oneshot::channel();
        if j.send(Job::Said(done)).is_ok() {
            let _ = said.await;
        }
    }

    fn has(&self, what: &str, key: &str) -> bool {
        lock(&self.held).contains_key(&(what.to_owned(), key.to_owned()))
    }

    /// Take in the files of 0.7.13 and before, and remove each once it is in the
    /// store. What the store holds already is newer than a file. One that does not
    /// read stays where it is.
    pub async fn take_in_files(&self, home: &Path, data_dir: &Path) {
        let mut taken: Vec<PathBuf> = Vec::new();
        let read = |p: &Path| serde_json::from_slice::<Value>(&std::fs::read(p).ok()?).map_err(|e| tracing::warn!(file = %p.display(), error = %e, "own facts: a file of an earlier version does not read; left as it is")).ok();
        for (p, what) in [
            (home.join("calls_over.json"), CALLS_OVER),
            (home.join("owner_last_confirmed.json"), LAST_OWNERS),
            (data_dir.join("registry_arrivals.json"), ARRIVALS),
        ] {
            if let Some(v) = read(&p) {
                if !self.has(what, ALL) {
                    self.put(what, ALL, &v);
                }
                taken.push(p);
            }
        }
        // 0.7.10 and earlier wrote this one to `CIRIS_HOME`, which need not be the
        // node's home.
        let mut open: Vec<Value> = self.get(DEVICE_REMOVALS, ALL).unwrap_or_default();
        let earlier = std::env::var_os("CIRIS_HOME").map(PathBuf::from);
        let before = open.len();
        for p in std::iter::once(home.to_path_buf()).chain(earlier).map(|h| h.join("device_removals.json")) {
            if let Some(Value::Array(of)) = read(&p) {
                open.extend(of);
                if !taken.contains(&p) {
                    taken.push(p);
                }
            }
        }
        if open.len() > before {
            self.put(DEVICE_REMOVALS, ALL, &open);
        }
        for (dir, what, named, inner) in [
            (home.join("modules/notify/phones"), PHONE, "node", Some("phone")),
            (home.join("ceremony/proposals"), PROPOSAL, "object_id", None),
        ] {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")) {
                let Some(v) = read(&e.path()) else { continue };
                let (Some(key), Some(fact)) = (v[named].as_str(), inner.map_or(Some(&v), |i| v.get(i))) else { continue };
                if !self.has(what, key) {
                    self.put(what, key, fact);
                }
                taken.push(e.path());
            }
        }
        if taken.is_empty() {
            return;
        }
        self.written().await;
        let n = taken.len();
        for p in taken {
            if let Err(e) = std::fs::remove_file(&p) {
                tracing::warn!(file = %p.display(), error = %e, "own facts: a file that is in the store now could not be removed");
            }
        }
        tracing::info!(files = n, "own facts: what earlier versions kept in files lies in the store now");
    }
}

static HERE: RwLock<Option<Kept>> = RwLock::new(None);

/// Those of this process's node. Before [`install`], and in a test that has none: a
/// set that lives only as long as the process.
#[must_use]
pub fn here() -> Kept {
    if let Some(k) = HERE.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
        return k.clone();
    }
    HERE.write().unwrap_or_else(PoisonError::into_inner).get_or_insert_with(Kept::default).clone()
}

/// This process's node keeps them in `facts`.
///
/// # Errors
/// The store does not open or read: then nothing would be known of what was kept.
pub async fn install(facts: Arc<OwnFacts>, home: &Path, data_dir: &Path) -> Result<(), String> {
    let kept = Kept::open(facts).await?;
    kept.take_in_files(home, data_dir).await;
    // An app starts its node again in one process, perhaps after a "Start over": the
    // facts are those of the store that is open now.
    *HERE.write().unwrap_or_else(PoisonError::into_inner) = Some(kept);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_held_at_once_and_what_does_not_read_is_none() {
        let k = Kept::default();
        k.put(CALLS_OVER, ALL, &vec!["a", "b"]);
        k.put(PHONE, "n1", &7);
        k.put(PHONE, "n2", &8);
        assert_eq!(k.get::<Vec<String>>(CALLS_OVER, ALL).unwrap(), ["a", "b"]);
        assert_eq!(k.get::<u32>(CALLS_OVER, ALL), None);
        assert_eq!(k.all::<u32>(PHONE), [("n1".to_owned(), 7), ("n2".to_owned(), 8)]);
        k.delete(PHONE, "n1");
        assert_eq!(k.all::<u32>(PHONE).len(), 1);
    }
}
