//! 0.7.7: **identical reads that are open together are computed once, and a
//! reading of the store is kept while the store stands still.**
//!
//! A person's phone asked for its room list again every ten seconds while the
//! last answer was still being worked out, up to 31 requests at once, and each
//! of them read the whole list for itself. Two things here end that:
//!
//! * [`SharedReads`]: one computation for every caller that asks the same thing
//!   at the same time. The callers wait for one answer; a caller that goes away
//!   does not stop it for the others, and when the last one goes it stops.
//! * [`KeptReadings`]: an answer that is a function of the store's statements
//!   and of nothing else, kept until a statement changes.
//!
//! # Never an answer older than the question
//!
//! A person who founded a room and then reads the list must find the room in
//! it. So a caller joins a computation that has begun only when nothing has
//! changed since it began: the store's generation (persist
//! `edition2_generation`: a new random token at every change, written in that
//! change's own transaction) and this process's count of its other changes
//! ([`changed`]). Otherwise the caller waits for the next computation, which
//! begins when the running one ends. All later callers wait for that same one,
//! so at most one computation of a question runs, whatever is asked.
//!
//! # Who shares
//!
//! The caller's own right to read is checked before it gets here, for every
//! caller by itself. The question ([`Question`]) names the route, what is asked
//! of it, the owner, and the rights of the session: two owners, or a session
//! and a delegate of it, never share.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use axum::body::Bytes;
use axum::extract::Request;
use axum::http::response::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use ciris_persist::ask::person::{Contact, ContactEnds};
use ciris_persist::ask::seats;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::prelude::Engine;
use futures_util::future::{BoxFuture, FutureExt as _, Shared, WeakShared};

use crate::contacts_chat::Owner;

/// What an answer was read from: the store's generation token and this
/// process's count of changes that are no statement of the store.
pub type State = ([u8; 16], u64);

static CHANGES: AtomicU64 = AtomicU64::new(0);

/// Something a list shows changed, and it is no statement of the store: a
/// label, a mark kept on this device, a call joined, a request that moved on.
/// (A changed statement says so by itself: the store's generation.)
pub fn changed() {
    CHANGES.fetch_add(1, Ordering::SeqCst);
}

/// The state now. `None`: the store cannot say (it keeps no generation, or did
/// not answer), and nothing is joined or kept on it.
pub async fn state_of<D>(dir: &D) -> Option<State>
where
    D: FederationDirectory + ?Sized,
{
    let changes = CHANGES.load(Ordering::SeqCst);
    let generation = dir.edition2_generation().await.ok().flatten()?;
    Some((generation.token, changes))
}

/// Every request that may have changed something counts as a change once it is
/// done, before its answer leaves: whoever reads after it reads anew.
pub async fn count_writes(req: Request, next: Next) -> Response {
    let reads = req.method().is_safe();
    let answer = next.run(req).await;
    if !reads {
        changed();
    }
    answer
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a computation ended with: its answer, or the words of its panic.
type Ended<V> = Result<V, Arc<str>>;
type Computation<V> = BoxFuture<'static, Ended<V>>;

/// Where a computation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Began {
    /// It waits for its turn: it reads everything after whoever joins it now.
    NotYet,
    /// It began in this state (`None`: the store could not say).
    In(Option<State>),
}

impl Began {
    /// Whether a caller who finds the state `now` may take its answer.
    fn answers(self, now: Option<State>) -> bool {
        match self {
            Self::NotYet => true,
            Self::In(then) => then.is_some() && then == now,
        }
    }
}

struct Run<V> {
    id: u64,
    began: Began,
    /// Weak: the callers alone keep a computation going.
    answer: WeakShared<Computation<V>>,
}

/// The computations of one question: at most one runs and one waits.
struct Line<V> {
    /// Held by the one that runs.
    turn: Arc<tokio::sync::Mutex<()>>,
    runs: Vec<Run<V>>,
}

impl<V> Default for Line<V> {
    fn default() -> Self {
        Self { turn: Arc::default(), runs: Vec::new() }
    }
}

type Lines<K, V> = Arc<Mutex<HashMap<K, Line<V>>>>;

/// One computation for identical questions that are open together (see the
/// module's words).
pub struct SharedReads<K, V> {
    lines: Lines<K, V>,
    ids: AtomicU64,
}

impl<K, V> Default for SharedReads<K, V> {
    fn default() -> Self {
        Self { lines: Arc::default(), ids: AtomicU64::new(0) }
    }
}

impl<K, V> SharedReads<K, V>
where
    K: Clone + Eq + Hash + Send + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// The answer to `question`: of the computation that is open for it, where
    /// that one may answer this caller, else of `compute`, begun when no other
    /// computation of the question runs. `state` reads the state now.
    ///
    /// # Panics
    /// Where the computation panicked: in every caller that waited for it, with
    /// its words.
    pub async fn ask<S, SF, C, CF>(&self, question: K, state: S, compute: C) -> V
    where
        S: Fn() -> SF + Send + 'static,
        SF: Future<Output = Option<State>> + Send + 'static,
        C: FnOnce() -> CF + Send + 'static,
        CF: Future<Output = V> + Send + 'static,
    {
        let reading = state();
        let now = reading.await;
        match self.open(question, now, state, compute).await {
            Ok(answer) => answer,
            Err(words) => panic!("a shared read panicked: {words}"),
        }
    }

    fn open<S, SF, C, CF>(&self, question: K, now: Option<State>, state: S, compute: C) -> Shared<Computation<V>>
    where
        S: Fn() -> SF + Send + 'static,
        SF: Future<Output = Option<State>> + Send + 'static,
        C: FnOnce() -> CF + Send + 'static,
        CF: Future<Output = V> + Send + 'static,
    {
        // What is upgraded below is let go after the lock (it is declared
        // before it): a computation whose last caller has just gone is dropped
        // by whoever holds it last.
        let mut seen: Vec<Shared<Computation<V>>> = Vec::new();
        let mut lines = lock(&self.lines);
        lines.retain(|_, line| {
            line.runs.retain(|run| match run.answer.upgrade() {
                Some(open) => {
                    seen.push(open);
                    true
                }
                None => false,
            });
            !line.runs.is_empty()
        });
        let line = lines.entry(question.clone()).or_default();
        let joined = line.runs.iter().filter(|run| run.began.answers(now)).find_map(|run| run.answer.upgrade());
        if let Some(open) = joined {
            return open;
        }
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let turn = Arc::clone(&line.turn);
        let lines_of_run = Arc::clone(&self.lines);
        let work = async move {
            let _turn = turn.lock_owned().await;
            let reading = state();
            let then = reading.await;
            // Said before anything is read: whoever joined until here joined a
            // computation that had read nothing yet.
            if let Some(run) =
                lock(&lines_of_run).get_mut(&question).and_then(|l| l.runs.iter_mut().find(|run| run.id == id))
            {
                run.began = Began::In(then);
            }
            compute().await
        };
        // A panic is caught here and told to every caller: the shared future
        // wakes nobody when it is the one that panics.
        let open = AssertUnwindSafe(work)
            .catch_unwind()
            .map(|r| r.map_err(|p| Arc::from(words_of(&*p))))
            .boxed()
            .shared();
        if let Some(answer) = open.downgrade() {
            line.runs.push(Run { id, began: Began::NotYet, answer });
        }
        open
    }
}

fn words_of(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "a panic with no message".to_owned())
}

/// What is asked, and with which rights.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    /// The route.
    route: &'static str,
    /// What is asked of it (the room of a room's messages; empty for a list).
    of: String,
    /// The person the answer is for, and the node.
    owner: String,
    node: String,
    /// The session's role, permissions, delegate and the delegate's limits.
    rights: String,
}

impl Question {
    /// The question `route` asked by `owner`.
    pub(crate) fn by(owner: &Owner, route: &'static str, of: &str) -> Self {
        let c = &owner.caller;
        Self {
            route,
            of: of.to_owned(),
            owner: owner.key_id.clone(),
            node: owner.node_key_id.clone(),
            rights: format!("{:?} {:?} {:?} {:?}", c.role, c.permissions, c.actor, c.constraints),
        }
    }

    /// The question of a route that asks nobody who they are: it answers every
    /// caller it takes the same.
    pub(crate) fn of_the_node(route: &'static str, node: &str) -> Self {
        Self { route, of: String::new(), owner: String::new(), node: node.to_owned(), rights: String::new() }
    }
}

/// An answer several callers are given.
type Told = Arc<(Parts, Bytes)>;

/// The list routes' shared computations.
#[derive(Default)]
pub struct SharedAnswers(SharedReads<Question, Told>);

impl SharedAnswers {
    /// Answer `question` with what `compute` answers, computed once for every
    /// caller that asks it now. The caller's own right to ask was checked
    /// before. `compute` only reads.
    pub(crate) async fn answer<C, CF>(
        &self,
        engine: &Arc<Engine>,
        question: Question,
        compute: C,
    ) -> Response
    where
        C: FnOnce() -> CF + Send + 'static,
        CF: Future<Output = Response> + Send + 'static,
    {
        let of_state = Arc::clone(engine);
        let state = move || {
            let engine = Arc::clone(&of_state);
            async move { state_of(engine.federation_directory().as_ref()).await }
        };
        let told = self
            .0
            .ask(question, state, move || async move {
                let (parts, body) = compute().await.into_parts();
                match axum::body::to_bytes(body, usize::MAX).await {
                    Ok(bytes) => Arc::new((parts, bytes)),
                    // A list is built whole before it is sent, so its body
                    // cannot fail; a caller is never given half of one.
                    Err(e) => panic!("the answer's body: {e}"),
                }
            })
            .await;
        Response::from_parts(told.0.clone(), axum::body::Body::from(told.1.clone()))
    }
}

/// `answer` with an `ETag`: the hash of the very bytes it answers. An answer
/// that differs in anything (a name, a hold, a word opened since) has another,
/// so a client that holds the bytes may be told so without them. Only a
/// success is tagged.
pub(crate) async fn tagged(answer: Response) -> Response {
    use sha2::Digest as _;
    if answer.status() != StatusCode::OK {
        return answer;
    }
    let (mut parts, body) = answer.into_parts();
    let bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(b) => b,
        Err(e) => panic!("the answer's body: {e}"),
    };
    let tag = format!("\"{}\"", hex::encode(&sha2::Sha256::digest(&bytes)[..16]));
    if let Ok(tag) = HeaderValue::from_str(&tag) {
        parts.headers.insert(header::ETAG, tag);
    }
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// `answer`, or a bare 304 where the request says (`If-None-Match`) that its
/// caller holds just that answer.
pub(crate) fn unless_held(asked: &HeaderMap, answer: Response) -> Response {
    let Some(tag) = answer.headers().get(header::ETAG).cloned() else { return answer };
    let is_it = |t: &str| t == "*" || tag.to_str().is_ok_and(|tag| t.strip_prefix("W/").unwrap_or(t) == tag);
    let held = asked
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| is_it(t.trim()));
    if !held {
        return answer;
    }
    let mut same = Response::new(axum::body::Body::empty());
    *same.status_mut() = StatusCode::NOT_MODIFIED;
    same.headers_mut().insert(header::ETAG, tag);
    same
}

/// How many readings are kept at most (one per node, person or room asked
/// about). Past it all are dropped and read again as they are asked.
const READINGS_MAX: usize = 512;

/// Readings that are a function of the store's statements and nothing else,
/// each kept until a statement changes, and read once for all who ask at the
/// same time.
///
/// What changes a kept answer is exactly the store's generation token: it is
/// new after every change of a statement and never comes back, and it is read
/// BEFORE the reading begins. So an answer is found only by who asks in the
/// very state it was read in. A reading that needs the clock, a key of this
/// device or a mark kept beside the statements does not belong here.
pub struct KeptReadings<V> {
    kept: Mutex<HashMap<String, KeptAt<V>>>,
}

/// The token a reading was made at, and the reading once it is made.
type KeptAt<V> = ([u8; 16], Arc<tokio::sync::OnceCell<V>>);

impl<V> Default for KeptReadings<V> {
    fn default() -> Self {
        Self { kept: Mutex::default() }
    }
}

impl<V: Clone> KeptReadings<V> {
    /// The reading of `of`, which `read` makes where none is kept for the
    /// store as it is. A failure is never kept.
    ///
    /// # Errors
    /// Those of `read`.
    pub async fn get<D, F, E>(&self, dir: &D, of: &str, read: F) -> Result<V, E>
    where
        D: FederationDirectory + ?Sized,
        F: Future<Output = Result<V, E>>,
    {
        let Some((token, _)) = state_of(dir).await else { return read.await };
        self.at(token, of, read).await
    }

    async fn at<F, E>(&self, token: [u8; 16], of: &str, read: F) -> Result<V, E>
    where
        F: Future<Output = Result<V, E>>,
    {
        let cell = {
            let mut kept = lock(&self.kept);
            match kept.get(of) {
                Some((t, cell)) if *t == token => Arc::clone(cell),
                _ => {
                    if kept.len() >= READINGS_MAX && !kept.contains_key(of) {
                        kept.clear();
                    }
                    let cell = Arc::<tokio::sync::OnceCell<V>>::default();
                    kept.insert(of.to_owned(), (token, Arc::clone(&cell)));
                    cell
                }
            }
        };
        cell.get_or_try_init(|| read).await.cloned()
    }
}

/// Persist's `person::contacts_of`, kept: the contacts list asks it for the
/// owner and for everybody who added them.
///
/// # Errors
/// Persist's, in words.
pub(crate) async fn contacts_of<D>(dir: &D, person: &str) -> Result<Arc<Vec<Contact>>, String>
where
    D: FederationDirectory + ?Sized,
{
    static KEPT: LazyLock<KeptReadings<Arc<Vec<Contact>>>> = LazyLock::new(KeptReadings::default);
    let whom = person.to_owned();
    let read = async {
        ciris_persist::ask::person::contacts_of(dir, &whom).await.map(Arc::new).map_err(|e| e.to_string())
    };
    KEPT.get(dir, person, read).await
}

/// Persist's `Engine::contact_ends`, kept: the catch-up pass asks it every 20
/// seconds. One in which persist could not judge a row is not kept.
///
/// # Errors
/// Persist's, in words.
pub(crate) async fn contact_ends_of(engine: &Engine, person: &str) -> Result<Arc<ContactEnds>, String> {
    static KEPT: LazyLock<KeptReadings<Arc<ContactEnds>>> = LazyLock::new(KeptReadings::default);
    let whom = person.to_owned();
    // `Err(Ok(ends))`: ends that are not to be kept.
    let read = async {
        match engine.contact_ends(&whom).await.map(Arc::new) {
            Ok(ends) if ends.failed.is_empty() => Ok(ends),
            Ok(ends) => Err(Ok(ends)),
            Err(e) => Err(Err(e.to_string())),
        }
    };
    KEPT.get(engine.federation_directory().as_ref(), person, read).await.or_else(|unkept| unkept)
}

/// The rooms persist seats `person` in by their own key (`seats::rooms_of`),
/// as group ids, kept: the room list, the notes and the drive ask it at every
/// read. A room that waits for a row is left out, and the row's arrival is a
/// change of the store; where the store failed on a room, the list is given
/// without it and is not kept.
///
/// # Errors
/// Persist's, in words.
pub(crate) async fn public_rooms_of<D>(dir: &D, person: &str) -> Result<Arc<Vec<String>>, String>
where
    D: FederationDirectory + ?Sized,
{
    static KEPT: LazyLock<KeptReadings<Arc<Vec<String>>>> = LazyLock::new(KeptReadings::default);
    let whom = person.to_owned();
    // `Err(Ok(list))`: a list that is not to be kept.
    let read = async {
        let read = match seats::rooms_of(dir, &whom).await {
            Ok(read) => read,
            Err(e) => return Err(Err(e.to_string())),
        };
        let list = Arc::new(read.rooms.iter().map(|r| seats::group_text(&r.group)).collect::<Vec<_>>());
        let failed =
            read.undecided.iter().any(|(_, e)| matches!(e, seats::AskError::Directory(_) | seats::AskError::Gather(_)));
        if failed { Err(Ok(list)) } else { Ok(list) }
    };
    KEPT.get(dir, person, read).await.or_else(|unkept| unkept)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    /// A computation the test lets end, and what became of it.
    #[derive(Default)]
    struct Probe {
        begun: AtomicUsize,
        dropped: AtomicUsize,
        go: Notify,
    }

    /// Counts a computation that was dropped before its end.
    struct Leaves(Arc<Probe>, bool);
    impl Drop for Leaves {
        fn drop(&mut self) {
            if !self.1 {
                self.0.dropped.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    type Reads = Arc<SharedReads<&'static str, usize>>;
    type Now = Arc<Mutex<Option<State>>>;

    fn at(n: u8) -> Now {
        Arc::new(Mutex::new(Some(([n; 16], 0))))
    }

    /// Ask in a task of its own. The answer is the number of the computation.
    fn ask(reads: &Reads, of: &'static str, now: &Now, probe: &Arc<Probe>) -> tokio::task::JoinHandle<usize> {
        let (reads, now, probe) = (Arc::clone(reads), Arc::clone(now), Arc::clone(probe));
        tokio::spawn(async move {
            let state = move || {
                let now = Arc::clone(&now);
                async move { *lock(&now) }
            };
            reads
                .ask(of, state, move || async move {
                    let n = probe.begun.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut leaves = Leaves(Arc::clone(&probe), false);
                    probe.go.notified().await;
                    leaves.1 = true;
                    n
                })
                .await
        })
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn two_callers_get_one_computation() {
        let (reads, now, p) = (Reads::default(), at(1), Arc::<Probe>::default());
        let (a, b) = (ask(&reads, "rooms", &now, &p), ask(&reads, "rooms", &now, &p));
        settle().await;
        p.go.notify_one();
        assert_eq!((a.await.expect("a"), b.await.expect("b")), (1, 1));
        assert_eq!(p.begun.load(Ordering::SeqCst), 1);
        // The answer is not kept: whoever asks now is answered anew.
        let c = ask(&reads, "rooms", &now, &p);
        settle().await;
        p.go.notify_one();
        assert_eq!(c.await.expect("c"), 2);
    }

    #[tokio::test]
    async fn a_caller_that_leaves_does_not_stop_it_and_the_last_one_does() {
        let (reads, now, p) = (Reads::default(), at(1), Arc::<Probe>::default());
        // The first caller began it and is the one that goes.
        let a = ask(&reads, "rooms", &now, &p);
        settle().await;
        let b = ask(&reads, "rooms", &now, &p);
        settle().await;
        a.abort();
        assert!(a.await.is_err());
        settle().await;
        assert_eq!(p.dropped.load(Ordering::SeqCst), 0, "it goes on for the other");
        p.go.notify_one();
        assert_eq!(b.await.expect("b"), 1);

        let (c, d) = (ask(&reads, "rooms", &now, &p), ask(&reads, "rooms", &now, &p));
        settle().await;
        assert_eq!(p.begun.load(Ordering::SeqCst), 2);
        c.abort();
        d.abort();
        assert!(c.await.is_err() && d.await.is_err());
        settle().await;
        assert_eq!(p.dropped.load(Ordering::SeqCst), 1, "with the last caller gone it stops");
        // Its turn is given up with it.
        let e = ask(&reads, "rooms", &now, &p);
        settle().await;
        p.go.notify_one();
        assert_eq!(e.await.expect("e"), 3);
    }

    #[tokio::test]
    async fn other_questions_never_share() {
        let (reads, now, p) = (Reads::default(), at(1), Arc::<Probe>::default());
        let (a, b) = (ask(&reads, "alice", &now, &p), ask(&reads, "bob", &now, &p));
        settle().await;
        assert_eq!(p.begun.load(Ordering::SeqCst), 2, "both run, side by side");
        p.go.notify_waiters();
        let (a, b) = (a.await.expect("a"), b.await.expect("b"));
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn a_change_is_never_missed_and_one_runs_at_a_time() {
        let (reads, now, p) = (Reads::default(), at(1), Arc::<Probe>::default());
        let a = ask(&reads, "rooms", &now, &p);
        settle().await;
        // A room was founded: who asks after that is not given the old answer.
        *lock(&now) = Some(([2; 16], 0));
        let (b, c) = (ask(&reads, "rooms", &now, &p), ask(&reads, "rooms", &now, &p));
        settle().await;
        assert_eq!(p.begun.load(Ordering::SeqCst), 1, "the next one waits for its turn");
        p.go.notify_one();
        assert_eq!(a.await.expect("a"), 1);
        settle().await;
        assert_eq!(p.begun.load(Ordering::SeqCst), 2, "and all who waited get one");
        // It began in the state of now, so it takes who asks now.
        let d = ask(&reads, "rooms", &now, &p);
        settle().await;
        p.go.notify_one();
        assert_eq!((b.await.expect("b"), c.await.expect("c"), d.await.expect("d")), (2, 2, 2));
    }

    #[tokio::test]
    async fn the_next_one_begins_when_the_running_one_is_given_up() {
        let (reads, now, p) = (Reads::default(), at(1), Arc::<Probe>::default());
        let a = ask(&reads, "rooms", &now, &p);
        settle().await;
        *lock(&now) = Some(([2; 16], 0));
        let b = ask(&reads, "rooms", &now, &p);
        settle().await;
        a.abort();
        assert!(a.await.is_err());
        settle().await;
        p.go.notify_one();
        assert_eq!(b.await.expect("b"), 2);
    }

    #[tokio::test]
    async fn a_store_that_cannot_say_shares_only_what_has_not_begun() {
        let (reads, p) = (Reads::default(), Arc::<Probe>::default());
        let now: Now = Arc::new(Mutex::new(None));
        let a = ask(&reads, "rooms", &now, &p);
        settle().await;
        let (b, c) = (ask(&reads, "rooms", &now, &p), ask(&reads, "rooms", &now, &p));
        settle().await;
        p.go.notify_one();
        assert_eq!(a.await.expect("a"), 1);
        settle().await;
        p.go.notify_one();
        assert_eq!((b.await.expect("b"), c.await.expect("c")), (2, 2));
    }

    #[tokio::test]
    async fn a_panic_reaches_every_caller_and_nobody_waits_for_ever() {
        let reads = Reads::default();
        let ask = |reads: &Reads| {
            let reads = Arc::clone(reads);
            tokio::spawn(async move {
                reads
                    .ask("rooms", || async { Some(([1; 16], 0)) }, || async {
                        tokio::task::yield_now().await;
                        tokio::task::yield_now().await;
                        None::<usize>.expect("a broken row")
                    })
                    .await
            })
        };
        let (a, b) = (ask(&reads), ask(&reads));
        for t in [a, b] {
            let e = tokio::time::timeout(std::time::Duration::from_secs(5), t).await.expect("it ends").expect_err("panics");
            assert!(words_of(&*e.into_panic()).contains("a broken row"));
        }
    }

    fn owner(key: &str, actor: Option<&str>) -> Owner {
        Owner {
            node_key_id: "node".to_owned(),
            key_id: key.to_owned(),
            caller: crate::auth::session::SessionCaller {
                wa_id: "wa".to_owned(),
                name: "name".to_owned(),
                role: crate::auth::roles::UserRole::SystemAdmin,
                permissions: Vec::new(),
                actor: actor.map(str::to_owned),
                constraints: None,
            },
        }
    }

    #[test]
    fn two_owners_and_a_delegate_ask_different_questions() {
        let alice = Question::by(&owner("alice", None), "communities", "");
        assert_eq!(alice, Question::by(&owner("alice", None), "communities", ""), "two sessions of one person share");
        assert_ne!(alice, Question::by(&owner("bob", None), "communities", ""));
        assert_ne!(alice, Question::by(&owner("alice", Some("an app")), "communities", ""));
        assert_ne!(alice, Question::by(&owner("alice", None), "notes", ""));
        assert_ne!(
            Question::by(&owner("alice", None), "messages", "a room"),
            Question::by(&owner("alice", None), "messages", "another room")
        );
    }

    #[tokio::test]
    async fn who_holds_the_answer_is_told_so_and_who_holds_another_is_answered() {
        use axum::response::IntoResponse as _;
        let answer = |words: &'static str| tagged(axum::Json(serde_json::json!({ "messages": [words] })).into_response());
        let asking = |tag: &str| HeaderMap::from_iter([(header::IF_NONE_MATCH, HeaderValue::from_str(tag).expect("a tag"))]);
        let first = answer("hello").await;
        let tag = first.headers()[header::ETAG].to_str().expect("text").to_owned();
        assert_eq!(unless_held(&HeaderMap::new(), first).status(), StatusCode::OK, "nobody said they hold it");
        for says in [tag.clone(), format!("W/{tag}"), format!("\"other\", {tag}"), "*".to_owned()] {
            let same = unless_held(&asking(&says), answer("hello").await);
            assert_eq!(same.status(), StatusCode::NOT_MODIFIED, "{says}");
            assert_eq!(same.headers()[header::ETAG].to_str().expect("text"), tag);
            assert!(axum::body::to_bytes(same.into_body(), 1).await.expect("a body").is_empty());
        }
        let other = unless_held(&asking(&tag), answer("hello, you").await);
        assert_eq!(other.status(), StatusCode::OK, "a new word is another answer");
        assert_ne!(other.headers()[header::ETAG].to_str().expect("text"), tag);
        let refused = unless_held(&asking("*"), tagged((StatusCode::NOT_FOUND, "no").into_response()).await);
        assert_eq!(refused.status(), StatusCode::NOT_FOUND, "a refusal is never held");
    }

    #[tokio::test]
    async fn a_reading_is_kept_until_the_store_changes_and_a_failure_is_not() {
        let kept = KeptReadings::<usize>::default();
        let reads = AtomicUsize::new(0);
        let read = || async {
            Ok::<_, ()>(reads.fetch_add(1, Ordering::SeqCst) + 1)
        };
        assert_eq!(kept.at([1; 16], "a", read()).await, Ok(1));
        assert_eq!(kept.at([1; 16], "a", read()).await, Ok(1), "nothing changed");
        assert_eq!(kept.at([1; 16], "b", read()).await, Ok(2), "another room is another reading");
        assert_eq!(kept.at([2; 16], "a", read()).await, Ok(3), "a statement changed");
        assert_eq!(kept.at([3; 16], "a", async { Err::<usize, _>("the store is busy") }).await, Err("the store is busy"));
        assert_eq!(kept.at([3; 16], "a", async { Ok::<_, &str>(9) }).await, Ok(9));
    }
}
