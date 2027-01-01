//! 0.6 rev 11: the room mail loop.
//!
//! The room-binding flows (claim → challenge → confirmation), invitation
//! answers and the in-room binding's carried rows all arrive as sealed
//! envelopes in the node's mailbox ([`crate::rooms::Inbox`]). Until rev 11
//! they were read only when the owner's chat routes were read
//! (`RoomsHost::read_mail` from a route), so a node nobody read from never
//! answered a challenge and never seated a joiner.
//!
//! This loop reads the mailbox with no caller present:
//!
//! - **woken by arrival**: edge's `MailHost::deliver` notifies the inbox
//!   ([`crate::rooms::Inbox::arrived`]); a pass runs at once;
//! - **a modest poll** for the work that waits on rows rather than on mail
//!   (a claim whose person has no live device held yet): never tighter than
//!   [`MIN_POLL`], doubling while idle up to [`MAX_IDLE_POLL`] (or
//!   [`MAX_WAITING_POLL`] while a binding claim is still open).
//!
//! It is not a fixed-grid loop: it runs on arrival, so it takes no
//! `loop_cadence` slot.
//!
//! **Whose pen.** The flows sign as the person (their room keys, their device
//! occurrence). A loop has no session, so the pen is opened by the node's
//! owner binding ([`crate::owner_signer_capsule::for_owned_node_in`]), never
//! by a bearer and never as the node. An unclaimed node reads nothing (the
//! refusal is logged once per change).
//!
//! **Stop.** The loop selects on its stop channel around every pass and every
//! wait; a pass in flight when the stop arrives is dropped. Compose stops it
//! after the read API drained and before the mesh is shut down.
//!
//! No tracing span is entered here (a span guard held across an `.await`
//! crashed the canonical once): every log line is a plain event.

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::watch;

use crate::rooms::{RoomsHost, Writer};

/// The shortest wait between two polls (an arrival runs a pass at once).
pub const MIN_POLL: Duration = Duration::from_secs(2);
/// The longest wait while a binding claim is open here.
pub const MAX_WAITING_POLL: Duration = Duration::from_secs(8);
/// The longest wait when nothing is open.
pub const MAX_IDLE_POLL: Duration = Duration::from_secs(30);
/// A pass that has not finished by then is abandoned (logged); the next pass
/// starts fresh.
pub const PASS_DEADLINE: Duration = Duration::from_secs(90);
/// A pen held at least this long is opened again after a pass it signed was
/// refused (CIRISServer#1084).
///
/// It used to be re-opened on this clock whatever happened, "because a
/// re-claim changes the owner". Every change of whose pen this is already
/// arrives as an event: a claim, a first sign-in and an add-device join each
/// call [`poke`], which drops the pen, and a device whose release lands wipes
/// and restarts. So the clock re-opened a pen that could not have gone stale,
/// and each open is a use of the owner's key store (a TPM burst every five
/// minutes on some machines). What is left for a clock is a pen that went
/// stale some way no event names: its pass is refused, and then the pen is
/// opened again, never more often than this, so a refusal that has nothing to
/// do with the pen does not send every pass to the key store.
const PEN_REFRESH: Duration = Duration::from_secs(300);

/// Whether a pen held for `held_for` is dropped, to be opened again before the
/// next pass (CIRISServer#1084). Time alone never does it: only a refused pass,
/// and then only a pen held at least [`PEN_REFRESH`].
fn pen_reopens(held_for: Duration, pass_refused: bool) -> bool {
    pass_refused && held_for >= PEN_REFRESH
}

/// While the loop holds no pen, a read's wake brings the next TRY of the pen
/// forward, and never sooner than this after the last try. A read is someone
/// waiting (a device just added, an owner's key just restored), so the wait
/// is not left at [`MAX_IDLE_POLL`]; a try on every read would go to the key
/// store once a second for as long as an app polls a node whose key is refused.
const NO_PEN_RETRY: Duration = Duration::from_secs(5);

/// Where the loop takes the person's pen.
#[derive(Clone)]
pub enum PenSource {
    /// The node's owner, by its owner binding (production).
    OwnedNode {
        /// The node key the owner binding names.
        node_key: String,
        /// The home's user seed directory.
        seed_dir: PathBuf,
    },
    /// A pen handed in (a harness that already holds the person's key).
    Fixed(Writer),
}

impl PenSource {
    /// Open the pen. Also the door of a connect request that goes on after a
    /// restart (`connect_requests`: the same binding, the same checks).
    pub(crate) async fn open(&self, host: &RoomsHost) -> Result<Writer, String> {
        match self {
            Self::Fixed(w) => Ok(w.clone()),
            Self::OwnedNode { node_key, seed_dir } => {
                let capsule = match crate::owner_signer_capsule::for_owned_node_in(
                    &host.engine,
                    node_key,
                    seed_dir.clone(),
                )
                .await
                {
                    Ok(c) => c,
                    // CIRISServer#951: a device added later holds no key of
                    // the person but its own seated device key.
                    Err(e) => {
                        // The person is this node's OWNER, asked first. A
                        // device just added to a person with no rooms holds
                        // no room key, and `any_seated_device_pen` names
                        // people only by the room keys held here: it found
                        // nobody, the loop had no pen, the mailbox was never
                        // told whose mail to take, and that device received
                        // nothing until it held a room key. Until 0.7.6 the
                        // first read opened this pen for the session's owner
                        // (found by the Bridge in the harness records: red in
                        // every full run since reads stopped opening a pen).
                        if let Ok(Some(owner)) = crate::auth::ownership::node_owner(&host.engine, node_key).await {
                            if let Ok(Some(w)) = host.seated_device_pen(&owner).await {
                                return Ok(w);
                            }
                        }
                        return match host.any_seated_device_pen().await {
                            Ok(Some(w)) => Ok(w),
                            _ => Err(format!("{e}")),
                        };
                    }
                };
                Writer::of(capsule.local_signer_arc())
                    .await
                    .map_err(|e| e.to_string())
            }
        }
    }
}

/// How often a node re-dials the contacts it holds no link to.
pub const CONTACT_REDIAL_EVERY: Duration = Duration::from_secs(60);
/// How often a phone that wants to be woken looks for a new link.
const LINKS_LOOKED_AT_EVERY: Duration = Duration::from_secs(2);
/// How long one re-dial may wait on edge's named waits.
pub const CONTACT_REDIAL_WAIT: Duration = Duration::from_secs(15);

/// The next wait after a pass.
#[must_use]
pub fn next_delay(prev: Duration, pass: Option<crate::rooms::MailPass>) -> Duration {
    match pass {
        Some(p) if p.read > 0 => MIN_POLL,
        Some(p) if p.waiting > 0 => (prev * 2).clamp(MIN_POLL, MAX_WAITING_POLL),
        _ => (prev * 2).clamp(MIN_POLL, MAX_IDLE_POLL),
    }
}

/// How many times its own length the loop rests after a pass before a READ
/// brings the next one.
const REST_PER_PASS: u32 = 8;

/// The rest after a pass of `took` before a read brings the next one: never
/// under [`MIN_POLL`], never over [`MAX_IDLE_POLL`]. An app that polls its
/// lists woke the loop at once each time, so on a phone where a pass takes
/// seconds the loop ran nearly without a break, on the cores the lists were
/// waiting for. An envelope that arrives still runs a pass at once.
#[must_use]
pub fn rest_after(took: Duration) -> Duration {
    (took * REST_PER_PASS).clamp(MIN_POLL, MAX_IDLE_POLL)
}

static POKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static NOW: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Bring the next mail pass forward: a READ route asks for the mail to be
/// read now. Unlike [`poke`] it changes nothing else: the loop keeps the pen
/// it holds and its contact-redial timer.
/// A wake inside the rest after the last pass ([`rest_after`]) waits out the
/// remainder, so a client that polls every second causes at most one pass per
/// [`MIN_POLL`], and fewer where a pass takes long.
///
/// 0.7.6's first candidate woke the loop with [`poke`]: every polled read
/// then made the next pass open the owner's key again in the background and
/// cleared the 60 s limit on contact redials (found by the Bridge reading
/// 46e563b6).
pub fn wake() {
    WAKE.notify_one();
}

/// Run a mail pass now: something the pass acts on changed outside the mail
/// (the node was just claimed or announced, so the owner's pen opens and the
/// person's device occurrence is due at `federation`). Without it the pass
/// waits out its idle delay, up to [`MAX_IDLE_POLL`]. The owner's words for
/// the agent on this device are due at the same moments
/// ([`crate::agent_state::poke`]).
pub fn poke() {
    POKE.notify_one();
    crate::agent_state::poke();
}

/// Between two looks for file receipts this node owes (each reads every file
/// row and receipt held).
const RECEIPTS_EVERY: Duration = Duration::from_secs(86_400);
/// The same, after one could not be signed.
const RECEIPTS_RETRY: Duration = Duration::from_secs(300);
/// The same, after a file was withdrawn: its bytes are cut by then.
const RECEIPTS_AFTER_CUT: Duration = Duration::from_secs(2);

/// Run a pass now, without the rest [`wake`] waits out, and with the pen and
/// the redial timer as they are (unlike [`poke`]). For what happens once, not
/// for what a client can repeat: this device was seated in a room, and its
/// owner's name is owed there.
pub(crate) fn now() {
    NOW.notify_one();
}

/// A pass is about to do what [`now`] asked for until here: a seat that the
/// pass itself made brings no second one.
pub(crate) fn now_is_met() {
    let _ = futures_util::FutureExt::now_or_never(NOW.notified());
}

/// Start the loop. It ends when `stop` turns `true` (or its sender drops).
pub fn spawn(host: RoomsHost, pens: PenSource, stop: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    crate::workload::spawn_loop("room_mail", run(host, pens, stop))
}

/// Sign the private rooms' file receipts: each one edge asks for, and, at
/// start and from time to time, those this node still owes
/// ([`RoomsHost::sign_owed_receipts`]; edge asks once and never again).
async fn file_receipts(host: RoomsHost, mut asked: tokio::sync::mpsc::Receiver<ciris_edge::mesh::wire::blob::BlobEvent>) {
    use ciris_edge::mesh::wire::blob::BlobEvent;
    use ciris_edge::store_port::ReceiptState;
    let mut owed_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            // First what the store already says, then what edge asks.
            biased;
            () = tokio::time::sleep_until(owed_at) => {
                let next = match host.sign_owed_receipts().await {
                    Ok(o) => {
                        if o != Default::default() {
                            tracing::info!(signed = o.signed, failed = o.failed, missing = o.missing, "rooms: the file receipts this node owed");
                        }
                        match o {
                            o if o.failed > 0 => RECEIPTS_RETRY,
                            o if o.missing > 0 => crate::rooms::RECEIPT_MISSING_FOR,
                            _ => RECEIPTS_EVERY,
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "rooms: the file receipts this node owes could not be read");
                        RECEIPTS_RETRY
                    }
                };
                owed_at = tokio::time::Instant::now() + next;
            }
            () = host.file_withdrawn() => owed_at = owed_at.min(tokio::time::Instant::now() + RECEIPTS_AFTER_CUT),
            e = asked.recv() => {
                let Some(BlobEvent::ReceiptToSign { row, sha, state }) = e else { break };
                let row = crate::rooms::row_id(row.0);
                let here = matches!(state, ReceiptState::Here);
                if !here {
                    // The other objects of that file are gone too.
                    owed_at = owed_at.min(tokio::time::Instant::now() + RECEIPTS_AFTER_CUT);
                }
                if let Err(e) = host.sign_blob_receipt(&row, sha.0, here).await {
                    tracing::warn!(row = %hex::encode(row.0), error = %e, "rooms: a private room file's receipt was not signed");
                    owed_at = owed_at.min(tokio::time::Instant::now() + RECEIPTS_RETRY);
                }
            }
        }
    }
}

/// Mail loops running in this process. A read route leaves the mail to a
/// running loop (it wakes it); with none running it reads the mail itself.
static RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Is a mail loop running to read the mail a read route leaves to it?
#[must_use]
pub fn running() -> bool {
    RUNNING.load(std::sync::atomic::Ordering::Relaxed) > 0
}

struct Running;
impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn run(host: RoomsHost, pens: PenSource, mut stop: watch::Receiver<bool>) {
    RUNNING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _running = Running;
    tracing::info!("room mail loop started");
    // Rows that came without their text (0.7.8).
    tokio::spawn(host.clone().texts_loop(stop.clone()));
    // Names, between two passes (0.7.9).
    tokio::spawn(host.clone().names_loop(stop.clone()));
    // Whoever this device gets a link to is told how to wake it.
    {
        let (host, mut stop) = (host.clone(), stop.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tokio::time::sleep(LINKS_LOOKED_AT_EVERY) => host.upkeep_on_a_new_link().await,
                    s = stop.changed() => if s.is_err() || *stop.borrow() { break },
                }
            }
        });
    }
    let mut delay = MIN_POLL;
    // When the last pass ENDED (a read's wake never brings one sooner than
    // MIN_POLL after it; counted from its start, a pass longer than MIN_POLL
    // was followed by the next at once for as long as a client polled).
    let mut last_pass = tokio::time::Instant::now() - MIN_POLL;
    let mut rest = MIN_POLL;
    let mut pen: Option<(Writer, tokio::time::Instant)> = None;
    let mut receipts_taken = false;
    // When the last try of the pen ENDED (see NO_PEN_RETRY; from its start,
    // a refusal that takes longer than that was followed by the next at once).
    let mut last_pen_try = tokio::time::Instant::now();
    let mut last_pen_refusal: Option<String> = None;
    let mut pen_opened_once: Option<()> = None;
    // Why the pen held was dropped, for the re-open's log line (#1084).
    let mut reopen_reason: &'static str = "first open";
    // Contacts are re-dialled by their codes at boot and then on a slow
    // tick, apart from the mail (it needs no pen and must not hold the mail
    // up while a dial waits).
    let mut redialled: Option<tokio::time::Instant> = None;
    let redialling = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    loop {
        if *stop.borrow() {
            break;
        }
        // Opened bindings: read back once after a restart, kept as they change.
        host.sync_bindings().await;
        // Private rooms' file receipts: edge asks, the room key signs.
        if !receipts_taken {
            if let Some(ev) = host.blob_events().await {
                receipts_taken = true;
                tokio::spawn(file_receipts(host.clone(), ev));
            }
        }
        if redialled.is_none_or(|at| at.elapsed() >= CONTACT_REDIAL_EVERY)
            && !redialling.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            redialled = Some(tokio::time::Instant::now());
            let (h, flag) = (host.clone(), std::sync::Arc::clone(&redialling));
            tokio::spawn(async move {
                // The nodes this one needs links to, named to edge first (a
                // contact, a room member or an own device behind a relay is
                // dialled only if wanted).
                let _ = h.want_needed_peers("tick").await;
                h.tell_addresses_once().await;
                h.waking_upkeep().await;
                let (tried, opened) = h.redial_contacts(CONTACT_REDIAL_WAIT).await;
                if tried > 0 {
                    tracing::info!(tried, opened, "contacts: re-dialled by their codes (no link was held)");
                }
                flag.store(false, std::sync::atomic::Ordering::SeqCst);
            });
        }
        if pen.is_none() {
            let open_started = std::time::Instant::now();
            let opened = pens.open(&host).await;
            let took_ms = u64::try_from(open_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            last_pen_try = tokio::time::Instant::now();
            match opened {
                Ok(w) => {
                    if last_pen_refusal.take().is_some() || pen_opened_once.is_none() {
                        tracing::info!(person = %w.iss(), took_ms, "room mail loop: the owner's pen opened");
                        // An owned node holds mail for others (edge reads
                        // `owned` at mesh start; a node claimed since says so now).
                        if let Some(m) = host.mesh_runtime() {
                            if m.set_owned(true) {
                                tracing::info!("mesh: this node is owned: it holds sealed mail for recipients that are away");
                            }
                        }
                        host.note(format!("room mail loop: the owner's pen opened ({})", w.iss()));
                        pen_opened_once = Some(());
                    } else {
                        // Every open is a use of the owner's key store, so a
                        // re-open leaves a line too (CIRISServer#1084): a slow
                        // or failing key store shows in the field log, and a
                        // burst on the host can be tied to the loop.
                        tracing::info!(
                            person = %w.iss(),
                            took_ms,
                            reason = reopen_reason,
                            "room mail loop: the owner's pen opened again"
                        );
                    }
                    pen = Some((w, tokio::time::Instant::now()));
                }
                Err(e) => {
                    if last_pen_refusal.as_deref() != Some(e.as_str()) {
                        tracing::info!(
                            refusal = %e,
                            "room mail loop: no owner's pen here, the mail waits"
                        );
                        host.note(format!("room mail loop: no owner's pen here: {e}"));
                        last_pen_refusal = Some(e);
                    }
                }
            }
        }
        let mut pass = None;
        if let Some((w, _)) = pen.clone() {
            let began = tokio::time::Instant::now();
            let guarded = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(
                tokio::time::timeout(PASS_DEADLINE, host.mail_pass(&w)),
            ));
            tokio::select! {
                biased;
                r = stop.changed() => {
                    if r.is_err() || *stop.borrow() {
                        break;
                    }
                    continue;
                }
                out = guarded => match out {
                    Ok(Ok(Ok(p))) => {
                        if p.read > 0 {
                            tracing::debug!(read = p.read, waiting = p.waiting, "room mail loop: a pass read mail");
                        }
                        pass = Some(p);
                    }
                    Ok(Ok(Err(r))) => {
                        tracing::info!(refusal = %r, "room mail loop: the pass was refused");
                        host.note(format!("room mail loop: the pass was refused: {r}"));
                        // The pen may be what went stale (see PEN_REFRESH).
                        if pen.as_ref().is_some_and(|(_, at)| pen_reopens(at.elapsed(), true)) {
                            pen = None;
                            reopen_reason = "a pass was refused";
                        }
                    }
                    Ok(Err(_)) => {
                        tracing::warn!(
                            after_secs = PASS_DEADLINE.as_secs(),
                            "room mail loop: a pass did not finish and was abandoned; the next starts fresh"
                        );
                    }
                    Err(_panic) => {
                        tracing::error!("room mail loop: a pass PANICKED and was abandoned; the next starts fresh");
                    }
                },
            }
            last_pass = tokio::time::Instant::now();
            rest = rest_after(last_pass.duration_since(began));
        }
        delay = if pen.is_some() { next_delay(delay, pass) } else { MAX_IDLE_POLL };
        // A pass that found nothing, read or waiting, is not followed sooner
        // than its rest either.
        if pass.is_some_and(|p| p.read == 0 && p.waiting == 0) {
            delay = delay.max(rest);
        }
        // The wait for the next pass. A read's wake brings its END forward
        // and stays in the wait, so a stop, an arrival and a poke are heard
        // meanwhile. (The wake slept out its floor on its own, up to
        // MIN_POLL, deaf to all three: with an app polling every second the
        // loop was nearly always there, a stop took that much longer and an
        // arrived envelope waited. Found by the Bridge.)
        let mut until = tokio::time::Instant::now() + delay;
        let stopped = loop {
            tokio::select! {
                biased;
                r = stop.changed() => {
                    break r.is_err() || *stop.borrow();
                }
                () = host.inbox().arrived() => {
                    delay = MIN_POLL;
                    break false;
                }
                () = NOW.notified() => {
                    delay = MIN_POLL;
                    break false;
                }
                () = POKE.notified() => {
                    // The owner, the announce or the contacts changed: re-open
                    // the pen and name the needed peers now.
                    pen = None;
                    reopen_reason = "poked: the owner, the announce or the contacts changed";
                    redialled = None;
                    delay = MIN_POLL;
                    break false;
                }
                // A read asked for the mail. With a pen: the next pass, as
                // soon as the rest after the last one is over, with
                // the pen and the redial timer as they are. Without one: the
                // next try of the pen, as soon as NO_PEN_RETRY has passed
                // since the last try (never at once on every read).
                () = WAKE.notified() => {
                    let floor = if pen.is_some() { last_pass + rest } else { last_pen_try + NO_PEN_RETRY };
                    until = until.min(floor);
                    delay = MIN_POLL;
                }
                () = tokio::time::sleep_until(until) => break false,
            }
        };
        if stopped {
            break;
        }
    }
    tracing::info!("room mail loop stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slow_pass_is_followed_by_a_rest_and_a_quick_one_is_as_before() {
        assert_eq!(rest_after(Duration::from_millis(40)), MIN_POLL);
        assert_eq!(rest_after(Duration::from_secs(2)), Duration::from_secs(16));
        assert_eq!(rest_after(PASS_DEADLINE), MAX_IDLE_POLL, "never longer than an idle loop waits");
    }

    /// CIRISServer#1084: a held pen is not re-opened on a clock (each open is
    /// a use of the owner's key store); only a refused pass re-opens it, and
    /// not sooner than PEN_REFRESH after it was opened.
    #[test]
    fn a_held_pen_is_reopened_only_after_a_refused_pass() {
        for held in [Duration::ZERO, PEN_REFRESH, PEN_REFRESH * 12, Duration::from_secs(86_400)] {
            assert!(!pen_reopens(held, false), "a pen held {held:?} with no refusal is kept");
        }
        assert!(!pen_reopens(Duration::from_secs(60), true), "a refusal soon after an open does not send every pass to the key store");
        assert!(pen_reopens(PEN_REFRESH, true));
        assert!(pen_reopens(PEN_REFRESH * 3, true));
    }
}
