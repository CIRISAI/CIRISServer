//! 0.7.2: this device's seat in each private room's MLS groups, as edge's
//! MLS runtime takes it (`MeshHandle::mls_install_seat`, `mls_note_roster`).
//!
//! A call has an MLS group of its own, founded by the device that opens it.
//! To be let into one, a device must have KeyPackages at the other members'
//! nodes BEFORE the call: edge puts them for every room whose seat and whose
//! roster heads the host told it. The host tells both at every start, also
//! where nothing changed, and the heads again whenever the room's roster or
//! the keys of a voice in it changed.
//!
//! * The signer is this device's ROOM KEY in the room, never the node's key
//!   and never the person's: its pen names the device by the room key's own
//!   reference and signs as the voice (the same for every device of the
//!   person). A room's members therefore read who a person is in this room
//!   and nothing more.
//! * The seat names the roster head of the voice that seats this device's
//!   key: for the voice's first key its `key:record`, for a later device's
//!   key the row that added it.
//! * The rooms are told in the order of their last activity, newest first:
//!   edge fills two rooms' packages a second.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_edge::mesh::wire::mls::{CommitWaitCause, MlsOut, MlsSeat, RosterNote};
use ciris_edge::rooms::mls::rows::MlsRowSigner;
use ciris_edge::store_port::mls::{MlsPen, MlsRoomKind, MlsVoice};
use ciris_edge::store_port::RowId as EdgeRow;

use super::strangers;
use super::{
    h32, identity_ref, rows, seats, text_of, Digest32, LocalSigner, Refusal, RoomsHost, RowId, StatementCursor,
    Voice,
};

/// After rows arrived, how long more of them are waited for.
const SETTLE: std::time::Duration = std::time::Duration::from_millis(300);
/// With no signal at all, how often the store is asked.
const AT_LEAST: std::time::Duration = std::time::Duration::from_secs(15);
/// After a room could not be told, how soon it is tried again.
const RETRY: std::time::Duration = std::time::Duration::from_secs(5);
/// How far back the last activity of the rooms is read at a start.
const ACTIVITY_DAYS: i64 = 30;
/// One page of the store's feed, and the most pages read in one go.
const PAGE: u32 = 500;
const MAX_PAGES: usize = 20;

/// This device's room key, as the signer of its MLS rows.
struct RoomKeySigner {
    signer: Arc<LocalSigner>,
    pen: MlsPen,
}

#[async_trait::async_trait]
impl MlsRowSigner for RoomKeySigner {
    fn pen(&self) -> MlsPen {
        self.pen.clone()
    }

    async fn sign_composite(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.signer.sign_composite(message).await.map_err(|e| e.to_string())
    }
}

/// Who this device is in a room's call.
#[derive(Clone)]
pub struct CallSeat {
    /// The voice its room key signs as.
    pub voice: String,
    /// The room key's own reference.
    pub key: String,
    /// Signs this device's stream bindings in the room (edge
    /// `JoinSpec::signer`): the room key.
    pub signer: Arc<dyn ciris_edge::call::auth::BindingSigner + Send + Sync>,
}

impl std::fmt::Debug for CallSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallSeat").field("voice", &self.voice).field("key", &self.key).finish_non_exhaustive()
    }
}

/// What edge was last told about a room.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Told {
    /// The voice's head the seat names.
    seat: Digest32,
    /// Every head of the room's roster.
    heads: BTreeSet<Digest32>,
    /// The voices seated.
    roster: BTreeSet<String>,
    /// Every live key of every voice seated.
    keys: BTreeSet<(String, String)>,
}

/// What changed for edge between two readings of a room.
#[derive(Debug, Default, PartialEq, Eq)]
struct Changed {
    /// The seat is to be installed (again).
    seat: bool,
    /// The roster heads are to be told.
    note: bool,
    /// Voices seated since, and voices taken off.
    joined: Vec<String>,
    removed: Vec<String>,
    /// A running call's roster is to be read again.
    call: bool,
}

/// At a start (`was` is `None`) everything is told and nobody is named as
/// joined or removed: the whole roster is what it is.
fn changed(was: Option<&Told>, now: &Told) -> Changed {
    let Some(was) = was else {
        return Changed { seat: true, note: true, call: true, ..Changed::default() };
    };
    let joined: Vec<String> = now.roster.difference(&was.roster).cloned().collect();
    let removed: Vec<String> = was.roster.difference(&now.roster).cloned().collect();
    Changed {
        seat: was.seat != now.seat,
        note: was.heads != now.heads || !joined.is_empty() || !removed.is_empty(),
        call: was.keys != now.keys,
        joined,
        removed,
    }
}

/// The state of the seats loop, one per host.
#[derive(Default)]
pub(super) struct GroupSeats {
    told: tokio::sync::Mutex<BTreeMap<String, Told>>,
    /// A row was written here that may change a roster.
    pub(super) changed: tokio::sync::Notify,
    /// Everybody read in a room since the start, by voice and by key
    /// (`RoomsHost::room_names`).
    pub(super) names: std::sync::Mutex<BTreeSet<String>>,
}

fn now_us() -> i64 {
    chrono::Utc::now().timestamp_micros()
}

impl Voice {
    /// This room key as the signer of stream bindings.
    fn binding_signer(&self) -> anyhow::Result<CompositeSigningKey> {
        Ok(CompositeSigningKey::from_seeds(&h32(&self.pqc_seed)?, &h32(&self.ed_seed)?))
    }
}

/// Whether a row of `family` changes a list of keys: a key's first record, one that
/// is added, one that is taken off.
fn changes_a_list(family: &str) -> bool {
    ["key:record", "identity:occurrence", "identity:occurrence_revocation"].contains(&family)
}

impl RoomsHost {
    /// This device's seat in `room`'s call: `None` when no room key of
    /// `person` is held here for it.
    pub async fn call_seat(&self, room: &str, person: &str) -> Option<CallSeat> {
        let v = self.voices().await.ok()?.get(room).await.ok()??;
        // A room left on this device seats nobody in its call here, even
        // while its resignation is owed (CIRISServer#1071).
        if v.person != person || self.left_here(room, person).await {
            return None;
        }
        let w = v.writer().await.ok()?;
        Some(CallSeat {
            voice: w.pen.iss.clone(),
            key: identity_ref(&w.pen.kid),
            signer: Arc::new(v.binding_signer().ok()?),
        })
    }

    /// Every live key of every voice `room` seats: (voice, key).
    pub async fn seated_keys(&self, room: &str) -> Result<BTreeSet<(String, String)>, Refusal> {
        Ok(self.wrap_set(room).await?.into_iter().map(|t| (t.voice, t.key)).collect())
    }

    /// The head of the voice's key roster that seats this device's key: the row that
    /// changed the list. Since persist 63.11.0 another key's yes to the change stands
    /// beside it where that came in a row of its own, in the order of their ids; a
    /// seat is given one row, and the other members never see such a yes (Edge,
    /// 2027-01-01). None comes about here: a yes is a further voice on the change.
    async fn seat_head(&self, v: &Voice, key: &str, wraps: &[seats::WrapTo]) -> Option<Digest32> {
        if v.of_voice.is_none() {
            return v.head().ok();
        }
        let heads = &wraps.iter().find(|t| t.key == key)?.roster_heads;
        if let [one] = heads.as_slice() {
            return Some(one.0);
        }
        for row in heads {
            let Ok(Some(st)) = super::first_statement(&self.engine, row).await else { continue };
            if rows::decode_statement(&st).is_ok_and(|r| changes_a_list(&r.family)) {
                return Some(row.0);
            }
        }
        None
    }

    /// Who proposed the newest change of the roster (else the author of a
    /// head: the founder's voice while nobody was admitted yet).
    async fn roster_proposer(&self, h: &seats::RosterHeads) -> Option<String> {
        let row = h.latest_change.as_ref().map(|(r, _)| *r).or_else(|| h.heads.first().copied())?;
        let st = super::first_statement(&self.engine, &row).await.ok()??;
        let r = rows::decode_statement(&st).ok()?;
        Some(r.author.unwrap_or(r.iss))
    }

    /// Tell edge one room's seat and roster heads, when either changed.
    /// Answers whether a running call's roster may have changed.
    async fn tell_seat(&self, told: &mut BTreeMap<String, Told>, v: &Voice) -> anyhow::Result<bool> {
        let w = v.writer().await?;
        let key = identity_ref(&w.pen.kid);
        let room = match self.view(&v.group).await {
            Ok(Some(r)) if r.private && r.roster.contains(&w.pen.iss) => r,
            // Not seated (yet, or any more): edge reads a removal from the
            // rows; a seat here again is told as at a start.
            Ok(_) => return Ok(told.remove(&v.group).is_some()),
            Err(r) => anyhow::bail!("the room does not read: {r}"),
        };
        let gid = seats::group_id32(&v.group).ok_or_else(|| anyhow::anyhow!("no group id"))?;
        let heads = seats::roster_heads(self.engine.federation_directory().as_ref(), &gid)
            .await
            .map_err(|e| anyhow::anyhow!("roster heads: {e}"))?;
        let wraps = self.wrap_set(&v.group).await.map_err(|r| anyhow::anyhow!("the voices' keys: {r}"))?;
        // A later device's key that the room does not seat yet signs nothing
        // the others take: its row is on the way.
        let Some(seat) = self.seat_head(v, &key, &wraps).await else {
            return Ok(false);
        };
        let now = Told {
            seat,
            heads: heads.heads.iter().map(|r| r.0).collect(),
            roster: room.roster.iter().cloned().collect(),
            keys: wraps.iter().map(|t| (t.voice.clone(), t.key.clone())).collect(),
        };
        self.group_seats.names.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(
            now.roster.iter().cloned().chain(now.keys.iter().flat_map(|(voice, key)| [voice.clone(), key.clone()])),
        );
        let what = changed(told.get(&v.group), &now);
        if !what.seat && !what.note {
            if what.call {
                told.insert(v.group.clone(), now);
            }
            return Ok(what.call);
        }
        let Some(m) = self.mesh_runtime() else { anyhow::bail!("no mesh") };
        let g = m.handle().await;
        let h = g.as_ref().ok_or_else(|| anyhow::anyhow!("the mesh stopped"))?;
        if what.seat {
            h.mls_install_seat(
                &v.group,
                MlsSeat {
                    kind: MlsRoomKind::Community,
                    voice: MlsVoice::Private(EdgeRow(now.seat)),
                    signer: Arc::new(RoomKeySigner {
                        signer: v.signer()?,
                        pen: MlsPen { kid: w.pen.kid, iss: w.pen.iss.clone(), device: key },
                    }),
                    welcome_secret: Arc::new(v.xwing()?),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("mls_install_seat: {e}"))?;
        }
        let proposer = self.roster_proposer(&heads).await.unwrap_or_else(|| w.pen.iss.clone());
        let (joined, removed) = (what.joined.len(), what.removed.len());
        h.mls_note_roster(
            &v.group,
            RosterNote {
                heads: now.heads.iter().map(|d| EdgeRow(*d)).collect(),
                proposer,
                joined: what.joined,
                removed: what.removed,
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("mls_note_roster: {e}"))?;
        tracing::info!(room = %v.group, heads = now.heads.len(), joined, removed, seat = what.seat, "rooms: edge has this device's seat and the room's roster heads");
        let call = what.call || joined > 0 || removed > 0;
        told.insert(v.group.clone(), now);
        Ok(call)
    }

    /// One pass over every room this device holds a key in. Answers whether
    /// every room was told.
    pub async fn tell_group_seats(&self) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        let Ok(mut all) = voices.all().await else { return false };
        if all.len() > 1 && self.group_seats.told.lock().await.is_empty() {
            let newest = self.last_activity().await;
            all.sort_by_key(|v| std::cmp::Reverse(newest.get(&v.group).copied().unwrap_or(0)));
        }
        let mut whole = true;
        let mut calls = Vec::new();
        for v in &all {
            // Held for one room at a time: a call being joined tells its own room
            // in between ([`Self::tell_group_seat_of`]).
            let mut told = self.group_seats.told.lock().await;
            match self.tell_seat(&mut told, v).await {
                Ok(true) => calls.push(v.group.clone()),
                Ok(false) => {}
                Err(e) => {
                    whole = false;
                    tracing::info!(room = %v.group, error = %e, "rooms: edge was not told this device's seat; tried again");
                }
            }
        }
        for room in calls {
            self.calls().roster_may_have_changed(&room).await;
        }
        whole
    }

    /// The same for `room` alone, before a call there is joined. True also where
    /// this device holds no key in it (there is nothing to tell).
    pub async fn tell_group_seat_of(&self, room: &str) -> bool {
        let Ok(voices) = self.voices().await else { return false };
        let v = match voices.get(room).await {
            Ok(Some(v)) => v,
            Ok(None) => return true,
            Err(_) => return false,
        };
        let mut told = self.group_seats.told.lock().await;
        match self.tell_seat(&mut told, &v).await {
            Ok(_) => true,
            Err(e) => {
                tracing::info!(room, error = %e, "rooms: edge was not told this device's seat before a call");
                false
            }
        }
    }

    /// The instant of the newest content row of each room, from what this
    /// store took in over the last [`ACTIVITY_DAYS`].
    async fn last_activity(&self) -> BTreeMap<String, u64> {
        let dir = self.engine.federation_directory();
        let mut cursor = StatementCursor { admitted_us: now_us() - ACTIVITY_DAYS * 86_400_000_000, statement_id: [0; 32] };
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        for _ in 0..MAX_PAGES {
            let Ok(page) = dir.edition2_statements_since(Some(&cursor), PAGE).await else { break };
            let Some(last) = page.last() else { break };
            cursor = last.cursor;
            for s in &page {
                let Ok(r) = rows::decode_statement(&s.bytes) else { continue };
                if let Some(g) = text_of(&r.payload, "community_id") {
                    let at = out.entry(g).or_default();
                    *at = (*at).max(r.asserted_at_ms);
                }
            }
            if page.len() < PAGE as usize {
                break;
            }
        }
        out
    }

    /// Start telling edge the seats: at once, and after every row that may
    /// change a room's roster. Ends when `stop` turns `true`.
    pub fn spawn_group_seats(&self, stop: tokio::sync::watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        crate::workload::spawn_loop("group_seats", run(self.clone(), stop))
    }
}

async fn run(host: RoomsHost, mut stop: tokio::sync::watch::Receiver<bool>) {
    let Some(m) = host.mesh_runtime() else { return };
    let (mut arrived, events) = {
        let g = m.handle().await;
        let Some(h) = g.as_ref() else { return };
        (h.admitted(), h.mls_events())
    };
    if let Some(rx) = events {
        tokio::spawn(take_events(host.clone(), rx));
    }
    let mut cursor = StatementCursor { admitted_us: now_us(), statement_id: [0; 32] };
    let mut due = true;
    let mut owed: Option<std::time::Instant> = None;
    loop {
        if due {
            due = !host.tell_group_seats().await;
        }
        tokio::select! {
            biased;
            r = stop.changed() => {
                if r.is_err() || *stop.borrow() {
                    break;
                }
                continue;
            }
            r = arrived.changed() => {
                if r.is_err() {
                    break;
                }
            }
            () = host.group_seats.changed.notified() => {}
            () = tokio::time::sleep(if due { RETRY } else { AT_LEAST }) => {}
        }
        tokio::time::sleep(SETTLE).await;
        arrived.borrow_and_update();
        host.calls().a_device_may_have_come().await;
        let came = host.arrived_since(&mut cursor, &BTreeSet::new(), strangers::Grants::ChangeNothing).await;
        due |= strangers::look(came, &mut owed, std::time::Instant::now());
    }
}

/// What edge's MLS runtime tells the host. Nothing here is the host's to
/// answer: a device that lost its place asks for it again by itself. Who is
/// not let into the running call yet is said in the call.
async fn take_events(host: RoomsHost, mut rx: tokio::sync::mpsc::Receiver<MlsOut>) {
    while let Some(ev) = rx.recv().await {
        if let MlsOut::CommitWaits { group, cause } = &ev {
            if let Some(call) = group.call_id() {
                let member = match cause {
                    CommitWaitCause::DeviceNotSeated { member, .. } => Some(member.as_str()),
                    _ => None,
                };
                host.calls().group_waits(group.room(), &call, member, cause.token());
            }
        }
        match &ev {
            MlsOut::Epoch { .. } => tracing::debug!(event = ?ev, "mls: a group moved on"),
            MlsOut::CommitRefused { .. } | MlsOut::StartsForked { .. } => {
                tracing::warn!(event = ?ev, "mls: a group does not go on for this device");
            }
            _ => tracing::info!(event = ?ev, "mls"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{changed, changes_a_list, Changed, Told};

    #[test]
    fn a_seat_is_given_the_change_of_the_list_and_no_yes_to_it() {
        let occurrence = ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY;
        assert!(changes_a_list(occurrence) && changes_a_list(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY));
        assert!(!changes_a_list("objection:assent") && !changes_a_list("objection:.stage"));
    }

    fn told(seat: u8, heads: &[u8], roster: &[&str], keys: &[(&str, &str)]) -> Told {
        Told {
            seat: [seat; 32],
            heads: heads.iter().map(|h| [*h; 32]).collect(),
            roster: roster.iter().map(|s| (*s).to_owned()).collect(),
            keys: keys.iter().map(|(v, k)| ((*v).to_owned(), (*k).to_owned())).collect(),
        }
    }

    #[test]
    fn a_start_tells_seat_and_heads_and_names_nobody() {
        let now = told(1, &[9], &["ana", "bo"], &[("ana", "a1"), ("bo", "b1")]);
        assert_eq!(changed(None, &now), Changed { seat: true, note: true, call: true, ..Changed::default() });
        assert_eq!(changed(Some(&now), &now), Changed::default(), "nothing changed, nothing told");
    }

    #[test]
    fn a_removal_is_named_and_a_second_head_is_told() {
        let was = told(1, &[9], &["ana", "bo"], &[("ana", "a1"), ("bo", "b1")]);
        let c = changed(Some(&was), &told(1, &[8], &["ana"], &[("ana", "a1")]));
        assert!(c.note && c.call && !c.seat);
        assert_eq!(c.removed, ["bo"]);
        let two = changed(Some(&was), &told(1, &[9, 7], &["ana", "bo"], &[("ana", "a1"), ("bo", "b1")]));
        assert!(two.note, "two changes at once leave two heads, and edge must hold both");
        assert!(!two.call);
    }

    #[test]
    fn a_later_device_reaches_a_running_call_without_a_roster_change() {
        let was = told(1, &[9], &["ana", "bo"], &[("ana", "a1"), ("bo", "b1")]);
        let c = changed(Some(&was), &told(1, &[9], &["ana", "bo"], &[("ana", "a1"), ("ana", "a2"), ("bo", "b1")]));
        assert_eq!(c, Changed { call: true, ..Changed::default() });
    }
}
