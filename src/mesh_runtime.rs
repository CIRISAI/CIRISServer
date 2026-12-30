//! 0.6 rev 5: the node's mesh at boot, on edge 47's host contract.
//!
//! Edge's `Mesh::start` reads, it does not publish. Before it runs, this
//! module puts the node's own rows in the store, each produced by persist and
//! signed with the engine's composite signer:
//!
//! 1. the node's `key:record` (`Engine::register_self_federation_key`,
//!    already done by `compose::register_self_key`);
//! 2. the node's route row: the self-pair `identity:occurrence` bind with the
//!    transport members (persist `publish_bind`, NOT `publish_self_occurrence`,
//!    which carries no transport). Its `refs.head` is the node's own key
//!    record on a first bind, else the route row in force.
//!
//! Then `PersistStore::new(engine)`, the sealed room-key store
//! (`SealedKv::open`), the Reticulum layer, and `Mesh::start`. A start error
//! is logged by its token and the node runs on without a mesh; nothing here
//! panics.
//!
//! The running handle is kept process-wide ([`current`]) so the read API
//! (`GET /v1/mesh/node`) and the Python module's mesh verbs read the same
//! one. [`MeshRuntime::shutdown`] is bounded ([`SHUTDOWN_DEADLINE`]).
//!
//! 0.6 rev 19: the pairing events (`MeshHandle::pairing_events()`) are taken
//! at start and kept for [`crate::add_device`] ([`MeshRuntime::take_pairing_events`]).
//! Taking them tells edge a host listens, so a join is held for the owner;
//! one nobody decides is refused by name when its code expires
//! (`mesh_pairing_expired`). The add-device host denies at once any code shown
//! while its owner has not opened "add a device".

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use ciris_edge::mesh::admit::AdmitConfig;
use ciris_edge::mesh::dialer::{DialAnnounced, DialerConfig};
use ciris_edge::mesh::driver::{Clock, DriverConfig, SystemClock};
use ciris_edge::mesh::frame::Status;
use ciris_edge::mesh::keys::{NodeLinkKeys, OwnRoute, StaticKeySource};
use ciris_edge::mesh::link::LinkLayer;
use ciris_edge::mesh::node::{MeshError, PeerInfo, RequestSigner, WireConfig};
use ciris_edge::mesh::peer::{LinkState, SessionConfig};
use ciris_edge::mesh::request::{ProofVerifier, RequestDoorConfig};
use ciris_edge::mesh::rns::{RnsConfig, RnsDirectConfig, RnsIdentity, RnsLink};
use ciris_edge::mesh::{Mesh, MeshConfig, MeshHandle};
use ciris_edge::store_port::persist::{PersistStore, SealedKv};
use ciris_edge::store_port::{PeerRef, RouteAnswer, StorePort};
use ciris_persist::prelude::Engine;

/// The Reticulum app name and aspects: the full name `ciris.federation.serve`,
/// which is what the 11-21 genesis pinned for canonical-1 (seat-binding-0's
/// transport_destination: app "ciris.federation", aspects ["serve"],
/// destination_hash f57765610245730c77036f1322195343, which this name derives
/// from the ceremony identity; `ciris.edge` would not, and the seat would
/// refuse to start with own_route_pinned_mismatch). Reticulum refuses a dot
/// in the app name, so the same full name is spelled app "ciris" with aspects
/// ["federation", "serve"].
pub const APP_NAME: &str = "ciris";
/// See [`APP_NAME`].
pub const ASPECTS: &[&str] = &["federation", "serve"];
/// The SAME name in the spelling every route row writes (CC ruling 11-30:
/// one name, one spelling, seats and non-seats alike, the ceremony's form so
/// rows compare field for field with canonical-1's pinned binding).
pub const ROW_APP_NAME: &str = "ciris.federation";
/// See [`ROW_APP_NAME`].
pub const ROW_ASPECTS: &[&str] = &["serve"];
/// How long a stop's whole mesh step may take: edge's tasks (aborted at
/// their share of it) and then the Reticulum layer ([`MeshRuntime::shutdown`],
/// CIRISServer#1085).
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
/// The part of a mesh stop's deadline kept for the Reticulum layer after edge
/// (it stops in about 30 ms when edge has let go of it).
pub const LAYER_SHUTDOWN_SHARE: Duration = Duration::from_secs(1);

/// One step of [`MeshRuntime::start`] took this long: logged at INFO, and
/// at WARN past 2 s, so a slow mesh start names its step (an agent boot after
/// a killed serve once spent 24.8 s in `mesh_start` with nothing logged).
fn mesh_start_step(step: &'static str, t0: std::time::Instant) {
    let ms = t0.elapsed().as_millis() as u64;
    if ms > 2_000 {
        tracing::warn!(step, ms, "mesh start: a slow step");
    } else {
        tracing::info!(step, ms, "mesh start: step done");
    }
}
/// The transit X-Wing seed file, beside the node's other identity files.
const TRANSIT_SEED_FILE: &str = "transit.xwing.seed";
/// The sealed store edge keeps room keys in.
const ROOM_STATE_FILE: &str = "edge-room-state.db";

/// The WebSocket side of the mesh (0.7.7), for a client that has no TCP (a
/// browser). Empty: nothing listens and nothing is dialled.
/// [`crate::config::ws_listen`] says which node listens by itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebSocketMesh {
    /// Where to listen (`net.listen_ws`). Plain `ws://`: for `wss://` a proxy
    /// with a certificate stands in front, and this is a loopback address.
    pub listen: Vec<SocketAddr>,
    /// What to dial (`net.bootstrap_ws`): `ws://` and `wss://` URLs.
    pub bootstrap: Vec<String>,
}

/// What the mesh is started with.
#[derive(Clone)]
pub struct MeshStart {
    /// The node's identity directory (Reticulum identity, transit seed).
    pub identity_dir: PathBuf,
    /// The node's data directory (sealed room-key store).
    pub data_dir: PathBuf,
    /// The node's key id (identity-ref of its composite key).
    pub key_id: String,
    /// TCP listen address for the Reticulum server interface.
    pub listen: Option<SocketAddr>,
    /// TCP bootstrap peers.
    pub bootstrap: Vec<SocketAddr>,
    /// The WebSocket listeners and peers the owner named, if any.
    pub ws: WebSocketMesh,
    /// The addresses of the trust root's serve nodes, this node's own left out:
    /// who may be asked to help with a direct link ([`direct_settings`]).
    pub serve_nodes: Vec<SocketAddr>,
    /// The node hands its hello set (its own key record and its route, never
    /// whose it is) to any dialler. Without it a dial by its code cannot begin.
    pub announced: bool,
    /// The host holds an owner binding for this node.
    pub owned: bool,
    /// The host's side of the mailbox (0.6 rev 6: sealed invitations and
    /// their answers reach [`crate::rooms`] through it). `None`: edge counts
    /// deliveries and nothing more.
    pub mail_host: Option<Arc<dyn ciris_edge::mesh::wire::mailbox::MailHost>>,
    /// The call wire's ports (0.6 rev 7). `None`: the production ports over
    /// [`crate::call_wire::CallBook`] and the room-key store; a test may hand
    /// its own.
    pub call_ports: Option<crate::call_wire::CallPorts>,
    /// The first-run choices kept in the home (`crate::setup_options`), and
    /// the class they apply to. `None`: no shaping, relay by default, no
    /// anonymous mode (the rev 5 behaviour).
    pub choices: Option<(
        crate::setup_options::SetupChoices,
        crate::setup_options::NodeClass,
    )>,
    /// 0.6 rev 20: Reticulum interfaces beyond the TCP listen and bootstrap
    /// ones (an RNode LoRa radio when `net.radio.*` asks, `crate::radio`).
    pub interfaces: Vec<ciris_edge::mesh::rns::InterfaceConfig>,
    /// Reticulum TRANSPORT mode: this node answers path requests for, and
    /// forwards links between, the nodes linked to it. 0.5 ran every server
    /// as a transport node (`transport.node`, default on); a NAT'd node
    /// reaches another NAT'd node only through one (CIRISServer#944, #926).
    /// Never on a phone.
    pub transport: bool,
    /// The owner said yes to opening a port on the router
    /// (`transport.port_mapping`). Edge then asks the router (PCP, NAT-PMP,
    /// UPnP-IGD) to forward the Reticulum TCP listener and, on a transport
    /// node, the facilitator's UDP port; never the HTTP API. The same answer
    /// is the local-network consent edge requires for it.
    pub port_mapping: bool,
}

/// A running mesh, its store and its layer.
pub struct MeshRuntime {
    handle: Arc<tokio::sync::RwLock<Option<MeshHandle>>>,
    engine: Arc<Engine>,
    store: Arc<PersistStore>,
    clock: Arc<MeshClock>,
    layer: Arc<RnsLink>,
    key_id: String,
    destination: [u8; 16],
    book: Arc<crate::call_wire::CallBook>,
    /// 0.6 rev 16: the shaping policy this mesh started under (`None`: no
    /// first-run choice, no shaper).
    shaping: Option<ciris_edge::mesh::shape::book::ShapingPolicy>,
    /// 0.6 rev 19: edge's pairing events, taken at start, handed once to the
    /// add-device host ([`Self::take_pairing_events`]).
    pairing: std::sync::Mutex<
        Option<tokio::sync::mpsc::Receiver<ciris_edge::mesh::wire::pairing::PairingEvent>>,
    >,
    /// 0.6 rev 19: the TCP listen address (a contact code's dial hint).
    listen: Option<SocketAddr>,
    /// Whether it hands its hello set to any dialler ([`Self::takes_a_code`]).
    announced: bool,
}

static CURRENT: RwLock<Option<Arc<MeshRuntime>>> = RwLock::new(None);

/// **The public keys this node's mesh is RUNNING on**, read from the keys in
/// use (never from a stored or baked row): the transit X-Wing key and the
/// onion hop key by SHA-256, the Reticulum keys and the destination in hex.
/// A seat's operator compares these with the genesis bundle's binding before
/// the node is opened to the mesh: every one of these keys is minted when
/// its file is absent, so a node can boot cleanly and still not be the seat.
/// `None` before the mesh has started.
#[must_use]
pub fn own_keys_in_use() -> Option<serde_json::Value> {
    use sha2::{Digest, Sha256};
    let g = OWN_ROUTE.read().ok()?;
    let t = &g.as_ref()?.transport;
    let sha = |b: &[u8]| hex::encode(Sha256::digest(b));
    let destination = current().map(|m| hex::encode(m.destination()));
    Some(serde_json::json!({
        "transit_xwing_pubkey_sha256": t.transit_xwing_pubkey.as_deref().map(sha),
        "onion_hop_xwing_pubkey_sha256": t.onion_hop_xwing_pubkey.as_deref().map(sha),
        "reticulum_x25519_pubkey_hex": hex::encode(&t.reticulum_x25519_pubkey),
        "reticulum_ed25519_pubkey_hex": hex::encode(&t.reticulum_ed25519_pubkey),
        "destination_hash_hex": destination,
    }))
}

/// The running mesh of this process, if one started.
#[must_use]
pub fn current() -> Option<Arc<MeshRuntime>> {
    CURRENT.read().ok().and_then(|g| g.clone())
}

/// 0.6 rev 10: tell this process's running mesh that the local store
/// changed (edge `MeshHandle::store_changed`), so its links read the feed
/// again now instead of at the next repeating pass. Every row the server
/// writes straight to the store is followed by this. A no-op with no mesh.
pub async fn wake_store() {
    if let Some(m) = current() {
        m.store_changed().await;
    }
}

/// **Who the canonicals are, for the shaper** (owner, 2026-12-20:
/// "Everyone always knows who canonicals are"). Every serve node of the head
/// of the trust root this node HOLDS, by identity reference: today version
/// 2's three. Not only the seats the node counts: on persist 63.2.1 a node
/// that holds version 2 still counts version 1's one seat, and edge's own
/// read (`seats_in_force_for_node`) would name canonical-1 alone. Edge joins
/// this list with the store's seats in force and drops the node itself; a
/// link agrees the Seat class only when both ends are class Seat and each has
/// the other on its list. Empty when the store holds no trust root.
pub async fn held_serve_seats(engine: &Engine) -> Vec<String> {
    match engine.genesis_in_force().await {
        Ok(f) => f.head.map(|h| h.seats.into_iter().map(|s| s.identity_ref).collect()).unwrap_or_default(),
        Err(e) => {
            tracing::warn!(error = %e, "shaping: the trust root held could not be read; the shaper is given no serve nodes");
            Vec::new()
        }
    }
}

/// **The shaping a server runs when nobody chose one** (owner, 2026-12-20:
/// "Default for servers should be shaping"; Edge's policy for a serve node).
/// A server-class host gets edge's policy for the `Seat` class, owned, relay
/// offered, at the `Offering` position: it offers shaped links and carries
/// calls and files over them (`ShapedOnly` would refuse those). Edge drops
/// `Seat` to the `Server` rate on any link that is not proved seat to seat,
/// and never sheds an obligation peer (the owner and own devices, the other
/// seats, the send set). Any other host: no shaper, as before.
#[must_use]
pub fn serve_default_shaping(device_class: &str) -> Option<ciris_edge::mesh::shape::book::ShapingPolicy> {
    use ciris_edge::mesh::shape::book::{ShapingPolicy, ShapingPosition};
    use ciris_edge::mesh::shape::BudgetClass;
    (device_class == crate::gone::persist::federation::types::device_class::SERVER).then(|| {
        ShapingPolicy::for_node(BudgetClass::Seat, true, false).with_position(ShapingPosition::Offering)
    })
}

/// The class edge's Files plane is told when no shaping policy states one: a
/// phone, or nothing. Which network a phone is on is not known here, and both
/// phone classes have the same bound.
fn fetch_class(device_class: &str) -> Option<ciris_edge::mesh::shape::BudgetClass> {
    use crate::gone::persist::federation::types::device_class as class;
    (device_class == class::PHONE).then_some(ciris_edge::mesh::shape::BudgetClass::PhoneCellular)
}

/// The shortest time between two tellings of [`spawn_arrivals`].
const ARRIVALS_EVERY: std::time::Duration = std::time::Duration::from_millis(500);

/// Tell edge that the store changed when rows ARRIVE by replication. Edge
/// v47.4.4 tells its Files plane only about the rows this node wrote
/// (`MeshHandle::store_changed`), so a file's row or a receipt that arrived
/// started no download until something else did (edge's finding, 12-16).
/// Rows that arrive close together are told once, and the last one always.
/// Remove this when edge does it itself.
fn spawn_arrivals(
    mut arrived: tokio::sync::watch::Receiver<u64>,
    cell: std::sync::Weak<tokio::sync::RwLock<Option<MeshHandle>>>,
) {
    crate::workload::spawn_loop("mesh_arrivals", async move {
        while arrived.changed().await.is_ok() {
            tokio::time::sleep(ARRIVALS_EVERY).await;
            // Seen before it is told: a row that arrives from here on is told
            // in the next round.
            arrived.borrow_and_update();
            // No room for files nobody opened; `disk_watch` wakes edge once
            // there is.
            if crate::disk_watch::level() >= crate::disk_watch::Level::VeryLow {
                continue;
            }
            let Some(cell) = cell.upgrade() else { break };
            let g = cell.read().await;
            let Some(h) = g.as_ref() else { break };
            h.store_changed();
        }
    });
}

impl MeshRuntime {
    /// Counts the rows this node took in by replication: it changes when some
    /// arrive. `None` before the mesh runs and after it stopped.
    pub(crate) async fn rows_admitted(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.handle.read().await.as_ref().map(MeshHandle::admitted)
    }
}

fn set_current(rt: Option<Arc<MeshRuntime>>) {
    if let Ok(mut g) = CURRENT.write() {
        *g = rt;
    }
}

fn wall_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// **The mesh's clock: deadlines on the monotonic timer, dates on the
/// device's own clock, read each time.**
///
/// Edge's `SystemClock` takes the wall time once, at the start, and adds the
/// monotonic timer. On Android, iOS, Linux and macOS that timer stops while
/// the device sleeps, so the mesh's date falls behind by every minute slept.
/// A key counts only from its own date (CC 2.4.1.1), so a person who set up
/// after that late date had no route here: every direct link to a new contact
/// failed (`mesh_peer_no_route_after_hello`) until the app was started again
/// (a person's phone, December 2026).
#[derive(Debug)]
pub struct MeshClock {
    timer: SystemClock,
    wall: fn() -> i64,
}

impl MeshClock {
    fn new() -> Self {
        Self::reading(wall_now_ms)
    }

    fn reading(wall: fn() -> i64) -> Self {
        Self { timer: SystemClock::new(), wall }
    }
}

impl Clock for MeshClock {
    fn now_ms(&self) -> u64 {
        self.timer.now_ms()
    }

    fn wall_ms(&self) -> i64 {
        (self.wall)()
    }
}

/// The words for a key dated `key_ms` where this device's clock reads
/// `now_ms` (both POSIX ms); `None` where the key is not dated ahead.
fn dated_ahead(key_ms: i64, now_ms: i64) -> Option<String> {
    if key_ms <= now_ms {
        return None;
    }
    let t = |ms: i64| {
        chrono::DateTime::from_timestamp_millis(ms).map_or_else(|| format!("{ms} ms"), |d| d.format("%Y-%m-%d %H:%M:%SZ").to_string())
    };
    Some(format!(
        "their key is dated {} and this device's clock reads {}: a key counts only from its own date, so one of the two clocks is wrong",
        t(key_ms),
        t(now_ms)
    ))
}

#[cfg(test)]
mod mesh_clock_tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::{Clock, MeshClock};

    static DEVICE: AtomicI64 = AtomicI64::new(1_000_000);

    /// The device sleeps an hour: its clock moves on and the timer does not.
    #[test]
    fn the_mesh_date_follows_the_device_through_sleep() {
        let c = MeshClock::reading(|| DEVICE.load(Ordering::SeqCst));
        let (timer, date) = (c.now_ms(), c.wall_ms());
        DEVICE.fetch_add(3_600_000, Ordering::SeqCst);
        assert_eq!(c.wall_ms() - date, 3_600_000, "the date moved on with the device");
        assert!(c.now_ms() - timer < 60_000, "deadlines count only the time awake");
    }

    #[test]
    fn a_key_dated_ahead_is_said_with_both_times() {
        assert_eq!(super::dated_ahead(1_000, 1_000), None);
        let said = super::dated_ahead(1_800_003_600_000, 1_800_000_000_000).expect("ahead");
        assert!(said.contains("2027-01-15 09:00:00Z") && said.contains("2027-01-15 08:00:00Z"), "{said}");
    }
}

/// Signs a request's proof with the engine's composite key.
struct EngineSigner(Arc<Engine>);

impl RequestSigner for EngineSigner {
    fn sign(&self, preimage: &[u8]) -> Result<Vec<u8>, &'static str> {
        let engine = Arc::clone(&self.0);
        let preimage = preimage.to_vec();
        let run = move || {
            tokio::runtime::Handle::current().block_on(async move {
                let signer = engine
                    .composite_signer("mesh_request")
                    .map_err(|_| "signer_unavailable")?;
                signer
                    .sign_composite(&preimage)
                    .await
                    .map_err(|_| "signer_refused")
            })
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(run)
            }
            _ => Err("signer_needs_multi_thread_runtime"),
        }
    }
}

/// The key a node presents itself with: `key_record` is a self-signed, Valid
/// `key:record` statement (Verify). Every node asks this of whoever asks it
/// something, so a node asks it of its own record before it goes out with it
/// ([`crate::node_key::end_of_own_record`], CIRISServer#1155).
///
/// # Errors
/// Why the record is not taken, by name.
pub(crate) fn own_record(key_record: &[u8]) -> Result<ciris_verify_core::edition2::keys::KeyRecord, &'static str> {
    use ciris_verify_core::edition2::{keys::check_key_record, Verdict};
    let row = ciris_persist::ask::rows::decode_statement(key_record).map_err(|_| "key_record_undecodable")?;
    let rec = check_key_record(&row.payload).map_err(|_| "key_record_invalid")?;
    if rec.kid != row.kid {
        return Err("key_record_not_self_signed");
    }
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(rec.kid, rec.key.clone());
    match ciris_verify_core::edition2::verify_row_statement(key_record, &keys) {
        Verdict::Valid(_) => Ok(rec),
        // The founding's records name no placement: genuine, and of no use.
        Verdict::Waiting { .. } if row.payload.get_text("cohort_scope").is_none() => Err("key_record_names_no_placement"),
        _ => Err("key_record_not_valid"),
    }
}

/// Of a node's own records the one to go out with: the newest that is taken
/// ([`own_record`]), else the first held.
fn record_to_present(held: Vec<Vec<u8>>) -> Option<Vec<u8>> {
    let at = |st: &[u8]| ciris_persist::ask::rows::decode_statement(st).map_or(0, |r| r.asserted_at_ms);
    let taken = held.iter().filter(|st| own_record(st).is_ok()).max_by_key(|st| at(st)).cloned();
    if taken.is_none() {
        if let Some(why) = held.first().and_then(|st| own_record(st).err()) {
            tracing::warn!(why, "mesh: this node's own key record is one other nodes don't take; they refuse what it asks (CIRISServer#1155)");
        }
    }
    taken.or_else(|| held.into_iter().next())
}

/// Checks a request's proof: the key record is taken ([`own_record`]), and the
/// proof is its key's composite signature over the preimage.
struct RecordVerifier;

impl ProofVerifier for RecordVerifier {
    fn verify(
        &self,
        key_record: &[u8],
        preimage: &[u8],
        proof: &[u8],
    ) -> Result<String, &'static str> {
        let rec = own_record(key_record)?;
        rec.key.verify(preimage, proof).map_err(|_| "proof_invalid")?;
        Ok(ciris_verify_core::edition2::identity_ref(&rec.kid))
    }
}

/// The terms the running mesh published its own route with, kept so an
/// announce can republish it at the wider scope.
struct OwnRouteTerms {
    engine: Arc<Engine>,
    store: Arc<PersistStore>,
    key_id: String,
    transport: ciris_persist::federation::edition2::occurrence::BindTransport,
}

static OWN_ROUTE: RwLock<Option<OwnRouteTerms>> = RwLock::new(None);

/// The transport this node's mesh is RUNNING on (its Reticulum keys, app
/// name and aspects, both X-Wing keys), as its own route row states it. A
/// seat's binding carries the same terms. `None` before the mesh has started.
#[must_use]
pub fn own_bind_transport() -> Option<ciris_persist::federation::edition2::occurrence::BindTransport> {
    OWN_ROUTE.read().ok()?.as_ref().map(|t| t.transport.clone())
}

/// Republish this node's own route after an announce (persist 62.0.3).
///
/// A route published before the announce states `self` and does not
/// replicate to another person's node; `NodeRoute` does not say its scope
/// (next persist cut), so an announce republishes unconditionally. The newer
/// row is the one in force. Call AFTER the federation owner binding is held:
/// a binding whose reading waits counts as none and `own_route_scope`
/// answers `self`. No mesh running (or another node's key): nothing to do,
/// the next mesh start reads the scope itself.
pub async fn republish_own_route_after_announce(node_key_id: &str) {
    let terms = match OWN_ROUTE.read() {
        Ok(g) => g.as_ref().filter(|t| t.key_id == node_key_id).map(|t| {
            (
                Arc::clone(&t.engine),
                Arc::clone(&t.store),
                t.key_id.clone(),
                t.transport.clone(),
            )
        }),
        Err(_) => None,
    };
    let Some((engine, store, key_id, transport)) = terms else {
        tracing::info!(node_key_id, "announce: no running mesh for this node; its next start states the route's scope");
        return;
    };
    let me = PeerRef::new(&key_id);
    if let Err(e) = ensure_own_route(&engine, &store, &me, &key_id, transport, true).await {
        tracing::warn!(node_key_id, error = %format!("{e:#}"), "announce: own route republish failed; the next mesh start retries");
    }
}

const SERVER_CLASS: &str = crate::gone::persist::federation::types::device_class::SERVER;

/// Whether the entry of an ANNOUNCED node, which anybody reads, says that it is a
/// phone or a laptop. The Constitution, 2026-12-27: not now. Nobody at `federation`
/// needs it (CC 3.3.9), and what is published can't be taken back. Such an entry
/// says `server`, as every node's did, until an edition says where else the
/// owner's own nodes read it.
const CLASS_AT_FEDERATION: bool = false;

/// What kind of device the node's own `identity:occurrence` states, on a host of
/// class `host` where the row in force states `stated`.
///
/// CC 6.1.5.3: with no list of the owner's, a personal node takes every cohort
/// of its owner and a server takes no `self`. From 0.6 to 0.7.9 every node
/// stated `server`, a person's phone and laptop too; nothing read it. From
/// persist 63.8.0 on it decides, so every device has to state the truth one
/// version earlier.
///
/// It goes one way only, from `server` to a more exact word to a person's device,
/// so a node changes it twice at most, however its home is started: the app names
/// the class and a start by hand does not. Each change lengthens the chain of
/// rows with which a node introduces itself to a stranger, and past 32 it
/// can't any more (`route_admission_too_large`).
fn class_to_state(host: &'static str, stated: Option<&str>) -> &'static str {
    use crate::gone::persist::federation::types::device_class::{ALL, LAPTOP, PHONE, SERVER};
    let exact = |c: &str| match c {
        PHONE | LAPTOP => 2,
        SERVER => 0,
        _ => 1,
    };
    let kept = stated.filter(|s| exact(s) >= exact(host)).and_then(|s| ALL.into_iter().find(|c| *c == s));
    kept.unwrap_or(host)
}

/// Put the node's route row in the store when the one in force is not ours
/// (first boot, new transport / transit keys, or another device class). Persist
/// produces and admits it; the server only supplies the terms.
///
/// The row carries NO `dial_hints`: an announced node's route sits at
/// `federation`, where anybody reads it, so a hint there would publish the
/// address the node listens on. A contact gets the address from the contact
/// code the person hands over; a serve seat's addresses are in the genesis
/// bundle's seat binding.
async fn ensure_own_route(
    engine: &Arc<Engine>,
    store: &PersistStore,
    me: &PeerRef,
    key_id: &str,
    transport: ciris_persist::federation::edition2::occurrence::BindTransport,
    force: bool,
) -> Result<()> {
    use ciris_persist::federation::edition2::names::RowId as EngineRow;
    use ciris_persist::federation::edition2::occurrence::{publish_bind, BindTerms};

    let now = wall_now_ms();
    let dir = engine.federation_directory();
    let held = ciris_persist::ask::reads::node_routes(dir.as_ref(), key_id).await;
    // v62.0.3: a route row STATES its cohort_scope (None is refused for
    // every bind but a first-bundle seat). Federation where a live owner
    // binding of this node sits at federation (announced), else self.
    // Where that does not read, a route in force stays as it is: only a new one
    // needs the answer.
    let announced = ciris_persist::ask::occurrence_plan::own_route_scope(dir.as_ref(), &key_id.to_owned())
        .await
        .map(|scope| matches!(scope, ciris_persist::ask::produce::BindingScope::Federation));
    let says_class = announced.as_ref().is_ok_and(|a| !a || CLASS_AT_FEDERATION);
    let mut class = if says_class { crate::backend::host_device_class() } else { SERVER_CLASS };
    let prior = match store.node_route(me, now).await {
        Ok(RouteAnswer::Usable { route, .. }) => {
            let stated = held.as_ref().ok().and_then(|h| h.iter().find(|r| r.row.0 == route.row_id.0));
            let stated = stated.map(|r| r.route.device_class.as_str());
            // A serve seat's row is cited in the trust bundle and stays as it is.
            let seat = stated.is_some_and(|s| s != class_to_state(class, stated))
                && held_serve_seats(engine).await.iter().any(|k| k == key_id);
            if says_class {
                class = class_to_state(if seat { SERVER_CLASS } else { class }, stated);
            }
            let same = route.reticulum_x25519_pubkey[..] == transport.reticulum_x25519_pubkey[..]
                && route.reticulum_ed25519_pubkey[..] == transport.reticulum_ed25519_pubkey[..]
                && transport
                    .transit_xwing_pubkey
                    .as_deref()
                    .is_some_and(|t| t == &route.transit_xwing_pubkey[..]);
            if same && !force && (announced.is_err() || stated.is_none_or(|s| s == class)) {
                tracing::info!(row = %hex::encode(route.row_id.0), "mesh: own route in force, kept");
                return Ok(());
            }
            Some(route.row_id.0)
        }
        Ok(other) => {
            tracing::info!(answer = ?other, "mesh: no own route in force; publishing one");
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "mesh: own route read failed; publishing one");
            None
        }
    };
    // WHAT THE NEW ROW NAMES. With a route in force it names that row. With
    // none in force it names the node's roster head AND every route row the
    // node holds about itself (`refs.head` and `refs.further_heads`).
    //
    // Persist reads a route as contested where two or more bindings of the
    // key, none in the past of another, are each unreplaced, and "none is
    // usable until a binding of the key names them all" (`RouteAnswer`).
    // Until 0.7.5 a start with no usable route named only the node's key
    // record, whatever the store already held. A start whose reading only
    // WAITED (2026-12-20: a 0.7.1 node that had been handed trust root
    // version 2 read "undecided") therefore put a second binding beside the
    // first. From then on the route read as contested, every later start
    // added one more rival, and the node ran without a mesh for good, on any
    // release, the upgrade included. A binding that names them all ends it.
    let (head, further_heads) = match prior {
        Some(id) => (EngineRow(id), Vec::new()),
        None => {
            let (head, mut further) =
                ciris_persist::federation::edition2::occurrence::current_roster_heads(dir.as_ref(), key_id)
                    .await
                    .map_err(|e| anyhow!("read the node's roster heads: {e}"))?
                    .ok_or_else(|| anyhow!("own key:record is not held (register_self_key first)"))?;
            let roster_tips = further.len() + 1;
            match held {
                Ok(held) => {
                    for r in held {
                        if says_class {
                            class = class_to_state(class, Some(&r.route.device_class));
                        }
                        if r.row != head && !further.contains(&r.row) {
                            further.push(r.row);
                        }
                    }
                }
                // A route row of this node that does not read is no reason
                // to stop: the new binding names what could be read.
                Err(e) => tracing::warn!(error = %e, "mesh: the node's held route rows could not all be read; the new route names its roster heads only"),
            }
            if !further.is_empty() {
                tracing::warn!(
                    named = further.len() + 1,
                    roster_tips,
                    "mesh: the node holds route rows of its own with none in force; the new route names every one of \
                     them, so one route is in force again"
                );
            }
            (head, further)
        }
    };
    let cohort_scope = match announced {
        Ok(true) => "federation",
        Ok(false) => "self",
        Err(e) => return Err(anyhow!("own route scope: {e}")),
    };
    let terms = BindTerms {
        author: key_id.to_owned(),
        cohort_scope: Some(cohort_scope.into()),
        identity_key_id: key_id.to_owned(),
        occurrence_key_id: key_id.to_owned(),
        device_class: class.into(),
        asserted_at_ms: u64::try_from(now).unwrap_or(0),
        transport: Some(transport),
        head: Some(head),
        further_heads,
        dial_hints: Vec::new(),
        ..Default::default()
    };
    let signer = engine
        .composite_signer("mesh_own_route")
        .map_err(|e| anyhow!("composite signer: {e}"))?;
    let out = publish_bind(dir.as_ref(), Some(signer), Some(signer), &terms)
        .await
        .map_err(|e| anyhow!("publish_bind (own route): {} / {e}", e.kind()))?;
    tracing::info!(row = %out.row_id, landed = out.landed, cohort_scope, class, "mesh: own route published (publish_bind)");
    Ok(())
}

/// The token and a plain line for a start refusal.
fn explain(e: &MeshError) -> &'static str {
    match e {
        MeshError::OwnRouteMissing => "the node's own route row is not in the store",
        MeshError::OwnRouteWaiting(_) => {
            "the node's own route waits on rows the store does not hold yet"
        }
        MeshError::OwnRouteContested(_) => "several rows contest the node's own route",
        MeshError::OwnHelloSetOverBound => "the node's hello set is over the frame bounds",
        MeshError::IdleTimeoutTooShort => {
            "the layer's idle timeout is shorter than replication's quiet interval"
        }
        _ => "the mesh did not start",
    }
}

/// Why a node gave no answer about a person
/// ([`MeshRuntime::fetch_person_answer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchFailed {
    /// No way to it is known here.
    NoRoute(String),
    /// It was asked, or dialled, and nothing came back.
    NoAnswer(String),
}

impl std::fmt::Display for FetchFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRoute(s) | Self::NoAnswer(s) => f.write_str(s),
        }
    }
}

/// The peers already said to be wanted (one info line each), and the pass's
/// totals for the metrics export (CIRISServer#952).
static WANTED_SAID: std::sync::Mutex<Option<std::collections::BTreeSet<String>>> = std::sync::Mutex::new(None);
static WANT_OK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static WANT_NO_ROUTE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// True the first time `node` is reported wanted in this process.
pub fn first_want(node: &str) -> bool {
    let mut g = WANTED_SAID.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    g.get_or_insert_with(Default::default).insert(node.to_owned())
}

/// Book one needed-peer pass: peers edge took, and peers with no route yet.
pub fn count_want(wanted: usize, no_route: usize) {
    WANT_OK.fetch_add(wanted as u64, std::sync::atomic::Ordering::Relaxed);
    WANT_NO_ROUTE.fetch_add(no_route as u64, std::sync::atomic::Ordering::Relaxed);
}

/// (peers named to edge, peers with no route yet), summed over every pass.
#[must_use]
pub fn want_totals() -> (u64, u64) {
    (
        WANT_OK.load(std::sync::atomic::Ordering::Relaxed),
        WANT_NO_ROUTE.load(std::sync::atomic::Ordering::Relaxed),
    )
}

/// Two of edge's replication limits, as a deployment sets them for a SERVE
/// SEAT (`CIRIS_MESH_MAX_WITHHELD`, `CIRIS_MESH_REASK_MAX_INTERVAL_MS`).
/// `None` keeps edge's default, which is right on a person's node: there a
/// prompt re-ask is what opens a room's history to a member who just joined.
///
/// Why a seat sets them (measured on the canonical, 2026-12-08): a seat
/// withholds every other node's `self`-placed rows from a stranger. Once that
/// count passes `max_withheld` (default 1,024) every re-ask pass re-walks the
/// whole feed, and a re-ask is owed on every store change, which on a seat is
/// every arriving node. Values that do not parse, zero, and a re-ask interval
/// under one second are ignored.
#[must_use]
pub fn replicate_settings(max_withheld: Option<&str>, reask_max_ms: Option<&str>) -> (Option<usize>, Option<u64>) {
    (
        max_withheld.and_then(|v| v.trim().parse::<usize>().ok()).filter(|n| *n > 0),
        reask_max_ms.and_then(|v| v.trim().parse::<u64>().ok()).filter(|ms| *ms >= 1_000),
    )
}

/// Two more seat settings, both edge's own config (`None` keeps its default):
///
/// - `CIRIS_MESH_REASK_MIN_INTERVAL_MS`: the shortest gap between two re-ask
///   passes of one session (edge's default is one second). Measured on the
///   canonical 2026-12-08: 21 store changes cost 23,771 audience questions
///   in a minute over four links, because a young session re-asks its whole
///   withheld set on every store change. The cost of raising it: a row that
///   newly opens for a peer reaches it through this node up to that much
///   later. Under one second, over ten minutes, and unparsable are ignored.
/// - `CIRIS_MESH_DIAL_ANNOUNCED` (`all` | `direct` | `never`): which merely
///   announced destinations the node dials. A seat hears every node that
///   connects to it announce one hop away and dialled each of them, then
///   redialled each after it left; nodes dial their seat, so a seat sets
///   `never` (preferred and wanted destinations are always dialled).
#[must_use]
pub fn seat_dial_settings(reask_min_ms: Option<&str>, dial_announced: Option<&str>) -> (Option<u64>, Option<DialAnnounced>) {
    (
        reask_min_ms
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|ms| (1_000..=600_000).contains(ms)),
        dial_announced.and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "all" => Some(DialAnnounced::All),
            "direct" | "direct_only" => Some(DialAnnounced::DirectOnly),
            "never" => Some(DialAnnounced::Never),
            _ => None,
        }),
    )
}

/// What the node hands edge for direct links (NAT traversal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectSettings {
    /// The Reticulum layer's part: `None` leaves the layer off (no
    /// facilitator and none served: every request is refused).
    pub rns: Option<RnsDirectConfig>,
    /// The node proposes upgrades.
    pub proposing: bool,
    /// A facilitator is set (proposing and accepting both need one).
    pub has_facilitator: bool,
}

/// **Direct links through NAT**, as 0.5 set them (`compose::direct_links`,
/// CIRISEdge#805/#915): ON by default.
///
/// - A node with a bootstrap peer proposes through it. `facilitator`
///   (`CIRIS_DIRECT_LINK_FACILITATOR`) names another `host:port`; `bootstrap`
///   or unset is the first IPv4 bootstrap peer (the first of any family when
///   none is IPv4); `off` or empty turns proposing off.
/// - The second NAT observer is the bootstrap peer's port + 1 (a facilitator
///   named by hand has none).
/// - A transport node serves a facilitator on UDP beside its listener
///   (`port_override`, `CIRIS_DIRECT_LINK_FACILITATOR_PORT`, moves it; 0 turns
///   serving off) and answers on the next port too.
///
/// * The other serve nodes of the trust root (`serve_nodes`) are asked in turn
///   when the first says nothing (0.7.7): until then one silent host ended
///   every new direct link. Only they: whoever is asked sees this node's
///   address. A facilitator named by hand stays the only one.
///
/// Whether an address may be shown to a given peer is edge's question of the
/// store (CC 5.4.6), asked per proposal; nothing here decides it.
#[must_use]
pub fn direct_settings(
    transport: bool,
    listen: Option<SocketAddr>,
    bootstrap: &[SocketAddr],
    facilitator: Option<&str>,
    port_override: Option<&str>,
    serve_nodes: &[SocketAddr],
) -> DirectSettings {
    let chosen = facilitator.map(str::trim);
    let proposing = !chosen.is_some_and(|v| v.is_empty() || v.eq_ignore_ascii_case("off"));
    let by_hand = matches!(chosen, Some(v) if proposing && !v.eq_ignore_ascii_case("bootstrap"));
    // The facilitator is asked over IPv4: edge's observer socket is IPv4
    // only, and edge takes a literal address as given. The dial list keeps
    // the seats' signed order (compose `split_hints`), so a seat whose first
    // tcp literal is IPv6 would otherwise be handed to edge as an IPv6
    // facilitator that no probe can reach (CIRISServer#1044). So: the first
    // IPv4 bootstrap peer whatever the order, an IPv6 one only when there is
    // no other.
    let first = bootstrap.iter().find(|a| a.is_ipv4()).or_else(|| bootstrap.first());
    let (facilitator, facilitator2) = if !proposing {
        (None, None)
    } else if by_hand {
        (chosen.map(str::to_owned), None)
    } else {
        (
            first.map(ToString::to_string),
            first.and_then(|a| a.port().checked_add(1).map(|p| SocketAddr::new(a.ip(), p).to_string())),
        )
    };
    let mut facilitators: Vec<String> = Vec::new();
    if proposing && !by_hand {
        for a in serve_nodes.iter().filter(|a| a.is_ipv4()).map(ToString::to_string) {
            if facilitators.len() < MORE_FACILITATORS && facilitator.as_deref() != Some(a.as_str()) && !facilitators.contains(&a) {
                facilitators.push(a);
            }
        }
    }
    let serve_facilitator = match (transport, listen) {
        (true, Some(l)) => match port_override.map(str::trim) {
            Some(v) => match v.parse::<u16>() {
                Ok(0) => None,
                Ok(p) => Some(p),
                Err(_) => Some(l.port()),
            },
            None => Some(l.port()),
        },
        _ => None,
    };
    let has_facilitator = facilitator.is_some();
    let rns = (has_facilitator || serve_facilitator.is_some()).then(|| RnsDirectConfig {
        facilitator,
        facilitator2,
        facilitators,
        serve_facilitator,
        serve_second_port: serve_facilitator.is_some(),
        accept: true,
        ..Default::default()
    });
    DirectSettings { rns, proposing, has_facilitator }
}

/// One log line per direct-link transition, from edge's path feed: a link
/// moving onto a punched path, an upgrade that ended without one, and a
/// punched path going down. The cross-NAT check reads these lines.
fn spawn_path_log(mut rx: tokio::sync::mpsc::Receiver<ciris_edge::mesh::path_events::PathEvent>) {
    use ciris_edge::mesh::path_events::PathEventKind as K;
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let link = ev.link.map(|l| format!("{:016x}", l.0)).unwrap_or_default();
            let peer = ev.peer.as_ref().map(ToString::to_string).unwrap_or_default();
            match ev.kind {
                K::DirectUp { proposed_by_us, took_ms, .. } => tracing::info!(
                    link = %link, peer = %peer, proposed_by_us, took_ms,
                    "direct link ESTABLISHED: this link moved onto a punched path"
                ),
                K::DirectDown { up_for_ms, back_on, cause } => tracing::info!(
                    link = %link, peer = %peer, up_for_ms, back_on = ?back_on, cause,
                    "direct link LOST: the link is back on its earlier path"
                ),
                K::DirectFailed { failure, reject_reason, proposed_by_us, attempt, retry_in_ms, .. } => tracing::info!(
                    link = %link, peer = %peer, failure, reject_reason = ?reject_reason, proposed_by_us, attempt,
                    retry_in_ms = ?retry_in_ms,
                    "direct link not established: the link stays on the relay"
                ),
                K::PathChanged { from, to } => tracing::debug!(
                    link = %link, peer = %peer, from = ?from, to = ?to, "mesh: a link's path changed"
                ),
                _ => {}
            }
        }
    });
}

/// Most facilitators asked after the first: leviculum asks four in all.
const MORE_FACILITATORS: usize = 3;

/// Whose word it is that this node may ask the router: the operator's who
/// installed a server, or the owner's own yes.
fn router_consent() -> ciris_edge::mesh::rns::ConsentReason {
    use ciris_edge::mesh::rns::ConsentReason;
    if crate::host_kind::is_server_install() {
        ConsentReason::ServerInstall
    } else {
        ConsentReason::PortMappingOptIn
    }
}

/// The bootstrap peers edge reads as LAN peers (RFC 1918, link-local,
/// unique-local), by edge's own classifier, so this host and edge cannot
/// disagree about which address needs the user's consent.
fn lan_bootstrap(bootstrap: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    use ciris_edge::mesh::rns::InterfaceConfig;
    bootstrap
        .iter()
        .copied()
        .filter(|target| {
            InterfaceConfig::TcpClient { target: *target, transit: None, ifac: None }
                .local_network_use()
                .is_some()
        })
        .collect()
}

impl MeshRuntime {
    /// Router port mapping as edge reports it: states and counts, never an
    /// address or a port.
    #[must_use]
    pub fn port_mapping(&self) -> ciris_edge::mesh::rns::PortMappingGauges {
        self.layer.port_mapping()
    }

    /// The owner's answer about the router, for the mesh running now: on asks
    /// for the ports, off closes them at once.
    ///
    /// # Errors
    /// Edge's, as text.
    pub async fn set_port_mapping(&self, on: bool) -> std::result::Result<(), String> {
        use ciris_edge::mesh::rns::LocalNetworkConsent;
        let consent = if on {
            LocalNetworkConsent::Given { reason: router_consent() }
        } else {
            LocalNetworkConsent::NotGiven
        };
        self.layer.set_port_mapping(on, consent).await.map_err(|e| e.to_string())
    }

    /// Start the mesh. `Ok(None)`: edge refused the start (logged by token);
    /// the node runs on without a mesh. `Err`: a host-side step failed.
    ///
    /// # Errors
    /// The Reticulum layer, the transit key or the own route could not be
    /// set up.
    pub async fn start(engine: Arc<Engine>, s: MeshStart) -> Result<Option<Arc<Self>>> {
        std::fs::create_dir_all(&s.identity_dir).ok();
        std::fs::create_dir_all(&s.data_dir).ok();
        let me = PeerRef::new(&s.key_id);
        let own_kid = ciris_verify_core::edition2::identity_ref_thumbprint(&s.key_id)
            .ok_or_else(|| anyhow!("node key id {} is not an identity-ref", s.key_id))?;

        // The Reticulum layer: its keys go into the route row.
        let mut rns = RnsConfig::new(
            RnsIdentity::File {
                path: s.identity_dir.join("reticulum.identity"),
            },
            APP_NAME,
            ASPECTS,
        );
        rns.listen = s.listen.into_iter().collect();
        rns.bootstrap = s.bootstrap.clone();
        rns.listen_ws.clone_from(&s.ws.listen);
        rns.bootstrap_ws.clone_from(&s.ws.bootstrap);
        if !s.ws.listen.is_empty() || !s.ws.bootstrap.is_empty() {
            tracing::info!(listen = ?s.ws.listen, peers = s.ws.bootstrap.len(), "mesh: WebSocket links, as the owner set them");
        }
        if !s.ws.listen.is_empty() {
            tracing::info!(
                "mesh: the WebSocket listener speaks plain ws://; a browser on an https page needs wss://, from a \
                 proxy with a certificate in front of it"
            );
        }
        // Edge v47.3.0 builds nothing that touches the local network unless
        // the host records the user's consent. The one such thing this host
        // configures is a bootstrap peer at a LAN address, and that address is
        // one its operator named (`--bootstrap`, the config file): naming it is
        // the choice, so it is recorded as one. A node whose peers are all
        // public or loopback records nothing, and asks for nothing local.
        // Router port mapping stays off: it has its own switch, and its own
        // question to the user.
        let lan_peers = lan_bootstrap(&s.bootstrap);
        if !lan_peers.is_empty() {
            tracing::info!(
                peers = lan_peers.len(),
                "mesh: a bootstrap peer at a LAN address was configured; recording local-network \
                 consent for it (edge refuses a LAN peer without it)"
            );
            rns = rns.with_local_network_consent(ciris_edge::mesh::rns::ConsentReason::UserStartedDiscovery);
        }
        // Said either way (0.7.7): edge turns port mapping on by itself from
        // its leviculum 0.35 release, and an owner's "no" stays a no.
        rns = rns.with_port_mapping(s.port_mapping);
        if s.port_mapping {
            tracing::info!(
                "mesh: router port mapping is on (the owner's yes, or a server's default); edge asks the router for the \
                 mesh listener's TCP port and the facilitator's UDP port (never the HTTP API)"
            );
            rns = rns.with_local_network_consent(router_consent());
        }
        rns.interfaces.extend(s.interfaces.iter().cloned());
        rns.enable_transport = s.transport;
        tracing::info!(transport = s.transport, "mesh: reticulum transport mode (forwards for linked nodes when on)");
        // Direct links through NAT (CIRISServer#953). Two nodes joined
        // through a transport node move onto a punched path when they can,
        // so the relay carries the first contact and not the conversation.
        let direct = direct_settings(
            s.transport,
            s.listen,
            &s.bootstrap,
            std::env::var("CIRIS_DIRECT_LINK_FACILITATOR").ok().as_deref(),
            std::env::var("CIRIS_DIRECT_LINK_FACILITATOR_PORT").ok().as_deref(),
            &s.serve_nodes,
        );
        tracing::info!(
            // A node proposes only when it is allowed to AND has someone to ask.
            proposing = direct.proposing && direct.has_facilitator,
            facilitator = ?direct.rns.as_ref().and_then(|d| d.facilitator.clone()),
            second_observer = ?direct.rns.as_ref().and_then(|d| d.facilitator2.clone()),
            then_asked = ?direct.rns.as_ref().map(|d| d.facilitators.clone()).unwrap_or_default(),
            serve_facilitator = ?direct.rns.as_ref().and_then(|d| d.serve_facilitator),
            "direct links: NAT traversal settings handed to edge (a node proposes through its \
             facilitator; a transport node serves one on UDP beside its listener)"
        );
        if direct.proposing && !direct.has_facilitator {
            tracing::warn!(
                transport = s.transport,
                "direct links: no meeting point: this node knows no bootstrap peer, so it never asks for a direct link \
                 and its calls and files stay on the relay. Name one with CIRIS_DIRECT_LINK_FACILITATOR=ip:port"
            );
        }
        rns.direct.clone_from(&direct.rns);
        let idle = rns.idle_timeout;
        let step_t0 = std::time::Instant::now();
        let layer = Arc::new(
            RnsLink::new(rns)
                .await
                .map_err(|e| anyhow!("reticulum layer: {e}"))?,
        );
        mesh_start_step("reticulum_layer", step_t0);
        let keys = layer.own_keys();

        // The transit key (edge custody, a seed file beside the identity).
        let transit = StaticKeySource::EdgeCustody {
            path: s.identity_dir.join(TRANSIT_SEED_FILE),
        }
        .resolve()
        .map_err(|e| anyhow!("transit key: {e}"))?;
        let transit_pub = transit.public();

        // The onion hop key (CC 3.3.6.2): its own seed in edge custody beside
        // the transit seed. Every node relays by default, so every node writes
        // it on its route row; a pinned seat is checked against it.
        let hop_seed = ciris_edge::onion::hop_key::hop_seed_path(&s.identity_dir.join(TRANSIT_SEED_FILE));
        let hop = ciris_edge::onion::hop_key::OwnHopKey::resolve(
            StaticKeySource::EdgeCustody {
                path: hop_seed.clone(),
            },
            &transit_pub,
        )
        .map_err(|e| anyhow!("onion hop key: {} ({e})", e.token()))?;
        let hop_pub = hop.route_row_bytes();

        let store = Arc::new(PersistStore::new(Arc::clone(&engine)));
        let step_t0 = std::time::Instant::now();
        let route_transport = ciris_persist::federation::edition2::occurrence::BindTransport {
            reticulum_x25519_pubkey: keys.reticulum_x25519.to_vec(),
            reticulum_ed25519_pubkey: keys.reticulum_ed25519.to_vec(),
            app_name: ROW_APP_NAME.into(),
            aspects: ROW_ASPECTS.iter().map(|a| (*a).to_owned()).collect(),
            transit_xwing_pubkey: Some(transit_pub.to_vec()),
            onion_hop_xwing_pubkey: Some(hop_pub.to_vec()),
        };
        ensure_own_route(&engine, &store, &me, &s.key_id, route_transport.clone(), false)
            .await
            .context("mesh: the node's own route")?;
        if let Ok(mut g) = OWN_ROUTE.write() {
            *g = Some(OwnRouteTerms {
                engine: Arc::clone(&engine),
                store: Arc::clone(&store),
                key_id: s.key_id.clone(),
                transport: route_transport,
            });
        }
        mesh_start_step("own_route", step_t0);

        // Room keys: the engine's sealed key-value store.
        let mut wire = WireConfig::default();
        wire.mail_host = s.mail_host.clone();
        // The shaper's seat list: every serve node of the trust root held
        // (owner, 2026-12-20: "Everyone always knows who canonicals are").
        // Edge joins it with the store's seats in force and drops this node;
        // a link agrees the Seat class only when both ends are class Seat and
        // each has the other on its list (edge 47.5.4).
        let seats_held = held_serve_seats(&engine).await;
        let serve_seats = seats_held.clone();
        tracing::info!(seats = serve_seats.len(), "shaping: the serve nodes of the trust root held, given to the shaper");
        wire.serve_seats = serve_seats.iter().map(|k| PeerRef::new(k)).collect();
        // The direct-link policy core reads the same settings as the layer.
        wire.direct = Some(ciris_edge::mesh::wire::direct::DirectWireConfig {
            core: ciris_edge::mesh::direct::DirectConfig {
                proposing: direct.proposing,
                has_facilitator: direct.has_facilitator,
                ..ciris_edge::mesh::direct::DirectConfig::default()
            },
            ..ciris_edge::mesh::wire::direct::DirectWireConfig::default()
        });
        // The Files plane (0.6 rev 6). On persist at this pin every blob
        // verb answers `Unavailable`; the file routes fall back to inline
        // rows for small files and refuse larger ones by name.
        // Edge bounds what a phone fetches on its own (16 MiB a file) only
        // when it knows it is one, and it learned that from the shaping
        // policy alone: with no policy saved there was no bound on a phone
        // either. Other classes have none here; `disk_watch` stops the
        // fetching before the disk runs short.
        wire.blob = Some(ciris_edge::mesh::wire::blob::BlobWireConfig {
            device_class: fetch_class(crate::backend::host_device_class()),
            ..Default::default()
        });
        // Calls (0.6 rev 7): edge 47's call wire. Calls ride the media plane
        // (`wire.media_plane`, edge's default ON); a shaped-only node refuses
        // every call by name (`call_refused_shaped_only`).
        let book = crate::call_wire::CallBook::new();
        let handle_cell: crate::call_wire::HandleCell = Arc::new(tokio::sync::RwLock::new(None));
        let ports = s.call_ports.clone().unwrap_or_else(|| crate::call_wire::CallPorts {
            members: Arc::new(crate::call_wire::BookMembers {
                engine: Arc::clone(&engine),
                book: Arc::clone(&book),
            }),
        });
        wire.call = Some(ciris_edge::mesh::wire::call::CallWireConfig {
            me: me.clone(),
            members: ports.members,
            signer: Arc::new(crate::call_wire::EngineBindingSigner(Arc::clone(&engine))),
            clock: Arc::new(ciris_edge::call::api::SystemClock),
        });
        // A call's keys come from an MLS group of its own (0.7.2). The door
        // reads who may be in it from this node's store; the groups are kept
        // in the sealed state below (without it edge runs no MLS, and every
        // call is refused by name: `call_no_groups`).
        wire.mls = Some(ciris_edge::mesh::wire::mls::MlsWireConfig::with_store_door(
            Arc::clone(&store) as Arc<dyn StorePort>,
            Arc::new(|| u64::try_from(wall_now_ms()).unwrap_or(0)),
            Arc::new(|token| tracing::debug!(token, "mls: the leaf door")),
        ));
        let step_t0 = std::time::Instant::now();
        match SealedKv::open(&store, s.data_dir.join(ROOM_STATE_FILE)).await {
            Ok(kv) => wire.room_state = Some(Arc::new(kv)),
            Err(e) => tracing::warn!(error = %e, "mesh: sealed room-key store did not open; no rooms wire and no calls"),
        }
        mesh_start_step("sealed_room_state", step_t0);

        let step_t0 = std::time::Instant::now();
        let record = engine
            .federation_directory()
            .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, &s.key_id)
            .await
            .map_err(|e| anyhow!("read own key:record: {e}"))?;
        let record = record_to_present(record).ok_or_else(|| anyhow!("own key:record is not held"))?;
        mesh_start_step("own_key_record", step_t0);
        let clock = Arc::new(MeshClock::new());
        let seat_dial = seat_dial_settings(
            std::env::var("CIRIS_MESH_REASK_MIN_INTERVAL_MS").ok().as_deref(),
            std::env::var("CIRIS_MESH_DIAL_ANNOUNCED").ok().as_deref(),
        );
        // What the mesh shapes: the person's first-run choice, or, with none, the
        // serve default on a server (owner, 2026-12-20: "Default for servers should
        // be shaping"; canonicals at the Seat rate). A device with no choice: none.
        // Only a node the trust root seats as a serve node takes the default:
        // `host_device_class` reads every non-phone host as `server`, so the
        // class alone would make every desktop and laptop shape.
        let is_serve_node = seats_held.iter().any(|k| *k == s.key_id);
        let applied_shaping = match s.choices {
            Some((c, class)) => Some(crate::setup_options::shaping_policy(&c, class, s.owned)),
            None if is_serve_node => serve_default_shaping(crate::backend::host_device_class()),
            None => None,
        };
        let cfg = MeshConfig {
            store: Arc::clone(&store) as Arc<dyn StorePort>,
            layer: Arc::clone(&layer) as Arc<dyn LinkLayer>,
            me: me.clone(),
            own_kid,
            link_keys: NodeLinkKeys {
                transit: StaticKeySource::Custody(transit),
                onion_hop: Some(StaticKeySource::EdgeCustody { path: hop_seed }),
                own_route: OwnRoute::Publish,
            },
            prefer: Vec::new(),
            dialer: {
                let mut dialer = DialerConfig::default();
                if let Some(d) = seat_dial.1 {
                    dialer.dial_announced = d;
                }
                dialer
            },
            driver: {
                let (max_withheld, reask_max_ms) = replicate_settings(
                    std::env::var("CIRIS_MESH_MAX_WITHHELD").ok().as_deref(),
                    std::env::var("CIRIS_MESH_REASK_MAX_INTERVAL_MS").ok().as_deref(),
                );
                let mut driver = DriverConfig::default();
                if let Some(n) = max_withheld {
                    driver.replicate.max_withheld = n;
                }
                if let Some(ms) = reask_max_ms {
                    driver.replicate.reask_max_interval_ms = ms;
                }
                // The floor never passes the ceiling.
                if let Some(ms) = seat_dial.0 {
                    driver.replicate.reask_min_interval_ms = ms.min(driver.replicate.reask_max_interval_ms);
                }
                tracing::info!(
                    max_withheld = driver.replicate.max_withheld,
                    reask_max_interval_ms = driver.replicate.reask_max_interval_ms,
                    from_settings = max_withheld.is_some() || reask_max_ms.is_some(),
                    reask_min_interval_ms = driver.replicate.reask_min_interval_ms,
                    dial_announced = ?seat_dial.1.unwrap_or_default(),
                    dial_from_settings = seat_dial.0.is_some() || seat_dial.1.is_some(),
                    "mesh: replication limits (a serve seat sets CIRIS_MESH_MAX_WITHHELD and \
                     CIRIS_MESH_REASK_MAX_INTERVAL_MS; a person's node keeps edge's defaults)"
                );
                driver
            },
            session: SessionConfig::default(),
            // 0.6 rev 19: a device join is HELD by edge until the owner matches
            // the two screens (up to the pairing code's ttl); the door must
            // keep the request pending that long, or a confirmed join's answer
            // finds no pending request and is never sent.
            request_door: {
                let mut d = RequestDoorConfig {
                    pending_ttl_ms: ciris_edge::mesh::wire::pairing::PAIRING_TTL_MS + 30_000,
                    ..RequestDoorConfig::default()
                };
                // A device being added asks the owner's node several times in
                // a row (voice, carried rows, owner binding, its person's
                // rooms, a room key per room): its own lane, so the default 3
                // per key per minute does not answer `Busy` halfway through.
                // The seat door itself answers only the device it awaits.
                d.lanes.push((
                    crate::add_device::SEAT_KIND,
                    ciris_edge::mesh::request::LaneBudget {
                        per_key_per_window: 60,
                        per_link_per_window: 60,
                        max_pending: 4,
                    },
                ));
                // A gateway is asked for every message and call to a phone that
                // sleeps, and a phone gives its handles in parts; two devices ask
                // each other whether they are awake (0.7.12). What is sent to a
                // phone has its own limits (`crate::wake::Limits`).
                for kind in [crate::wake::WAKE_KIND, crate::rooms::wake::HANDLES_KIND] {
                    d.lanes.push((
                        kind,
                        ciris_edge::mesh::request::LaneBudget { per_key_per_window: 60, per_link_per_window: 60, max_pending: 64 },
                    ));
                }
                // The places of one agent, while they settle which decides.
                d.lanes.push((
                    crate::agent_decisions::DECIDES_KIND,
                    ciris_edge::mesh::request::LaneBudget {
                        per_key_per_window: crate::agent_decisions::TOLD_PER_MINUTE,
                        per_link_per_window: crate::agent_decisions::TOLD_PER_MINUTE,
                        max_pending: 8,
                    },
                ));
                d
            },
            admit: AdmitConfig::default(),
            wire,
            signer: Arc::new(EngineSigner(Arc::clone(&engine))),
            verifier: Arc::new(RecordVerifier),
            own_key_record: Arc::from(record),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            layer_idle_timeout: Some(idle),
            announced: s.announced,
            owned: s.owned,
            mail_opt_out: false,
            // The person's shaping position from first run (edge's policy for
            // the class, with relay opted out when they turned relay off).
            // Without a choice: a SERVER shapes by default (`serve_default`),
            // a person's device does not.
            shaping: applied_shaping.clone(),
            // Every node relays by default (its hop key is on its route row
            // and in `link_keys.onion_hop`); it sends anonymously only in
            // anonymous mode, which is turned on below when the person chose
            // it. Relay off is the owner's opt-out (ignored by edge on a seat).
            onion: Some(ciris_edge::mesh::wire::onion::OnionConfig {
                relay: match s.choices {
                    Some((c, _)) if !c.relay => {
                        ciris_edge::mesh::wire::onion::RelaySetting::OptedOut
                    }
                    _ => ciris_edge::mesh::wire::onion::RelaySetting::Default,
                },
                device: match s.choices.map(|(_, class)| class) {
                    Some(class) if class.is_phone() => {
                        // TODO(0.6 setup): the host does not report Wi-Fi or
                        // charging yet; edge's phone policy relays only on both.
                        ciris_edge::mesh::wire::onion::DeviceRelay::Phone {
                            wifi: class == crate::setup_options::NodeClass::PhoneWifi,
                            charging: false,
                        }
                    }
                    _ => ciris_edge::mesh::wire::onion::DeviceRelay::Fixed,
                },
                ..ciris_edge::mesh::wire::onion::OnionConfig::default()
            }),
        };
        let want_anonymous = s.choices.is_some_and(|(c, _)| c.anonymous);
        // 0.6 rev 16: the applied first-run choices, logged beside `announced`,
        // so the next start's choices can be checked from the log.
        let shaping_applied = match (s.choices, &applied_shaping) {
            (Some((c, class)), _) => format!("{:?} (class {class:?})", c.shaping),
            (None, Some(_)) => "serve default (no first-run choice; class Seat, offering)".to_owned(),
            (None, None) => "none (no first-run choice; no shaper)".to_owned(),
        };
        let relay_applied = match s.choices {
            Some((c, _)) if !c.relay => "opted_out",
            _ => "default",
        };
        let step_t0 = std::time::Instant::now();
        let started = Mesh::start(cfg).await;
        mesh_start_step("edge_mesh_start", step_t0);
        match started {
            Ok(handle) => {
                if want_anonymous {
                    match handle.onion_enable_anonymous() {
                        Ok(t) => tracing::info!(token = t, "mesh: anonymous mode on (first-run choice)"),
                        Err(r) => tracing::warn!(
                            token = r.token,
                            "mesh: anonymous mode was chosen but edge refused it at start"
                        ),
                    }
                }
                let destination = handle.own_destination();
                tracing::info!(
                    destination = %hex::encode(destination),
                    listen = ?s.listen,
                    bootstrap = s.bootstrap.len(),
                    announced = s.announced,
                    shaping = %shaping_applied,
                    relay = relay_applied,
                    anonymous = want_anonymous,
                    "mesh started (edge 47)"
                );
                crate::field_log::build_line();
                if let Some(rx) = handle.events() {
                    crate::field_log::spawn_refusals(rx);
                }
                if let Some(rx) = handle.path_events() {
                    spawn_path_log(rx);
                }
                let pairing = handle.pairing_events();
                // CIRISServer#921: serve the rows this node holds about a
                // person to a linked contact that asks (edge PERSON_ROWS); the
                // asker takes them through its own door.
                handle.on_request(
                    ciris_edge::mesh::person_rows::PERSON_ROWS_KIND,
                    handle.person_rows_handler(),
                );
                let arrived = handle.admitted();
                *handle_cell.write().await = Some(handle);
                // A canonical holds no files and sees every row: not there.
                if !engine.is_canonical(&s.key_id).await.unwrap_or(false) {
                    spawn_arrivals(arrived, Arc::downgrade(&handle_cell));
                    crate::network_watch::spawn(Arc::downgrade(&handle_cell));
                }
                let rt = Arc::new(Self {
                    handle: handle_cell,
                    engine: Arc::clone(&engine),
                    store,
                    clock,
                    layer,
                    key_id: s.key_id,
                    destination,
                    book,
                    shaping: applied_shaping,
                    pairing: std::sync::Mutex::new(pairing),
                    listen: s.listen,
                    announced: s.announced,
                });
                set_current(Some(Arc::clone(&rt)));
                Ok(Some(rt))
            }
            Err(e) => {
                tracing::error!(token = e.token(), error = %e, "{}; the node runs without a mesh", explain(&e));
                layer.shutdown().await;
                Ok(None)
            }
        }
    }

    /// The shaping policy this mesh started under (0.6 rev 16); `None`: no
    /// first-run choice, no shaper.
    pub fn shaping(&self) -> Option<&ciris_edge::mesh::shape::book::ShapingPolicy> {
        self.shaping.as_ref()
    }

    /// Edge's file-size check under this mesh's shaping policy
    /// (`ShapingPolicy::check_file_size`): a shaped_only node refuses a file
    /// over 64 KiB with edge's `mesh_shape_file_too_large`; any other
    /// position, or no policy, allows any size.
    ///
    /// # Errors
    /// Edge's token.
    pub fn check_file_size(&self, size_bytes: u64) -> Result<(), &'static str> {
        self.shaping.as_ref().map_or(Ok(()), |p| p.check_file_size(size_bytes))
    }

    /// The running handle, without waiting (a `try_read`): `None` while the
    /// handle is being written or the mesh stopped. Sync callers (the
    /// EDGE-47.0.1 load-pressure binding) use it.
    pub fn with_handle<T>(&self, f: impl FnOnce(&MeshHandle) -> T) -> Option<T> {
        let g = self.handle.try_read().ok()?;
        g.as_ref().map(f)
    }

    /// 0.6 rev 19: edge's pairing events, once (the add-device host takes
    /// them; a second call answers `None`).
    pub fn take_pairing_events(
        &self,
    ) -> Option<tokio::sync::mpsc::Receiver<ciris_edge::mesh::wire::pairing::PairingEvent>> {
        self.pairing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// 0.6 rev 19: this node's Reticulum transport identity, X25519 (32) then
    /// Ed25519 (32): what a contact code's endpoint carries.
    #[must_use]
    pub fn transport_identity(&self) -> [u8; 64] {
        let k = self.layer.own_keys();
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&k.reticulum_x25519);
        out[32..].copy_from_slice(&k.reticulum_ed25519);
        out
    }

    /// 0.6 rev 19: the TCP listen address this mesh started with.
    #[must_use]
    pub fn listen(&self) -> Option<SocketAddr> {
        self.listen
    }

    /// Whether whoever holds this node's code reaches it: it hands its own key
    /// record and route to whoever opens a link to it. Not whether it is listed
    /// as its owner's, which the owner binding says.
    #[must_use]
    pub fn takes_a_code(&self) -> bool {
        self.announced
    }

    /// This node's edition-2 endpoint: its Reticulum transport identity and,
    /// when it listens on a specific address, that TCP listener as the one
    /// dial hint. A wildcard listen (`0.0.0.0`) names no address a stranger
    /// could dial, so it rides no hint; the node's signed route row is what
    /// authenticates either way (CC 2.6.8).
    #[must_use]
    pub fn endpoint(&self) -> ciris_verify_core::edition2::fedcode::Endpoint {
        use ciris_verify_core::edition2::fedcode::{Endpoint, Hint};
        let hints = match self.listen {
            Some(a) if !a.ip().is_unspecified() => vec![Hint::Tcp {
                host: a.ip().to_string(),
                port: a.port(),
            }],
            _ => Vec::new(),
        };
        Endpoint {
            transport_identity: self.transport_identity(),
            hints,
        }
    }

    /// This node's CIRIS-V4 NODE code (CIRISServer#920): the code
    /// `POST /v1/contacts` takes. `(code, qr_payload)`.
    ///
    /// # Errors
    /// Verify's encoder's token, or `node_not_an_identity_ref`.
    pub fn node_code_v4(&self) -> Result<(String, String), &'static str> {
        use ciris_verify_core::edition2::fedcode::FedCodeE2;
        let kid = ciris_verify_core::edition2::identity_ref_thumbprint(&self.key_id)
            .ok_or("node_not_an_identity_ref")?;
        let code = FedCodeE2::node(kid, self.endpoint());
        match (code.encode(), code.encode_qr()) {
            (Ok(c), Ok(q)) => Ok((c, q)),
            (Err(e), _) | (_, Err(e)) => Err(e.token()),
        }
    }

    /// The running handle, held for reading (the rooms wire, the mailbox,
    /// the Files plane). `None` inside once the mesh stopped.
    pub async fn handle(&self) -> tokio::sync::OwnedRwLockReadGuard<Option<MeshHandle>> {
        Arc::clone(&self.handle).read_owned().await
    }

    /// Ask up to three linked nodes for the text of a row held without it
    /// (`rooms::texts_owed`). How many were asked: none where no unshaped link
    /// stands or every one has its four requests out.
    pub async fn fetch_text(&self, row: [u8; 32]) -> u32 {
        let g = self.handle().await;
        match g.as_ref() {
            Some(h) => h.fetch_disclosures(ciris_edge::store_port::RowId(row)).await,
            None => 0,
        }
    }

    /// Wake edge's links: the local store changed (a row this server put).
    pub async fn store_changed(&self) {
        let g = self.handle().await;
        if let Some(h) = g.as_ref() {
            h.store_changed();
        }
    }

    /// The anonymous tier on this node's own deal now: per-layer relay
    /// counts and whether liveness holds. `None` with no mesh or no tier.
    pub async fn onion_tier(&self) -> Option<([usize; 3], bool)> {
        let g = self.handle().await;
        let t = g.as_ref()?.onion_tier()?;
        Some((t.relays_per_layer, t.liveness_holds))
    }

    /// Whether a link is attributed to `peer` now (or a session is kept).
    #[must_use]
    pub fn knows_peer(&self, peer: &str) -> bool {
        self.with_handle(|h| h.knows_peer(&PeerRef::new(peer)))
            .unwrap_or(false)
    }

    /// Ask `node`, which is linked, something of `kind`, and wait this long for
    /// its answer. `None`: it gave none, or it is not linked any more.
    pub(crate) async fn ask_linked(&self, node: &str, kind: u32, body: Vec<u8>, wait: Duration) -> Option<(Status, Vec<u8>)> {
        let kid = ciris_verify_core::edition2::identity_ref_thumbprint(node)?;
        let g = self.handle().await;
        let h = g.as_ref()?;
        let is_node = |p: &PeerInfo| p.peer.as_ref().is_some_and(|p| p.to_string() == node);
        let destination = h.peers().into_iter().find(is_node)?.destination?;
        let answer = tokio::select! {
            answer = h.request(destination, &kid, kind, body, wait) => answer,
            // The mesh stops only once nobody holds its handle, as this does.
            () = crate::node_control::stopping() => return None,
        };
        answer.inspect_err(|e| tracing::debug!(node, kind, error = %e, "mesh: a linked node gave no answer")).ok()
    }

    /// Every keyed link, as JSON.
    #[must_use]
    pub fn peers_json(&self) -> Vec<serde_json::Value> {
        self.with_handle(|h| {
            h.peers()
                .into_iter()
                .map(|p| {
                    serde_json::json!({
                        "peer": p.peer.as_ref().map(ToString::to_string),
                        "destination": p.destination.map(hex::encode),
                        "attributed": matches!(p.state, LinkState::Attributed { .. }),
                        "state": format!("{:?}", p.state),
                        "since_ms": p.since_ms,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// The attributed peers' key ids.
    #[must_use]
    pub fn attributed_peers(&self) -> Vec<String> {
        self.with_handle(|h| {
            h.peers()
                .into_iter()
                .filter_map(|p| p.peer.map(|r| r.to_string()))
                .collect()
        })
        .unwrap_or_default()
    }

    /// Every counter summed over its scopes.
    #[must_use]
    /// (direct links, media links) now: edge's point gauges, (0, 0) with no mesh.
    pub fn link_gauges(&self) -> (usize, usize) {
        self.with_handle(|h| (h.direct_links(), h.media_links())).unwrap_or((0, 0))
    }

    pub fn metrics_totals(&self) -> std::collections::BTreeMap<String, u64> {
        self.with_handle(|h| {
            h.metrics_totals()
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect()
        })
        .unwrap_or_default()
    }

    /// 0.6 rev 20 (`crate::telemetry_otlp`): every counter by token and the
    /// KIND of its scope (`node`, `link`, `peer`, `unknown_link`), summed over
    /// the links and peers of that kind: bounded labels, no peer named.
    #[must_use]
    pub fn metrics_by_scope_kind(&self) -> std::collections::BTreeMap<(String, &'static str), u64> {
        use ciris_edge::mesh::Scope;
        self.with_handle(|h| {
            let mut out = std::collections::BTreeMap::new();
            for ((k, s), v) in h.metrics_snapshot() {
                let kind = match s {
                    Scope::Node => "node",
                    Scope::Link(_) => "link",
                    Scope::Peer(_) => "peer",
                    _ => "unknown_link",
                };
                *out.entry((k.to_owned(), kind)).or_insert(0) += v;
            }
            out
        })
        .unwrap_or_default()
    }

    /// 0.6 rev 20: edge's call-wire counters (`counts`) and the running
    /// call's (`call_counters`); both empty when no mesh or no call wire.
    #[must_use]
    pub fn call_counts(
        &self,
    ) -> (std::collections::BTreeMap<String, u64>, std::collections::BTreeMap<String, u64>) {
        self.with_handle(|h| match h.call() {
            Some(w) => (
                w.counts().into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
                w.call_counters().into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
            ),
            None => Default::default(),
        })
        .unwrap_or_default()
    }

    /// 0.6.5: edge's persist store-port counters (`PersistStore::counters`),
    /// by name: audience waits and lacks, refused routes, feed skips.
    #[must_use]
    pub fn store_counts(&self) -> Vec<(&'static str, u64)> {
        let c = self.store.counters();
        vec![
            ("store_port_feed_non_row_skipped", c.store_port_feed_non_row_skipped),
            ("store_port_route_contested", c.store_port_route_contested),
            ("store_port_route_unusable", c.store_port_route_unusable),
            ("store_port_audience_waits", c.store_port_audience_waits),
            ("store_port_audience_lacks", c.store_port_audience_lacks),
            ("store_port_accord_cited_other", c.store_port_accord_cited_other),
            ("store_port_hello_objects_named", c.store_port_hello_objects_named),
            ("store_port_accord_uncounted", c.store_port_accord_uncounted),
            ("store_port_destination_ambiguous", c.store_port_destination_ambiguous),
            ("store_port_get_for_peer_unservable", c.store_port_get_for_peer_unservable),
        ]
    }

    /// 0.6 rev 20: the Reticulum layer's own counters, by name.
    #[must_use]
    pub fn layer_counts(&self) -> Vec<(&'static str, u64)> {
        let c = self.layer.counters();
        vec![
            ("vanished", c.vanished),
            ("control_overflow", c.control_overflow),
            ("idle_reaped", c.idle_reaped),
            ("stalled", c.stalled),
            ("stall_held", c.stall_held),
            ("stall_retired_direct", c.stall_retired_direct),
            ("direct_unknown_link", c.direct_unknown_link),
            ("direct_probed", c.direct_probed),
            // Addresses that flooded this node and are shut out for a while
            // (edge 47.11.0). Which ones is told nowhere.
            ("address_blocked", c.address_blocked),
        ]
    }

    /// Every counter by token and scope, for diagnostics: `(token, scope,
    /// count)`. A link scope names its attributed peer when one is known.
    #[must_use]
    pub fn metrics_by_scope(&self) -> Vec<(String, String, u64)> {
        use ciris_edge::mesh::Scope;
        self.with_handle(|h| {
            let peers: std::collections::HashMap<u64, String> = h
                .peers()
                .into_iter()
                .filter_map(|p| p.peer.map(|r| (p.link.0, r.to_string())))
                .collect();
            h.metrics_snapshot()
                .into_iter()
                .map(|((k, s), v)| {
                    let scope = match &s {
                        Scope::Node => "node".to_owned(),
                        Scope::Link(l) => match peers.get(&l.0) {
                            Some(p) => format!("link {} peer {p}", l.0),
                            None => format!("link {}", l.0),
                        },
                        Scope::Peer(p) => format!("peer {p}"),
                        Scope::UnknownLink => "unknown_link".to_owned(),
                    };
                    (k.to_owned(), scope, v)
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// The store adapter's own counters (`store_port_*`: audience waits and
    /// lacks, route reads), node-wide.
    #[must_use]
    pub fn store_counters(&self) -> ciris_edge::store_port::persist::PersistCounters {
        self.store.counters()
    }

    /// CIRISServer#921: ask `node` (a contact's node) for the rows it holds
    /// about `person` (edge `fetch_person`). The rows arrive through the
    /// ordinary replication door; the answer only says what was offered.
    ///
    /// # Errors
    /// No route in force to `node`, a node id that is not an identity
    /// reference, or edge's refusal.
    pub async fn fetch_person(&self, node: &str, person: &str) -> Result<String> {
        match self.fetch_person_answer(node, person).await {
            Ok(got) => Ok(format!("{got:?}")),
            Err(e) => Err(anyhow!("{e}")),
        }
    }

    /// [`Self::fetch_person`], with edge's answer as it is: a connect request
    /// tells the person what each node answered (0.7.7).
    ///
    /// # Errors
    /// [`FetchFailed`]: no way to the node is known, or it did not answer.
    pub async fn fetch_person_answer(
        &self,
        node: &str,
        person: &str,
    ) -> std::result::Result<ciris_edge::mesh::person_rows::PersonFetch, FetchFailed> {
        let kid = ciris_verify_core::edition2::identity_ref_thumbprint(node)
            .ok_or_else(|| FetchFailed::NoRoute(format!("{node} is not an identity reference")))?;
        let destination = match self.route_of(node).await {
            Ok(RouteAnswer::Usable { route, .. }) => route.destination_hash,
            Ok(other) => {
                let ahead = self.key_dated_ahead(node).await.map(|w| format!("; {w}")).unwrap_or_default();
                return Err(FetchFailed::NoRoute(format!("no route in force to {node}: {other:?}{ahead}")));
            }
            Err(e) => return Err(FetchFailed::NoRoute(format!("{e:#}"))),
        };
        let g = self.handle().await;
        let h = g.as_ref().ok_or_else(|| FetchFailed::NoAnswer("the mesh is stopped".to_owned()))?;
        h.fetch_person(destination, &kid, person)
            .await
            .map_err(|e| FetchFailed::NoAnswer(format!("fetch_person: {e}")))
    }

    /// [`Self::request_with_answer`], where only its status counts.
    ///
    /// # Errors
    /// [`FetchFailed`]: no way to the node is known, or it did not answer.
    pub async fn request_of_node(&self, node: &str, kind: u32, body: Vec<u8>, wait: Duration) -> std::result::Result<ciris_edge::mesh::frame::Status, FetchFailed> {
        self.request_with_answer(node, kind, body, wait).await.map(|(status, _)| status)
    }

    /// One request of `kind` to `node`, on the route in force.
    ///
    /// # Errors
    /// [`FetchFailed`]: no way to the node is known, or it did not answer.
    pub async fn request_with_answer(
        &self,
        node: &str,
        kind: u32,
        body: Vec<u8>,
        wait: Duration,
    ) -> std::result::Result<(ciris_edge::mesh::frame::Status, Vec<u8>), FetchFailed> {
        let kid = ciris_verify_core::edition2::identity_ref_thumbprint(node)
            .ok_or_else(|| FetchFailed::NoRoute(format!("{node} is not an identity reference")))?;
        let destination = match self.route_of(node).await {
            Ok(RouteAnswer::Usable { route, .. }) => route.destination_hash,
            Ok(other) => return Err(FetchFailed::NoRoute(format!("no route in force to {node}: {other:?}"))),
            Err(e) => return Err(FetchFailed::NoRoute(format!("{e:#}"))),
        };
        let g = self.handle().await;
        let h = g.as_ref().ok_or_else(|| FetchFailed::NoAnswer("the mesh is stopped".to_owned()))?;
        h.request(destination, &kid, kind, body, wait)
            .await
            .map_err(|e| FetchFailed::NoAnswer(format!("request {kind:#x}: {e}")))
    }

    /// **Dial a contact code** (edge `MeshHandle::dial_contact_code`): open a
    /// link to the node the code names, at the address the code carries. The
    /// store must already hold the code's contact record (`put_dial_hints`).
    /// A named wait is called again every half second, up to `wait`.
    ///
    /// # Errors
    /// The mesh is stopped; edge refused the dial (its token); or the wait
    /// ran out (the wait's name).
    pub async fn dial_contact_code(&self, code: &str, wait: Duration) -> std::result::Result<(), String> {
        use ciris_edge::mesh::wire::anchor::DialError;
        let code = ciris_edge::store_port::ContactCode::new(code.as_bytes());
        let t0 = std::time::Instant::now();
        loop {
            let waited = {
                let g = self.handle().await;
                let Some(h) = g.as_ref() else {
                    return Err("the mesh is stopped".to_owned());
                };
                match h.dial_contact_code(&code).await {
                    Ok(_) => return Ok(()),
                    Err(DialError::Waiting(t)) => t.to_string(),
                    Err(e) => return Err(format!("{e:?}")),
                }
            };
            if t0.elapsed() >= wait {
                return Err(format!("still waiting: {waited}"));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// **This node needs a link to `node`** (edge 47.1.3 `MeshHandle::want_peer`):
    /// it is dialled however far it is, through a transport node. Edge no
    /// longer dials a node merely because a relay carried its announce, so
    /// every peer the host needs is named here: a contact's node, the
    /// person's other nodes, a room member's node. `Ok(false)`: no usable
    /// route to it is held yet (ask again when its rows land).
    ///
    /// # Errors
    /// The mesh is stopped, or edge refused.
    pub async fn want_peer(&self, node: &str) -> Result<bool> {
        let g = self.handle().await;
        let h = g.as_ref().ok_or_else(|| anyhow!("the mesh is stopped"))?;
        h.want_peer(&PeerRef::new(node)).await.map_err(|e| anyhow!("want_peer: {e}"))
    }

    /// The host no longer needs a link to `node` (a removed contact, a room
    /// left): it is not redialled; a link that is up stays until it closes.
    pub async fn unwant_peer(&self, node: &str) {
        let g = self.handle().await;
        if let Some(h) = g.as_ref() {
            let _ = h.unwant_peer(&PeerRef::new(node));
        }
    }

    /// Tell edge's mailbox this node is owned now (a claim after the mesh
    /// started): it holds mail for recipients that are away from then on.
    pub fn set_owned(&self, owned: bool) -> bool {
        self.with_handle(|h| h.set_owned(owned).is_ok()).unwrap_or(false)
    }

    /// Where the key held for `node` is dated later than this device's clock:
    /// both times, in words. A key counts only from its own date, so one of
    /// the two devices has its clock set wrong, and either person's log can
    /// show which. `None`: no key is held, or it is not dated ahead.
    async fn key_dated_ahead(&self, node: &str) -> Option<String> {
        let dir = self.engine.federation_directory();
        let held = crate::held_key::held(dir.as_ref(), node).await.ok()??;
        dated_ahead(i64::try_from(held.asserted_at).ok()?, self.clock.wall_ms())
    }

    /// The route in force for `peer`, read from the store now.
    pub async fn route_of(&self, peer: &str) -> Result<RouteAnswer> {
        self.store
            .node_route(&PeerRef::new(peer), self.clock.wall_ms())
            .await
            .map_err(|e| anyhow!("node_route: {e}"))
    }

    /// The node's own destination hash.
    #[must_use]
    pub fn destination(&self) -> [u8; 16] {
        self.destination
    }

    /// Who is who in each room's call, as this node knows it (0.6 rev 7).
    #[must_use]
    pub fn call_book(&self) -> Arc<crate::call_wire::CallBook> {
        Arc::clone(&self.book)
    }

    /// The node's key id.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Whether the handle is still running.
    #[must_use]
    pub fn running(&self) -> bool {
        self.handle.try_read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// The status the read API serves: own destination, links, and whether
    /// each attributed peer's route reads in force.
    pub async fn status_json(&self) -> serde_json::Value {
        let mut routes = serde_json::Map::new();
        for p in self.attributed_peers() {
            let ans = self.route_of(&p).await;
            let v = match ans {
                Ok(RouteAnswer::Usable { route, pinned }) => serde_json::json!({
                    "in_force": true,
                    "pinned": pinned,
                    "destination": hex::encode(route.destination_hash),
                    "row_id": hex::encode(route.row_id.0),
                }),
                Ok(other) => serde_json::json!({"in_force": false, "answer": format!("{other:?}")}),
                Err(e) => serde_json::json!({"in_force": false, "error": e.to_string()}),
            };
            routes.insert(p, v);
        }
        serde_json::json!({
            "started": self.running(),
            "key_id": self.key_id,
            "destination": hex::encode(self.destination),
            "peers": self.peers_json(),
            "routes": routes,
        })
    }

    /// Stop the mesh, then the Reticulum layer, the two together bounded by
    /// `deadline` (CIRISServer#1085).
    ///
    /// Until 0.7.7 edge was given `deadline` and the layer another
    /// `deadline`, so a stop's mesh step was bounded at twice what the
    /// constant said. Now edge's tasks get `deadline` less
    /// [`LAYER_SHUTDOWN_SHARE`] (edge aborts what has not ended by then), the
    /// layer gets what is left, and the whole step is held to `deadline`. A
    /// stop in which edge used its whole share says so: a task of edge's did
    /// not end when told, and was aborted.
    pub async fn shutdown(&self, deadline: Duration) {
        let began = tokio::time::Instant::now();
        let handle = self.handle.write().await.take();
        if let Some(h) = handle {
            let edge_share = deadline.saturating_sub(LAYER_SHUTDOWN_SHARE);
            // Edge's own wait is `edge_share`; the outer bound only catches
            // its last write (the strangers' limit, a blocking file write)
            // if that hangs.
            let edge_done = tokio::time::timeout(deadline, h.shutdown(edge_share)).await.is_ok();
            let edge_ms = began.elapsed().as_millis() as u64;
            let rest = deadline.saturating_sub(began.elapsed());
            // On a task of its own: the layer's stop holds the layer's runtime,
            // and a stop that is let go half way drops that runtime here, in
            // an async context, which panics. What came after the mesh in the
            // node's own stop was then left out. Past the deadline the task
            // goes on by itself.
            let layer = Arc::clone(&self.layer);
            let layer_done = tokio::time::timeout(rest, tokio::spawn(async move { layer.shutdown().await })).await.is_ok();
            let took_ms = began.elapsed().as_millis() as u64;
            if !edge_done || edge_ms >= edge_share.as_millis() as u64 {
                tracing::warn!(
                    edge_ms,
                    edge_share_ms = edge_share.as_millis() as u64,
                    "mesh: a task of edge's did not end when told to stop; it was aborted at the deadline"
                );
            }
            if !layer_done {
                tracing::warn!(took_ms, "mesh: the Reticulum layer did not stop within the mesh's deadline; left behind");
            }
            tracing::info!(took_ms, edge_ms, deadline_ms = deadline.as_millis() as u64, "mesh stopped");
        }
        if let Ok(mut g) = CURRENT.write() {
            if g.as_ref().is_some_and(|c| std::ptr::eq(Arc::as_ptr(c), self)) {
                *g = None;
            }
        }
    }
}

/// `GET /v1/mesh/node`: the running mesh, or `{"started": false}`.
///
/// Whom the node is linked with, and over which routes, is for the device
/// itself and its owner.
pub fn router(engine: Arc<Engine>) -> axum::Router {
    axum::Router::new().route(
        "/v1/mesh/node",
        axum::routing::get(move |ext: axum::http::Extensions, headers: axum::http::HeaderMap| {
            let engine = Arc::clone(&engine);
            async move {
                let Some(rt) = current() else { return axum::Json(serde_json::json!({"started": false})) };
                let mut v = rt.status_json().await;
                if !crate::auth::operator_gate::is_operator(&engine, &ext, &headers).await {
                    if let Some(o) = v.as_object_mut() {
                        o.remove("peers");
                        o.remove("routes");
                    }
                }
                axum::Json(v)
            }
        }),
    )
}

#[cfg(test)]
mod direct_settings_tests {

    /// Edge v47.3.0: only a LAN bootstrap peer needs the consent this host
    /// records; loopback (every harness mesh) and public peers do not.
    #[test]
    fn only_a_lan_bootstrap_peer_needs_local_network_consent() {
        let peers: Vec<std::net::SocketAddr> = [
            "127.0.0.1:4242",
            "108.61.242.236:4242",
            "192.168.1.20:4242",
            "10.0.0.7:4242",
            "[fd12:3456::1]:4242",
        ]
        .iter()
        .map(|a| a.parse().expect("address"))
        .collect();
        let lan: Vec<String> = super::lan_bootstrap(&peers).iter().map(ToString::to_string).collect();
        assert_eq!(lan, ["192.168.1.20:4242", "10.0.0.7:4242", "[fd12:3456::1]:4242"]);
        assert!(super::lan_bootstrap(&peers[..2]).is_empty());
    }
    use super::direct_settings;

    #[test]
    fn a_seat_sets_its_replication_limits_and_a_bad_value_keeps_the_default() {
        use super::replicate_settings;
        assert_eq!(replicate_settings(None, None), (None, None));
        assert_eq!(replicate_settings(Some("4096"), Some(" 300000 ")), (Some(4096), Some(300_000)));
        assert_eq!(replicate_settings(Some("0"), Some("10")), (None, None));
        assert_eq!(replicate_settings(Some("many"), Some("")), (None, None));
    }

    #[test]
    fn a_seat_sets_its_reask_floor_and_stops_dialling_what_it_only_heard_announce() {
        use super::seat_dial_settings;
        use ciris_edge::mesh::dialer::DialAnnounced;
        assert_eq!(seat_dial_settings(None, None), (None, None));
        assert_eq!(seat_dial_settings(Some("10000"), Some(" Never ")), (Some(10_000), Some(DialAnnounced::Never)));
        assert_eq!(seat_dial_settings(Some("999"), Some("sometimes")), (None, None));
        assert_eq!(seat_dial_settings(Some("600001"), Some("direct")), (None, Some(DialAnnounced::DirectOnly)));
        assert_eq!(seat_dial_settings(Some(""), Some("all")), (None, Some(DialAnnounced::All)));
    }

    fn a(s: &str) -> std::net::SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_phone_is_bounded_in_what_it_fetches_on_its_own_and_a_laptop_is_not() {
        use ciris_edge::mesh::wire::blob::{OwedMax, PHONE_OWED_MAX};
        let bound = |class| OwedMax::ByClass.resolve(super::fetch_class(class));
        assert_eq!(bound("phone"), Some(PHONE_OWED_MAX));
        assert_eq!(bound("laptop"), None);
        assert_eq!(bound("server"), None);
    }

    #[test]
    fn a_node_with_a_bootstrap_peer_proposes_through_it() {
        let d = direct_settings(false, None, &[a("203.0.113.9:4242")], None, None, &[]);
        let r = d.rns.unwrap();
        assert!(d.proposing && d.has_facilitator);
        assert_eq!(r.facilitator.as_deref(), Some("203.0.113.9:4242"));
        assert_eq!(r.facilitator2.as_deref(), Some("203.0.113.9:4243"));
        assert_eq!(r.serve_facilitator, None);
        assert!(r.accept && !r.serve_second_port);
    }

    #[test]
    fn a_transport_node_serves_a_facilitator_beside_its_listener() {
        let d = direct_settings(true, Some(a("0.0.0.0:4242")), &[], None, None, &[]);
        let r = d.rns.unwrap();
        assert_eq!(r.serve_facilitator, Some(4242));
        assert!(r.serve_second_port);
        assert!(!d.has_facilitator, "no bootstrap peer: it serves and proposes through nobody");
        let moved = direct_settings(true, Some(a("0.0.0.0:4242")), &[], None, Some("5301"), &[]);
        assert_eq!(moved.rns.unwrap().serve_facilitator, Some(5301));
        let none = direct_settings(true, Some(a("0.0.0.0:4242")), &[], None, Some("0"), &[]);
        assert!(none.rns.is_none());
    }

    #[test]
    fn off_turns_proposing_off_and_a_transport_node_still_serves() {
        let d = direct_settings(true, Some(a("0.0.0.0:4242")), &[a("203.0.113.9:4242")], Some("off"), None, &[]);
        assert!(!d.proposing && !d.has_facilitator);
        let r = d.rns.unwrap();
        assert_eq!((r.facilitator, r.serve_facilitator), (None, Some(4242)));
        assert!(direct_settings(false, None, &[a("203.0.113.9:4242")], Some(""), None, &[]).rns.is_none());
    }

    #[test]
    fn a_facilitator_named_by_hand_has_no_second_observer() {
        let d = direct_settings(false, None, &[a("203.0.113.9:4242")], Some("198.51.100.7:5000"), None, &[]);
        let r = d.rns.unwrap();
        assert_eq!(r.facilitator.as_deref(), Some("198.51.100.7:5000"));
        assert_eq!(r.facilitator2, None);
        let b = direct_settings(false, None, &[a("203.0.113.9:4242")], Some("bootstrap"), None, &[]);
        assert_eq!(b.rns.unwrap().facilitator.as_deref(), Some("203.0.113.9:4242"));
    }

    #[test]
    fn the_facilitator_is_the_first_ipv4_bootstrap_peer_whatever_the_order() {
        // A seat signed with its IPv6 literal first.
        let d = direct_settings(false, None, &[a("[2001:db8::1]:4242"), a("203.0.113.9:4242")], None, None, &[]);
        let r = d.rns.unwrap();
        assert_eq!(r.facilitator.as_deref(), Some("203.0.113.9:4242"));
        assert_eq!(r.facilitator2.as_deref(), Some("203.0.113.9:4243"));
        // `bootstrap` named by hand reads the same list.
        let b = direct_settings(false, None, &[a("[2001:db8::1]:4242"), a("203.0.113.9:4242")], Some("bootstrap"), None, &[]);
        assert_eq!(b.rns.unwrap().facilitator.as_deref(), Some("203.0.113.9:4242"));
        // No IPv4 peer at all: the IPv6 one, as before.
        let v6 = direct_settings(false, None, &[a("[2001:db8::1]:4242")], None, None, &[]).rns.unwrap();
        assert_eq!(v6.facilitator.as_deref(), Some("[2001:db8::1]:4242"));
        assert_eq!(v6.facilitator2.as_deref(), Some("[2001:db8::1]:4243"));
    }

    /// A server with no first-run choice shapes at edge's serve-node policy
    /// (class Seat, offering); a person's device with none does not (owner,
    /// 2026-12-20: "Default for servers should be shaping").
    #[test]
    fn a_server_shapes_by_default_and_a_device_does_not() {
        use ciris_edge::mesh::shape::BudgetClass;
        let p = super::serve_default_shaping("server").expect("a server shapes");
        assert_eq!(p.class, BudgetClass::Seat);
        assert!(p.offers_by_default, "a serve node offers shaped links");
        for other in ["phone", "laptop", "desktop", ""] {
            assert!(super::serve_default_shaping(other).is_none(), "{other} shapes only by its person's choice");
        }
    }

    #[test]
    fn a_node_with_no_bootstrap_and_no_listener_leaves_the_layer_off() {
        assert!(direct_settings(false, None, &[], None, None, &[]).rns.is_none());
        // 0.7.7: the other serve nodes are asked when the first is silent; the
        // first is not asked twice, nor an IPv6 one, and no more than four in all.
        let seats = ["203.0.113.9:4242", "198.51.100.1:4242", "[2001:db8::2]:4242", "198.51.100.2:4242", "198.51.100.1:4242"].map(a);
        let more = direct_settings(false, None, &seats, None, None, &seats).rns.unwrap();
        assert_eq!(more.facilitator.as_deref(), Some("203.0.113.9:4242"));
        assert_eq!(more.facilitators, ["198.51.100.1:4242", "198.51.100.2:4242"]);
        let many: Vec<std::net::SocketAddr> = (1..9).map(|i| std::net::SocketAddr::from(([198, 51, 100, i], 4242))).collect();
        assert_eq!(direct_settings(false, None, &many, None, None, &many).rns.unwrap().facilitators.len(), 3);
        let named = direct_settings(false, None, &seats, Some("192.0.2.5:5000"), None, &seats).rns.unwrap();
        assert!(named.facilitators.is_empty(), "one named by hand stays the only one");
        assert!(direct_settings(false, None, &seats, Some("off"), None, &seats).rns.is_none());
    }
}

#[cfg(test)]
mod class_tests {
    use super::class_to_state;

    #[test]
    fn a_node_states_what_it_is_and_a_persons_device_stays_one() {
        assert_eq!(class_to_state("phone", None), "phone");
        assert_eq!(class_to_state("server", None), "server");
        assert_eq!(class_to_state("phone", Some("server")), "phone", "every node before 0.7.10 said so");
        assert_eq!(class_to_state("laptop", Some("server")), "laptop");
        assert_eq!(class_to_state("server", Some("laptop")), "laptop", "the same home started by hand");
        assert_eq!(class_to_state("laptop", Some("phone")), "phone");
        // Whatever the starts say, a node changes it twice at most.
        for starts in [["server", "embedded", "server", "laptop", "server", "phone", "embedded", "laptop"], ["laptop", "server", "laptop", "phone", "server", "laptop", "phone", "server"]] {
            let (mut stated, mut changes) = ("server", 0);
            for host in starts {
                let next = class_to_state(host, Some(stated));
                changes += usize::from(next != stated);
                stated = next;
            }
            assert!(changes <= 2 && stated == "laptop", "{starts:?}: {changes} changes, {stated}");
        }
    }
}
