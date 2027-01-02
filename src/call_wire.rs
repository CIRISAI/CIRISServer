//! 0.6 rev 7, 0.7.2: the server's side of edge's call wire
//! (`WireConfig::call`).
//!
//! Edge's call is node-addressed: the roster names one entry per DEVICE in
//! the room (its node, its thumbprint, the key it signs its stream bindings
//! with, and the voice that key signs as). 0.6's private rooms are
//! voice-addressed: the roster names voices, and each device of a person
//! holds a room key of its own that signs as the person's voice. This module
//! is the bridge:
//!
//! - [`CallBook`]: per room, which node holds which room key of which voice,
//!   as this node knows it. This node's own entry comes from its own room
//!   key; another's ONLY from the in-room owner binding that room key and
//!   that node both signed ([`crate::room_binding::nodes_in_room`]), for a
//!   room key the room's key roster seats now. A ring envelope is never read
//!   for a node. A person with two devices in the room has two entries.
//! - [`roster`]: edge's call roster from the book; a device's key is read
//!   from its room key's own held `key:record`.
//! - [`BookMembers`]: edge's `RoomMembers` over the book.
//! - [`EngineBindingSigner`]: signs with the node's key where a join names no
//!   signer. Every join of this server names the device's room key
//!   ([`crate::rooms::CallSeat`]), so it signs no stream of a private room.
//!
//! The keys of a call come from the call's own MLS group (edge's
//! `WireConfig::mls`); this server derives none.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ciris_edge::call::auth::{AuthError, BindingSigner};
use ciris_edge::call::core::{Roster, RosterMember};
use ciris_edge::call::types::RoomRef;
use ciris_edge::mesh::wire::call::{MemberVerdict, RoomMembers};
use ciris_edge::mesh::MeshHandle;
use ciris_edge::store_port::{PeerRef, PortError};
use ciris_persist::prelude::Engine;

/// The ports a mesh's call wire is built on. `None` in [`crate::mesh_runtime::MeshStart`]
/// means the production port ([`BookMembers`]); a test may hand its own.
#[derive(Clone)]
pub struct CallPorts {
    /// Edge's membership question.
    pub members: Arc<dyn RoomMembers>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One device's seat in a room's call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    /// The voice its room key signs as (an identity reference).
    pub voice: String,
    /// The device's own room key (an identity reference).
    pub key: String,
}

#[derive(Default)]
struct RoomBook {
    /// node key id → its seat.
    seats: BTreeMap<String, Seat>,
    version: u64,
}

/// Who is who in each room's call, as this node knows it.
#[derive(Default)]
pub struct CallBook {
    rooms: Mutex<BTreeMap<String, RoomBook>>,
}

impl CallBook {
    /// An empty book.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// `node` holds the room key `key` of `voice` in `room`: a device of its
    /// call. Returns whether this changed the book.
    pub fn seat(&self, room: &str, node: &str, voice: &str, key: &str) -> bool {
        let seat = Seat { voice: voice.to_owned(), key: key.to_owned() };
        let mut g = lock(&self.rooms);
        let r = g.entry(room.to_owned()).or_default();
        let fresh = r.seats.get(node) != Some(&seat);
        if fresh {
            r.seats.insert(node.to_owned(), seat);
            r.version += 1;
        }
        fresh
    }

    /// Take every node off `room` whose seat `keep` refuses: its person was
    /// removed from the room, or its key was taken out of the person's keys
    /// there. Returns the nodes taken off.
    pub fn retain(&self, room: &str, keep: impl Fn(&Seat) -> bool) -> Vec<String> {
        let mut g = lock(&self.rooms);
        let Some(r) = g.get_mut(room) else { return Vec::new() };
        let gone: Vec<String> = r.seats.iter().filter(|(_, s)| !keep(s)).map(|(n, _)| n.clone()).collect();
        for n in &gone {
            r.seats.remove(n);
        }
        if !gone.is_empty() {
            r.version += 1;
        }
        gone
    }

    /// The devices of `room`'s call, and the book's version for it.
    #[must_use]
    pub fn seats(&self, room: &str) -> (Vec<(String, Seat)>, u64) {
        lock(&self.rooms)
            .get(room)
            .map(|r| (r.seats.iter().map(|(n, s)| (n.clone(), s.clone())).collect(), r.version))
            .unwrap_or_default()
    }

    /// `node`'s seat in `room`, and the book's version for it.
    #[must_use]
    pub fn seat_of(&self, room: &str, node: &str) -> Option<(Seat, u64)> {
        let g = lock(&self.rooms);
        let r = g.get(room)?;
        Some((r.seats.get(node)?.clone(), r.version))
    }

    /// The voice `node`'s room key signs as in `room`.
    #[must_use]
    pub fn voice_of(&self, room: &str, node: &str) -> Option<String> {
        Some(lock(&self.rooms).get(room)?.seats.get(node)?.voice.clone())
    }

    /// The nodes of `voice` in `room`: one per device of the person.
    #[must_use]
    pub fn nodes_of(&self, room: &str, voice: &str) -> Vec<String> {
        lock(&self.rooms).get(room).map_or_else(Vec::new, |r| {
            r.seats.iter().filter(|(_, s)| s.voice == voice).map(|(n, _)| n.clone()).collect()
        })
    }

    /// Every seated device of `room` with the room key it speaks for.
    #[must_use]
    pub fn seats_of(&self, room: &str) -> Vec<(String, String)> {
        lock(&self.rooms).get(room).map_or_else(Vec::new, |r| r.seats.iter().map(|(n, s)| (n.clone(), s.voice.clone())).collect())
    }

    /// The node that holds the room key `key` of `voice` in `room`. Both are
    /// asked: a message names them, and a key that is not that voice's names
    /// no node.
    #[must_use]
    pub fn node_of_key(&self, room: &str, voice: &str, key: &str) -> Option<String> {
        lock(&self.rooms)
            .get(room)?
            .seats
            .iter()
            .find(|(_, s)| s.voice == voice && s.key == key)
            .map(|(n, _)| n.clone())
    }
}

/// A key's composite verifying key (1984 bytes), from its own held
/// `key:record` (a room key's, a node's).
pub async fn verifying_key(engine: &Engine, key: &str) -> Option<ciris_crypto::composite::CompositePublicKey> {
    let held = engine
        .federation_directory()
        .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, key)
        .await
        .ok()?;
    held.iter().find_map(|st| {
        let r = ciris_persist::ask::rows::decode_statement(st).ok()?;
        let rec = ciris_verify_core::edition2::keys::check_key_record(&r.payload).ok()?;
        (rec.kid == r.kid).then_some(rec.key)
    })
}

/// The devices a roster names.
pub(crate) fn devices_of(r: &Roster) -> std::collections::BTreeSet<String> {
    r.members.iter().map(|m| m.peer.to_string()).collect()
}

/// The call's roster for `room` from the book: one entry per device, with
/// its node's thumbprint and the room key it signs its streams with. A device
/// whose room key's record is not held is left out (named in the log).
pub async fn roster(engine: &Engine, book: &CallBook, room: &str) -> Roster {
    let (seats, version) = book.seats(room);
    let mut members = Vec::new();
    for (n, seat) in seats {
        let (Some(tp), Some(key)) = (
            ciris_verify_core::edition2::identity_ref_thumbprint(&n),
            verifying_key(engine, &seat.key).await,
        ) else {
            tracing::info!(room, node = %n, key = %seat.key, "call: a device's room key:record is not held; left off the roster");
            continue;
        };
        members.push(RosterMember {
            peer: PeerRef::new(&n),
            thumbprint: tp,
            key: Box::new(key),
            device: Arc::from(seat.key.as_str()),
            member: Arc::from(seat.voice.as_str()),
        });
    }
    Roster { version, members }
}

/// Edge's `RoomMembers` over the [`CallBook`].
pub struct BookMembers {
    /// The engine (key records).
    pub engine: Arc<Engine>,
    /// The book.
    pub book: Arc<CallBook>,
}

#[async_trait]
impl RoomMembers for BookMembers {
    async fn room_member(&self, room: &RoomRef, peer: &PeerRef) -> Result<MemberVerdict, PortError> {
        let Some((seat, version)) = self.book.seat_of(room, &peer.0) else {
            // Not known here YET: no binding held here names its node (yet).
            // A wait, never a refusal; no media link meanwhile.
            return Ok(MemberVerdict::Waiting);
        };
        match verifying_key(&self.engine, &seat.key).await {
            Some(k) => Ok(MemberVerdict::Member {
                key: k.as_bytes().to_vec(),
                roster_version: version,
            }),
            None => Ok(MemberVerdict::Waiting),
        }
    }
}

/// The running mesh's handle, shared with the ports that read the room-key
/// store synchronously.
pub type HandleCell = Arc<tokio::sync::RwLock<Option<MeshHandle>>>;

/// Signs this node's stream bindings with the engine's composite key. Edge
/// calls it synchronously from its driver task; the engine's signer is async,
/// so it runs in place on the multi-thread runtime (as the mesh's request
/// signer does).
pub struct EngineBindingSigner(pub Arc<Engine>);

impl BindingSigner for EngineBindingSigner {
    fn sign_composite(&self, msg: &[u8]) -> Result<Vec<u8>, AuthError> {
        let engine = Arc::clone(&self.0);
        let msg = msg.to_vec();
        let run = move || {
            tokio::runtime::Handle::current().block_on(async move {
                let signer = engine
                    .composite_signer("call_binding")
                    .map_err(|e| AuthError::Crypto(e.to_string()))?;
                signer
                    .sign_composite(&msg)
                    .await
                    .map_err(|e| AuthError::Crypto(e.to_string()))
            })
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(run)
            }
            _ => Err(AuthError::Crypto("call_signer_needs_multi_thread_runtime".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CallBook;

    #[test]
    fn two_devices_of_one_person_are_two_seats() {
        let b = CallBook::new();
        assert!(b.seat("r", "phone", "ana", "k1"));
        assert!(b.seat("r", "desktop", "ana", "k2"));
        assert!(b.seat("r", "bo-node", "bo", "k3"));
        assert!(!b.seat("r", "phone", "ana", "k1"), "the same seat again changes nothing");
        let mut nodes = b.nodes_of("r", "ana");
        nodes.sort();
        assert_eq!(nodes, ["desktop", "phone"]);
        assert_eq!(b.node_of_key("r", "ana", "k2").as_deref(), Some("desktop"));
        assert_eq!(b.node_of_key("r", "bo", "k2"), None, "a key that is not that voice's names no node");
        assert_eq!(b.seats("r").1, 3);
    }

    #[test]
    fn a_seat_that_is_gone_leaves_the_roster_and_raises_the_version() {
        let b = CallBook::new();
        b.seat("r", "phone", "ana", "k1");
        b.seat("r", "desktop", "ana", "k2");
        let was = b.seats("r").1;
        assert!(b.retain("r", |_| true).is_empty());
        assert_eq!(b.seats("r").1, was, "nothing taken off, nothing to tell edge");
        assert_eq!(b.retain("r", |s| s.key != "k2"), ["desktop"]);
        assert_eq!(b.nodes_of("r", "ana"), ["phone"]);
        assert!(b.seats("r").1 > was, "edge ignores an older version");
        assert!(b.seat_of("r", "desktop").is_none());
    }
}
