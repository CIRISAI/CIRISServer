//! 0.6 rev 7: the server's side of edge 47's call wire (`WireConfig::call`).
//!
//! Edge's call is node-addressed: the roster is the room's member NODES (by
//! identity thumbprint, with each node's composite key), the publisher of a
//! stream is a node, and a stream key derives from the publisher's own room
//! epoch key, named `(room, minter = the publisher, epoch)`. 0.6's private
//! rooms are voice-addressed: the roster names room keys (voices), and the
//! minter of an epoch key is the writing voice. This module is the bridge:
//!
//! - [`CallBook`]: per room, which node speaks for which voice, and which
//!   nodes are in the call's roster as this node knows it. This node's own
//!   entry comes from its own seat (its person's voice held here, on the
//!   room's roster); another node's ONLY from a binding this node opened for
//!   that member's room key, through the person's live occurrence and its
//!   route row ([`crate::room_binding`], rev 8, CC 2.6.1.11). A ring envelope
//!   is never read for a node. No row binds a node to a seat.
//! - [`BookMembers`]: edge's `RoomMembers` over the book; a node's key is
//!   read from its own held `key:record`.
//! - [`VoiceKeys`]: edge's `CallKeys` over the room-key store, mapping the
//!   publisher node to the voice it writes with, so the stream key derives
//!   (edge's `Rooms::stream_dek`) from the voice's own epoch key.
//! - [`EngineBindingSigner`]: signs this node's stream bindings with the
//!   engine's composite key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ciris_edge::call::auth::{AuthError, BindingSigner};
use ciris_edge::call::core::{Roster, RosterMember};
use ciris_edge::call::keys::{CallKeys, StreamDek};
use ciris_edge::call::types::{KeyName, RoomRef, StreamId};
use ciris_edge::mesh::wire::call::{MemberVerdict, RoomMembers};
use ciris_edge::mesh::MeshHandle;
use ciris_edge::rooms::keys::{KeyName as RoomsKeyName, RoomId};
use ciris_edge::store_port::{PeerRef, PortError};
use ciris_persist::prelude::Engine;

/// The ports a mesh's call wire is built on. `None` in [`crate::mesh_runtime::MeshStart`]
/// means the production ports ([`BookMembers`], [`VoiceKeys`]); a test may
/// hand its own.
#[derive(Clone)]
pub struct CallPorts {
    /// Edge's membership question.
    pub members: Arc<dyn RoomMembers>,
    /// Edge's stream keys.
    pub keys: Arc<dyn CallKeys>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Default)]
struct RoomBook {
    /// node key id → the voice (identity reference) it writes with here.
    voice_of: BTreeMap<String, String>,
    /// The nodes this node takes as members of the room's call.
    nodes: BTreeSet<String>,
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

    /// `node` speaks for `voice` in `room` and is a member of its call.
    /// Returns whether this changed the book.
    pub fn seat(&self, room: &str, node: &str, voice: &str) -> bool {
        let mut g = lock(&self.rooms);
        let r = g.entry(room.to_owned()).or_default();
        let fresh = r.nodes.insert(node.to_owned())
            | (r.voice_of.insert(node.to_owned(), voice.to_owned()).as_deref() != Some(voice));
        if fresh {
            r.version += 1;
        }
        fresh
    }

    /// The nodes of `room`'s call, and the book's version for it.
    #[must_use]
    pub fn nodes(&self, room: &str) -> (Vec<String>, u64) {
        lock(&self.rooms)
            .get(room)
            .map(|r| (r.nodes.iter().cloned().collect(), r.version))
            .unwrap_or_default()
    }

    /// The voice `node` writes with in `room`.
    #[must_use]
    pub fn voice_of(&self, room: &str, node: &str) -> Option<String> {
        lock(&self.rooms).get(room)?.voice_of.get(node).cloned()
    }

    /// The node that speaks for `voice` in `room`.
    #[must_use]
    pub fn node_of(&self, room: &str, voice: &str) -> Option<String> {
        lock(&self.rooms)
            .get(room)?
            .voice_of
            .iter()
            .find(|(_, v)| *v == voice)
            .map(|(n, _)| n.clone())
    }
}

/// A node's composite verifying key (1984 bytes), from its held `key:record`.
pub async fn node_key(engine: &Engine, node: &str) -> Option<ciris_crypto::composite::CompositePublicKey> {
    let held = engine
        .federation_directory()
        .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, node)
        .await
        .ok()?;
    held.iter().find_map(|st| {
        let r = ciris_persist::ask::rows::decode_statement(st).ok()?;
        let rec = ciris_verify_core::edition2::keys::check_key_record(&r.payload).ok()?;
        (rec.kid == r.kid).then_some(rec.key)
    })
}

/// The call's roster for `room` from the book: each node with its
/// thumbprint and the key its own record holds. A node whose record is not
/// held is left out (named in the log).
pub async fn roster(engine: &Engine, book: &CallBook, room: &str) -> Roster {
    let (nodes, version) = book.nodes(room);
    let mut members = Vec::new();
    for n in nodes {
        let (Some(tp), Some(key)) = (
            ciris_verify_core::edition2::identity_ref_thumbprint(&n),
            node_key(engine, &n).await,
        ) else {
            tracing::info!(room, node = %n, "call: a node's key:record is not held; left off the roster");
            continue;
        };
        members.push(RosterMember {
            peer: PeerRef::new(&n),
            thumbprint: tp,
            key: Box::new(key),
        });
    }
    Roster { version, members }
}

/// Edge's `RoomMembers` over the [`CallBook`].
pub struct BookMembers {
    /// The engine (node key records).
    pub engine: Arc<Engine>,
    /// The book.
    pub book: Arc<CallBook>,
}

#[async_trait]
impl RoomMembers for BookMembers {
    async fn room_member(&self, room: &RoomRef, peer: &PeerRef) -> Result<MemberVerdict, PortError> {
        let (nodes, version) = self.book.nodes(room);
        if !nodes.iter().any(|n| n.as_str() == &*peer.0) {
            // Not known here YET: no binding this node opened reaches it
            // (yet). A wait, never a refusal; no media link meanwhile.
            return Ok(MemberVerdict::Waiting);
        }
        match node_key(&self.engine, &peer.0).await {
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

/// Edge's `CallKeys` over the room-key store: the publisher NODE is mapped
/// to the voice it writes with in the room ([`CallBook`]), and the stream key
/// is the store's derivation from that voice's epoch key.
pub struct VoiceKeys {
    /// The book.
    pub book: Arc<CallBook>,
    /// The mesh handle (set once the mesh runs).
    pub handle: std::sync::OnceLock<HandleCell>,
}

impl VoiceKeys {
    fn rooms_name(&self, key: &KeyName) -> Option<RoomsKeyName> {
        let voice = self.book.voice_of(&key.room, &key.minter.0)?;
        Some(RoomsKeyName {
            room: RoomId(key.room.to_string()),
            minter: voice,
            epoch: key.epoch,
        })
    }

    fn with_rooms<T>(&self, f: impl FnOnce(&ciris_edge::rooms::keys::Rooms) -> Option<T>) -> Option<T> {
        let cell = self.handle.get()?;
        let g = cell.try_read().ok()?;
        let rooms = g.as_ref()?.rooms()?.store();
        f(rooms)
    }
}

impl CallKeys for VoiceKeys {
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek> {
        let name = self.rooms_name(key)?;
        self.with_rooms(|r| {
            let h = *r.keys_under(&name).first()?;
            let dek = r.stream_dek(&h, &stream.0).ok()?;
            Some(StreamDek::new(*dek.as_bytes()))
        })
    }

    fn holds(&self, key: &KeyName) -> bool {
        let Some(name) = self.rooms_name(key) else {
            return false;
        };
        self.with_rooms(|r| Some(r.holds(&name))).unwrap_or(false)
    }
}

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
