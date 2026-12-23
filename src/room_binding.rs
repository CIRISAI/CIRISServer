//! 0.6 rev 8 / rev 10: which node a member's ROOM KEY reaches, and only by
//! the binding (the Constitution's ruling of 2026-11-30, CC 2.6.1.11), and
//! the in-room owner binding that carries a private room's rows to a node
//! (CC 3.1.3.2 via the kernel; persist 1829f8bd's `may_receive`).
//!
//! The one tie between a room key and a node:
//!
//! 1. a member's room key R →
//! 2. the binding THIS node has itself opened for R (claim → challenge →
//!    confirmation; the confirmation, sealed to this node's own room key in
//!    the room, names the person, and the seat commitment on R's record opens
//!    to it: [`ciris_verify_core::edition2::room::binding_open`]) →
//! 3. the person's binding key stands on a LIVE occurrence of that person
//!    (`seats::devices_of`, the device's `room_binding_xwing_pubkey`, named
//!    by `binding_key_name`) →
//! 4. (rev 10) R's IN-ROOM OWNER BINDING of a node: an
//!    `ownership:*` `delegates_to` row authored by R, `sub` the node,
//!    `cohort_scope` community with `community_id` the room, concluded by the
//!    node's own voice. That row is also what places the room's rows on the
//!    node (persist `ask::audience`: a node receives a private room's rows
//!    when a room key in the wrap set owns it in-room) →
//! 5. its node (the row's `sub`).
//!
//! Rev 8's step 4 (the device occurrence's route row) is gone: the device
//! occurrence this server writes carries no transport, so the route row
//! never resolved; the in-room owner binding names the node directly and is
//! signed by both R and the node.
//!
//! Nothing else ties them. A ring envelope authenticates nothing and is never
//! read for a node; no device or node is written into any room-key record.
//! Nodes never hold room keys in the wrap set: the room key is the member's
//! (its device's), kept sealed at rest on the member's own machine.
//!
//! The flows ride the sealed mailbox ([`crate::rooms`] `t: "binding"`): the
//! map carries `room`, `from` (the sender's room key) and `sealed`, Verify's
//! `RoomSealed` (`claim`, `challenge`, `confirmation`). The rows the reader
//! needs (the sender's in-room owner binding, room-key record, person record
//! and device rows) ride `t: "rows"` envelopes sent first.

use std::collections::BTreeMap;
use std::sync::Mutex;

use ciris_persist::ask::seats;
use ciris_persist::prelude::Engine;
use ciris_verify_core::edition2::room::{
    binding_key_name, binding_open, BindingConfirmation, BindingContext, RoomError,
};
use ciris_verify_core::edition2::Digest32;
use ciris_crypto::xwing::XWingSecretKey;

/// One binding this node opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedBinding {
    /// The person the confirmation named.
    pub person: String,
    /// The name of the person's binding key (`binding_key_name`).
    pub binding_key: Digest32,
}

/// A challenge this node made to a room key's person, kept to open the
/// confirmation that answers it.
#[derive(Clone)]
pub struct Pending {
    /// `ct_c`, the challenge as sent (1120 bytes).
    pub challenge: Vec<u8>,
    /// The challenge's shared secret.
    pub secret: zeroize::Zeroizing<[u8; 32]>,
    /// The person challenged (the claim's).
    pub person: String,
    /// The person's binding key challenged (1216 bytes).
    pub binding_key: Vec<u8>,
}

/// The bindings this node has itself opened, per (room, room key), and the
/// flows in progress.
#[derive(Default)]
pub struct OpenedBindings {
    held: Mutex<BTreeMap<(String, String), OpenedBinding>>,
    /// Claims heard: (room, room key) → the person claimed.
    claims: Mutex<BTreeMap<(String, String), String>>,
    /// Challenges sent and not yet answered.
    pending: Mutex<BTreeMap<(String, String), Pending>>,
    /// The node an in-room owner binding authored by the room key names,
    /// from a carried row (checked against the store when read).
    nodes: Mutex<BTreeMap<(String, String), String>>,
    /// Something was opened or noted since the last [`Self::take_dirty`].
    dirty: std::sync::atomic::AtomicBool,
    /// The kept state was read back once ([`Self::restore`]).
    restored: std::sync::atomic::AtomicBool,
}

/// What this node keeps of its opened bindings across a restart: every
/// binding it opened and every node a room key's in-room binding named.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct KeptBindings {
    /// `(room, room key, person, binding key name hex)`.
    pub held: Vec<(String, String, String, String)>,
    /// `(room, room key, node)`.
    pub nodes: Vec<(String, String, String)>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl OpenedBindings {
    /// The binding opened here for `room_key` in `room`.
    #[must_use]
    pub fn get(&self, room: &str, room_key: &str) -> Option<OpenedBinding> {
        lock(&self.held).get(&(room.to_owned(), room_key.to_owned())).cloned()
    }

    /// Open a confirmation addressed to this node's room key and keep the
    /// binding it opens. The ONLY way a binding enters this store.
    ///
    /// `room_key` is the identity reference of the room key R the binding is
    /// of (`context.room_key` is its thumbprint).
    ///
    /// # Errors
    /// [`RoomError`] from `binding_open` (opaque `Open`, `OtherPerson`,
    /// `SeatCommitment`, or a context off its form).
    #[allow(clippy::too_many_arguments)]
    pub fn open_confirmation(
        &self,
        room_key: &str,
        context: &BindingContext<'_>,
        confirmation: &BindingConfirmation,
        challenge: &[u8],
        challenge_secret: &[u8; 32],
        addressee_kem_secret: &XWingSecretKey,
        person_challenged: &str,
    ) -> Result<OpenedBinding, RoomError> {
        let opening = binding_open(
            context,
            confirmation,
            challenge,
            challenge_secret,
            addressee_kem_secret,
            person_challenged,
        )?;
        let b = OpenedBinding {
            person: opening.person,
            binding_key: binding_key_name(context.binding_key)?,
        };
        lock(&self.held).insert((context.room.to_owned(), room_key.to_owned()), b.clone());
        // Who wrote a message is known now.
        crate::shared_read::changed();
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
        Ok(b)
    }

    /// Whether anything was opened or noted since the last call (and clear).
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    /// The state to keep across a restart.
    #[must_use]
    pub fn kept(&self) -> KeptBindings {
        KeptBindings {
            held: lock(&self.held)
                .iter()
                .map(|((r, k), b)| (r.clone(), k.clone(), b.person.clone(), hex::encode(b.binding_key)))
                .collect(),
            nodes: lock(&self.nodes).iter().map(|((r, k), n)| (r.clone(), k.clone(), n.clone())).collect(),
        }
    }

    /// Whether the kept state still has to be read back (true once).
    pub fn needs_restore(&self) -> bool {
        !self.restored.swap(true, std::sync::atomic::Ordering::AcqRel)
    }

    /// Read back what this node itself opened before it restarted (its own
    /// sealed store: a binding enters there only after `open_confirmation`
    /// opened it on this node). An entry already held is left as it is.
    pub fn restore(&self, kept: KeptBindings) {
        let mut held = lock(&self.held);
        for (room, key, person, bk) in kept.held {
            let Some(binding_key) = hex::decode(&bk).ok().and_then(|v| <Digest32>::try_from(v).ok()) else {
                continue;
            };
            held.entry((room, key)).or_insert(OpenedBinding { person, binding_key });
        }
        drop(held);
        let mut nodes = lock(&self.nodes);
        for (room, key, node) in kept.nodes {
            nodes.entry((room, key)).or_insert(node);
        }
    }

    /// A claim heard for `room_key` in `room`: the person it names.
    pub fn claim(&self, room: &str, room_key: &str, person: &str) {
        lock(&self.claims).insert((room.to_owned(), room_key.to_owned()), person.to_owned());
    }

    /// The person `room_key` says it is in `room`: the one its opened binding
    /// names, else the one it claimed.
    pub(crate) fn person_claimed(&self, room: &str, room_key: &str) -> Option<String> {
        let at = (room.to_owned(), room_key.to_owned());
        let opened = lock(&self.held).get(&at).map(|b| b.person.clone());
        opened.or_else(|| lock(&self.claims).get(&at).cloned())
    }

    /// The claims not yet opened here and with no challenge out:
    /// `(room, room key, person)`.
    #[must_use]
    pub fn unchallenged(&self) -> Vec<(String, String, String)> {
        let held = lock(&self.held);
        let pending = lock(&self.pending);
        lock(&self.claims)
            .iter()
            .filter(|(k, _)| !held.contains_key(*k) && !pending.contains_key(*k))
            .map(|((r, k), p)| (r.clone(), k.clone(), p.clone()))
            .collect()
    }

    /// Keep a challenge sent to `room_key`'s person.
    pub fn set_pending(&self, room: &str, room_key: &str, p: Pending) {
        lock(&self.pending).insert((room.to_owned(), room_key.to_owned()), p);
    }

    /// Challenges out whose binding is not yet opened here.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        let held = lock(&self.held);
        lock(&self.pending).keys().filter(|k| !held.contains_key(*k)).count()
    }

    /// The challenge out to `room_key`, if any.
    #[must_use]
    pub fn pending(&self, room: &str, room_key: &str) -> Option<Pending> {
        lock(&self.pending).get(&(room.to_owned(), room_key.to_owned())).cloned()
    }

    /// Drop the challenge out to `room_key` (answered, or refused).
    pub fn drop_pending(&self, room: &str, room_key: &str) {
        lock(&self.pending).remove(&(room.to_owned(), room_key.to_owned()));
    }

    /// A carried in-room owner binding: `room_key` names `node` in `room`.
    pub fn note_node(&self, room: &str, room_key: &str, node: &str) {
        lock(&self.nodes).insert((room.to_owned(), room_key.to_owned()), node.to_owned());
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn noted_node(&self, room: &str, room_key: &str) -> Option<String> {
        lock(&self.nodes).get(&(room.to_owned(), room_key.to_owned())).cloned()
    }

    /// The room keys of `room` whose node a carried row named.
    pub(crate) fn noted_in(&self, room: &str) -> Vec<String> {
        lock(&self.nodes).keys().filter(|(r, _)| r == room).map(|(_, k)| k.clone()).collect()
    }

    /// Every binding opened here: `(room, room key, binding)`.
    #[must_use]
    pub fn all(&self) -> Vec<(String, String, OpenedBinding)> {
        lock(&self.held)
            .iter()
            .map(|((r, k), b)| (r.clone(), k.clone(), b.clone()))
            .collect()
    }

    /// TEST ONLY: hold a binding as if its confirmation had opened here.
    #[doc(hidden)]
    pub fn hold_for_test(&self, room: &str, room_key: &str, b: OpenedBinding) {
        lock(&self.held).insert((room.to_owned(), room_key.to_owned()), b);
    }
}

/// What an in-room owner binding statement says: `(author, node, room)`,
/// when `st` is an owner binding (`delegates_to`, `delegation_purpose`
/// `owner_binding`) placed in a community.
#[must_use]
pub fn in_room_binding_of(st: &[u8]) -> Option<(String, String, String)> {
    let r = ciris_persist::ask::rows::decode_statement(st).ok()?;
    if r.row_type != "delegates_to" {
        return None;
    }
    let p = &r.payload;
    let purpose = p.get_text("delegation_purpose").and_then(|v| v.as_text());
    if purpose != Some("owner_binding") {
        return None;
    }
    if p.get_text("cohort_scope").and_then(|v| v.as_text()) != Some("community") {
        return None;
    }
    let room = p.get_text("community_id").and_then(|v| v.as_text())?.to_owned();
    let author = r.author.clone().unwrap_or_else(|| r.iss.clone());
    Some((author, r.sub, room))
}

/// Whether the store holds a CONCLUDED in-room owner binding of `node` in
/// `room`, authored by `room_key`.
pub async fn owned_in_room(engine: &Engine, room: &str, room_key: &str, node: &str) -> bool {
    let dir = engine.federation_directory();
    let fam = ciris_verify_core::namespace_match::family_id("ownership:{relation}:{target_kind}:{version}");
    let Ok(ids) = ciris_persist::ask::rows::rows_about_in_family(dir.as_ref(), &fam, &node.to_owned()).await else {
        return false;
    };
    for id in ids {
        let Ok(voices) = dir.edition2_voices(&id).await else { continue };
        let hit = voices.iter().any(|st| {
            in_room_binding_of(st).is_some_and(|(a, n, r)| a == room_key && n == node && r == room)
        });
        if hit && seats::row_concluded(dir.as_ref(), &id).await.unwrap_or(false) {
            return true;
        }
    }
    false
}

/// A node of a room and the room key that says so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InRoom {
    /// The voice the room key signs as (the binding's author).
    pub voice: String,
    /// The room key that signed the binding: the voice's first key, or the
    /// key of a later device of the person.
    pub key: String,
    /// The node it runs on.
    pub node: String,
}

/// **Every node of `room` by its in-room owner bindings**: the concluded
/// ownership rows placed in the room, each signed by a room key AND by the
/// node that key runs on. This is what a CALL needs to name a member's
/// node: the pair is in the room's own rows, held by every member, whether
/// or not this node has opened that room key's person binding (which only
/// says WHO the member is, and is opened pairwise). Without it, in a room of
/// three the two invitees could not name each other's nodes, and no call of
/// three worked.
///
/// `key` is what a held statement says: a caller checks it against the keys
/// the room seats (`seats::wrap_set_to`), since a row can also hold a
/// statement that proves nothing.
///
/// It reads every owner binding held, strangers' included:
/// [`nodes_in_room_by`] where the room's voices are known.
pub async fn nodes_in_room(engine: &Engine, room: &str) -> Vec<InRoom> {
    let dir = engine.federation_directory();
    let family = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    let read = async {
        match ciris_persist::ask::rows::rows_by_family(dir.as_ref(), &family).await {
            Ok(ids) => in_room_among(engine, room, ids).await,
            Err(_) => Err(Vec::new()),
        }
    };
    IN_ROOM.get(dir.as_ref(), room, read).await.unwrap_or_else(|in_part| in_part)
}

/// Who is where in each room, as last read: a function of the held statements
/// alone, asked for every room at every redial of the contacts.
static IN_ROOM: std::sync::LazyLock<crate::shared_read::KeptReadings<Vec<InRoom>>> =
    std::sync::LazyLock::new(crate::shared_read::KeptReadings::default);

/// [`nodes_in_room`], kept to the bindings that one of `voices` wrote (an
/// in-room binding's author is the voice its room key signs as), found by
/// persist's index of a family by author.
pub async fn nodes_in_room_by(engine: &Engine, room: &str, voices: &std::collections::BTreeSet<String>) -> Vec<InRoom> {
    let dir = engine.federation_directory();
    let family = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    let read = async {
        let mut ids = std::collections::BTreeSet::new();
        for voice in voices {
            match dir.edition2_rows_authored_in_family(&family, voice).await {
                Ok(of_voice) => ids.extend(of_voice),
                // A store with no such index answers by the walk.
                Err(e) => {
                    tracing::debug!(room, error = %e, "binding: a voice's owner bindings are not read by their author");
                    return Err(nodes_in_room(engine, room).await);
                }
            }
        }
        in_room_among(engine, room, ids).await
    };
    IN_ROOM.get(dir.as_ref(), &format!("{room} {voices:?}"), read).await.unwrap_or_else(|in_part| in_part)
}

/// The bindings of `room` among the rows `ids`. `Err`: what could be read, where
/// the store failed on a row.
async fn in_room_among(
    engine: &Engine,
    room: &str,
    ids: impl IntoIterator<Item = ciris_persist::federation::edition2::names::RowId>,
) -> Result<Vec<InRoom>, Vec<InRoom>> {
    let dir = engine.federation_directory();
    let (mut out, mut whole) = (Vec::new(), true);
    for id in ids {
        let Ok(voices) = dir.edition2_voices(&id).await else {
            whole = false;
            continue;
        };
        let Some((author, node, r)) = voices.iter().find_map(|st| in_room_binding_of(st)) else {
            continue;
        };
        if r != room {
            continue;
        }
        match seats::row_concluded(dir.as_ref(), &id).await {
            Ok(true) => {}
            Ok(false) => continue,
            // One that waits for a row waits for a change of the store.
            Err(e) => {
                whole &= !matches!(e, seats::AskError::Directory(_) | seats::AskError::Gather(_));
                continue;
            }
        }
        for st in &voices {
            let Ok(said) = ciris_persist::ask::rows::decode_statement(st) else { continue };
            if said.iss == author {
                out.push(InRoom {
                    voice: author.clone(),
                    key: ciris_verify_core::edition2::identity_ref(&said.kid),
                    node: node.clone(),
                });
            }
        }
    }
    if whole { Ok(out) } else { Err(out) }
}

/// The node `room_key` reaches in `room`, by the chain above; `None` when any
/// link is missing (no binding opened here, no live occurrence of the person
/// carrying the binding key, or no concluded in-room owner binding by the
/// room key).
pub async fn node_of_room_key(engine: &Engine, bindings: &OpenedBindings, room: &str, room_key: &str) -> Option<String> {
    let b = bindings.get(room, room_key)?;
    let dir = engine.federation_directory();
    let devices = match seats::devices_of(dir.as_ref(), &b.person, false, seats::Reader::of_keys(crate::rooms::own_keys().as_ref())).await {
        Ok(d) => d,
        Err(e) => {
            tracing::debug!(room, error = %e, "binding: devices_of(person) undecided");
            return None;
        }
    };
    let live = devices.into_iter().any(|d| {
        d.live
            && d.room_binding_xwing_pubkey
                .as_deref()
                .and_then(|k| binding_key_name(k).ok())
                .is_some_and(|n| n == b.binding_key)
    });
    if !live {
        tracing::debug!(room, "binding: no live occurrence of the person carries the binding key");
        return None;
    }
    let node = bindings.noted_node(room, room_key)?;
    owned_in_room(engine, room, room_key, &node).await.then_some(node)
}
