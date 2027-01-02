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

use ciris_persist::ask::admit::VoiceReading;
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
        // Its person took it back: the device is somebody else's now (#1167).
        match ciris_persist::ask::withdrawals::withdrawals_naming(dir.as_ref(), &id).await {
            Ok(ws) if ws.iter().any(|w| w.author.as_ref().unwrap_or(&w.signer) == &author) => continue,
            Ok(_) => {}
            Err(_) => whole = false,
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

/// One row of the ownership family as this node holds it: what
/// [`bindings_among`] reads.
#[derive(Clone, Debug, Default)]
pub struct HeldRow {
    /// Every statement held for the row.
    pub statements: Vec<Vec<u8>>,
    /// Persist concludes the row (`seats::row_concluded`).
    pub concluded: bool,
    /// The ids of the held statements that persist reads as signed by a key
    /// of the identity each one names (`VoiceReading::Proven`).
    pub proven: std::collections::BTreeSet<Digest32>,
}

/// **The nodes the room key `voice` runs on in `room`, by rows alone** (0.7.8):
/// each as `(node, the room key's own statement of the binding)`, in the
/// order of the node ids.
///
/// Why this is here: [`OpenedBindings::note_node`] was fed only by statements
/// that came in an ENVELOPE. A person's later device gets a member's in-room
/// owner binding as a ROW, from the person's other device, and so never had
/// the node of anybody's room key. And a note says only what a statement
/// claims: nothing is checked when it is made.
///
/// A held row counts only when all of this is so:
///
/// 1. persist concludes it;
/// 2. one of its statements is signed AS the room key (`iss` is `voice`),
///    says that the room key binds a node in this room, and persist reads
///    that statement as proven: a key of the voice did sign it;
/// 3. another of its statements is the node's own (`iss` is the node), and
///    that one is read as proven too.
///
/// So a binding that somebody else signed for the room key names nobody. A
/// statement can SAY that its author is the room key (the payload's
/// `author`, which is all [`in_room_binding_of`] reads) and be signed by any
/// key at all.
#[must_use]
pub fn bindings_among(rows: &[HeldRow], room: &str, voice: &str) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for row in rows.iter().filter(|r| r.concluded) {
        // Who signed each statement that persist reads as proven.
        let proven: Vec<(String, &Vec<u8>)> = row
            .statements
            .iter()
            .filter_map(|st| {
                let said = ciris_persist::ask::rows::decode_statement(st).ok()?;
                row.proven.contains(&said.statement_id).then_some((said.iss, st))
            })
            .collect();
        // The room key's own word.
        let named = proven.iter().find_map(|(iss, st)| {
            let (author, node, at) = in_room_binding_of(st.as_slice())?;
            (iss.as_str() == voice && author == voice && at == room).then_some((node, *st))
        });
        let Some((node, st)) = named else { continue };
        // The node's own word.
        if !proven.iter().any(|(iss, _)| *iss == node) {
            continue;
        }
        if !out.iter().any(|(n, _)| *n == node) {
            out.push((node, st.clone()));
        }
    }
    // One order, whatever order the store hands the rows in.
    out.sort();
    out
}

/// [`bindings_among`] over this node's store, for one room key.
///
/// The rows are found by persist's index of a family by its author, so only
/// the bindings this room key wrote are read, never every owner binding held
/// (a phone holds thousands of strangers'). A store with no such index
/// answers nothing here. The reading is kept until a statement of the store
/// changes, so it costs one reading per room key and change.
pub async fn held_bindings_of(engine: &Engine, room: &str, voice: &str) -> Vec<(String, Vec<u8>)> {
    static KEPT: std::sync::LazyLock<crate::shared_read::KeptReadings<Vec<(String, Vec<u8>)>>> =
        std::sync::LazyLock::new(crate::shared_read::KeptReadings::default);
    let dir = engine.federation_directory();
    let family = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    let read = async {
        let ids = match dir.edition2_rows_authored_in_family(&family, voice).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::debug!(room, error = %e, "binding: a room key's owner bindings are not read by their author");
                return Err(Vec::new());
            }
        };
        let (mut held, mut whole) = (Vec::new(), true);
        for id in ids {
            let Ok(statements) = dir.edition2_voices(&id).await else {
                whole = false;
                continue;
            };
            let of_room = statements
                .iter()
                .any(|st| in_room_binding_of(st).is_some_and(|(a, _, r)| a == voice && r == room));
            if !of_room {
                continue;
            }
            let concluded = match seats::row_concluded(dir.as_ref(), &id).await {
                Ok(c) => c,
                // One that waits for a row waits for a change of the store.
                Err(e) => {
                    whole &= !matches!(e, seats::AskError::Directory(_) | seats::AskError::Gather(_));
                    false
                }
            };
            let mut proven = std::collections::BTreeSet::new();
            if concluded {
                match engine.voice_readings(&id.0).await {
                    Ok(all) => proven.extend(all.into_iter().filter(|(_, r)| *r == VoiceReading::Proven).map(|(s, _)| s)),
                    Err(_) => whole = false,
                }
            }
            held.push(HeldRow { statements, concluded, proven });
        }
        let found = bindings_among(&held, room, voice);
        if found.is_empty() && held.iter().any(|r| r.concluded) {
            // Persist concludes a row only over statements it reads as
            // proven, so this is not expected. Said, so that a name which
            // stays away can be traced to it.
            tracing::debug!(room, room_key = %voice,
                "binding: an in-room owner binding of this room key is concluded, and its statements do not both read as signed by the room key and by the node");
        }
        if whole { Ok(found) } else { Err(found) }
    };
    KEPT.get(dir.as_ref(), &format!("{room} {voice}"), read).await.unwrap_or_else(|in_part| in_part)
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

#[cfg(test)]
mod held_binding_tests {
    use super::*;
    use ciris_persist::ask::produce::{self as pr, BindingScope, Pen};
    use ciris_verify_core::edition2::identity_ref;

    const ROOM: &str = "a-room-of-two";

    /// A key that signs as itself.
    fn pen(n: u8) -> Pen {
        Pen { kid: [n; 32], iss: identity_ref(&[n; 32]) }
    }

    /// A statement of the in-room owner binding of `node` in `room`, drafted
    /// by `author`. The signature is never read here: whether a statement is
    /// signed as it says is persist's reading, and a test hands that in.
    fn binding(author: &Pen, node: &str, room: &str) -> Vec<u8> {
        let scopes: Vec<String> =
            crate::auth::ownership::OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect();
        pr::owner_binding(author, node, &scopes, &BindingScope::Community(room), 1_000)
            .expect("an in-room owner binding")
            .assemble(vec![0; 64])
    }

    /// `signer`'s own statement over the row of `statement`.
    fn also(statement: &[u8], signer: &Pen) -> Vec<u8> {
        pr::further_voice(statement, signer).expect("a further voice").assemble(vec![0; 64])
    }

    fn id(statement: &[u8]) -> Digest32 {
        ciris_persist::ask::rows::decode_statement(statement).expect("a statement").statement_id
    }

    fn row(statements: &[&Vec<u8>], concluded: bool, proven: &[&Vec<u8>]) -> HeldRow {
        HeldRow {
            statements: statements.iter().map(|s| s.to_vec()).collect(),
            concluded,
            proven: proven.iter().map(|s| id(s.as_slice())).collect(),
        }
    }

    /// What a person's second device holds of a contact: the contact's
    /// in-room owner binding as a row, in both voices, and no envelope. The
    /// rows alone name the node of the contact's room key.
    #[test]
    fn a_binding_held_only_as_rows_names_the_room_keys_node() {
        let (bo_key, bo_node) = (pen(1), pen(2));
        let by_key = binding(&bo_key, &bo_node.iss, ROOM);
        let by_node = also(&by_key, &bo_node);
        assert_eq!(in_room_binding_of(&by_key), Some((bo_key.iss.clone(), bo_node.iss.clone(), ROOM.to_owned())));
        let held = [row(&[&by_node, &by_key], true, &[&by_key, &by_node])];
        assert_eq!(bindings_among(&held, ROOM, &bo_key.iss), vec![(bo_node.iss.clone(), by_key.clone())]);
        // It is the binding of that room key in that room, and of no other.
        assert!(bindings_among(&held, "another-room", &bo_key.iss).is_empty());
        assert!(bindings_among(&held, ROOM, &pen(9).iss).is_empty());
        assert!(bindings_among(&[], ROOM, &bo_key.iss).is_empty());
    }

    /// A binding that somebody else signed for the room key names nobody.
    #[test]
    fn a_binding_somebody_else_signed_for_the_room_key_names_nobody() {
        let (bo_key, eve, eve_node) = (pen(1), pen(3), pen(4));

        // Eve signs with her own key and says she is Bo's room key. Persist
        // does not read that statement as proven: her key is no key of his.
        let as_bo = Pen { kid: eve.kid, iss: bo_key.iss.clone() };
        let forged = binding(&as_bo, &eve_node.iss, ROOM);
        let her_node = also(&forged, &eve_node);
        assert_eq!(
            in_room_binding_of(&forged),
            Some((bo_key.iss.clone(), eve_node.iss.clone(), ROOM.to_owned())),
            "the statement says it is his, which is why saying it is not enough"
        );
        let held = [row(&[&forged, &her_node], false, &[&her_node])];
        assert!(bindings_among(&held, ROOM, &bo_key.iss).is_empty());
        // Not even if the row were read as concluded.
        let held = [row(&[&forged, &her_node], true, &[&her_node])];
        assert!(bindings_among(&held, ROOM, &bo_key.iss).is_empty());

        // Eve signs as herself over a row whose payload names Bo's room key
        // as its author. Her statement is truly hers, and is not his word.
        let as_eve = also(&forged, &eve);
        assert_eq!(in_room_binding_of(&as_eve).map(|(author, ..)| author), Some(bo_key.iss.clone()));
        let held = [row(&[&as_eve, &her_node], true, &[&as_eve, &her_node])];
        assert!(bindings_among(&held, ROOM, &bo_key.iss).is_empty());
    }

    /// The room key's word alone is not enough either: the node signs too,
    /// and persist concludes the row.
    #[test]
    fn a_binding_counts_only_with_both_signatures_and_concluded() {
        let (bo_key, bo_node) = (pen(1), pen(2));
        let by_key = binding(&bo_key, &bo_node.iss, ROOM);
        let by_node = also(&by_key, &bo_node);
        // The node's statement is not held.
        assert!(bindings_among(&[row(&[&by_key], true, &[&by_key])], ROOM, &bo_key.iss).is_empty());
        // It is held, and persist does not read it as the node's.
        assert!(bindings_among(&[row(&[&by_key, &by_node], true, &[&by_key])], ROOM, &bo_key.iss).is_empty());
        // Both are proven, and persist does not conclude the row.
        assert!(bindings_among(&[row(&[&by_key, &by_node], false, &[&by_key, &by_node])], ROOM, &bo_key.iss).is_empty());
    }

    /// A person with two devices in the room has one voice and two bindings:
    /// both nodes are named, each once, in one order.
    #[test]
    fn a_room_key_of_two_devices_names_both_nodes_once() {
        let (voice, phone_node, laptop_node) = (pen(1), pen(2), pen(5));
        // The later device signs as the voice with its own key.
        let laptop_key = Pen { kid: [6; 32], iss: voice.iss.clone() };
        let phone = binding(&voice, &phone_node.iss, ROOM);
        let phone_also = also(&phone, &phone_node);
        let laptop = binding(&laptop_key, &laptop_node.iss, ROOM);
        let laptop_also = also(&laptop, &laptop_node);
        let one = row(&[&phone, &phone_also], true, &[&phone, &phone_also]);
        let two = row(&[&laptop, &laptop_also], true, &[&laptop, &laptop_also]);
        let forwards = bindings_among(&[one.clone(), two.clone(), one.clone()], ROOM, &voice.iss);
        let backwards = bindings_among(&[two, one], ROOM, &voice.iss);
        assert_eq!(forwards, backwards);
        let mut nodes: Vec<&str> = forwards.iter().map(|(n, _)| n.as_str()).collect();
        nodes.sort_unstable();
        let mut both = vec![phone_node.iss.as_str(), laptop_node.iss.as_str()];
        both.sort_unstable();
        assert_eq!(nodes, both);
    }
}
