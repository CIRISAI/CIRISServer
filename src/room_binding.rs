//! 0.6 rev 8: which node a member's ROOM KEY reaches, and only by the binding
//! (the Constitution's ruling of 2026-11-30, CC 2.6.1.11).
//!
//! The one tie between a room key and a node:
//!
//! 1. a member's room key →
//! 2. the binding THIS node has itself opened for that room key (the
//!    confirmation, sealed to this node's own room key in the room, names the
//!    person, and the seat commitment on the room key's record opens to it:
//!    [`ciris_verify_core::edition2::room::binding_open`]) →
//! 3. the person's binding key stands on a LIVE occurrence of that person
//!    (`seats::devices_of`, the device's `room_binding_xwing_pubkey`, named
//!    by `binding_key_name`) →
//! 4. that occurrence's route row (`identity:occurrence` with
//!    `transport_destination`, not retired) →
//! 5. its node (the route row's `occurrence_key_id`).
//!
//! Nothing else ties them. A ring envelope authenticates nothing and is never
//! read for a node; no device or node is written into any signed row or any
//! room-key record. A room key with no opened binding gets a ring through
//! ordinary room delivery (the sealed mailbox to its thumbprint) and NO direct
//! media link.
//!
//! What is open (FSD/SERVER_0_6_REV8_MERGE.md): the binding's three flows
//! (claim, challenge, confirmation; `RoomSealed`) are not yet run by this
//! server, so [`OpenedBindings`] stays empty in production until they are,
//! and the occurrence producer writes no `room_binding_xwing_pubkey` before
//! persist v62.1.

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

/// The bindings this node has itself opened, per (room, room key).
#[derive(Default)]
pub struct OpenedBindings {
    held: Mutex<BTreeMap<(String, String), OpenedBinding>>,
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
        Ok(b)
    }

    /// TEST ONLY: hold a binding as if its confirmation had opened here.
    #[doc(hidden)]
    pub fn hold_for_test(&self, room: &str, room_key: &str, b: OpenedBinding) {
        lock(&self.held).insert((room.to_owned(), room_key.to_owned()), b);
    }
}

/// The node `room_key` reaches in `room`, by the chain above; `None` when any
/// link is missing (no binding opened here, no live occurrence of the person
/// carrying the binding key, or no live route row for it).
pub async fn node_of_room_key(engine: &Engine, bindings: &OpenedBindings, room: &str, room_key: &str) -> Option<String> {
    let b = bindings.get(room, room_key)?;
    let dir = engine.federation_directory();
    let devices = match seats::devices_of(dir.as_ref(), &b.person, false).await {
        Ok(d) => d,
        Err(e) => {
            tracing::debug!(room, error = %e, "binding: devices_of(person) undecided");
            return None;
        }
    };
    let device = devices.into_iter().find(|d| {
        d.live
            && d.room_binding_xwing_pubkey
                .as_deref()
                .and_then(|k| binding_key_name(k).ok())
                .is_some_and(|n| n == b.binding_key)
    })?;
    let routes = dir.list_signed_transport_destinations_for(&device.key).await.ok()?;
    routes
        .into_iter()
        .filter(|r| r.transport_destination.retired_at.is_none())
        .max_by_key(|r| (r.transport_destination.epoch, r.transport_destination.asserted_at))
        .map(|r| r.transport_destination.occurrence_key_id)
}
