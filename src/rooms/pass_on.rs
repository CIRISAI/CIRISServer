//! **Mail for a person's voice that came to another of their devices.**
//!
//! In a room a person is one voice, named by the key their first device took there,
//! and each of their devices answers for that name at the mailbox. What is sent to
//! it goes to ONE of them, the one the sender is linked to, and is sealed to the key
//! the name is of. So a friend's yes to an invitation from the computer went to the
//! phone, which could not open it and dropped it, and the friend was never let in
//! (2027-01-01: three of three runs with a phone that had a direct link to the
//! friend, 0.7.13 as well).
//!
//! The device that got it hands it on, as it is, to the person's other nodes. A
//! node opens what is addressed to itself with every key it holds (since 0.7.4).

use std::sync::Arc;

use ciris_edge::mesh::frame::SealedScope;

use super::{identity_ref, identity_ref_thumbprint, rand32, RoomsHost, Voice, INVITE_TTL_S};

/// To so many of the person's other nodes one letter goes.
const MOST_NODES: usize = 8;

impl RoomsHost {
    /// Whether `sealed`, addressed to `rcpt`, is for a voice of `person` in a room
    /// of `held` that another of their devices holds the key of, and was handed on.
    pub(super) async fn pass_to_own_devices(&self, person: &str, held: &[Voice], rcpt: [u8; 32], sealed: &[u8]) -> bool {
        let name = identity_ref(&rcpt);
        if !held.iter().any(|v| v.person == person && v.of_voice.as_deref() == Some(name.as_str())) {
            return false;
        }
        let Some(mesh) = self.mesh() else { return false };
        let dir = self.engine.federation_directory();
        let mut nodes = crate::auth::ownership::nodes_owned_by(dir.as_ref(), person).await.unwrap_or_default();
        nodes.retain(|n| n != mesh.key_id());
        // Those with a link first.
        nodes.sort_by_key(|n| !mesh.knows_peer(n));
        let g = mesh.handle().await;
        let Some(h) = g.as_ref() else { return false };
        let mut to = 0;
        for kid in nodes.iter().take(MOST_NODES).filter_map(|n| identity_ref_thumbprint(n)) {
            let Ok(r) = rand32() else { continue };
            let mut id = [0u8; 16];
            id.copy_from_slice(&r[..16]);
            if h.send_sealed(id, kid, INVITE_TTL_S, SealedScope::Stranger, Arc::from(sealed.to_vec())).is_ok() {
                to += 1;
            }
        }
        tracing::info!(recipient = %hex::encode(&rcpt[..6]), len = sealed.len(), to,
            "rooms: mail for this person's voice, sealed to another of their devices; it is handed on");
        to > 0
    }
}
