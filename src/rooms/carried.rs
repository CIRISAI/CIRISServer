//! What a mail pass does not do twice (CIRISServer#1121).
//!
//! A member who says yes to somebody new tells the others, and until 2027-01-02
//! each brought along what everybody before them had said. In a room of fourteen
//! most of what came was held already, and every piece went through the whole door
//! again, was followed by a look at all devices of all rooms and by a judgement of
//! every key grant there ever was. One pass took 20 s, and the next person waited.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ciris_persist::federation::edition2::receipts::statement_id_of;

use super::{family_of_dimension, rows, RoomsHost, KEY_GRANT_DIMENSION};

/// What was done and what was left out, since this node started.
#[derive(Default)]
pub(super) struct Carried {
    put: AtomicU64,
    held: AtomicU64,
    grants: AtomicU64,
    keys: AtomicU64,
    brought: AtomicU64,
    /// A row came that may name a node this one needs a link to.
    node_named: AtomicBool,
}

/// [`Carried`] as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarriedCounts {
    /// Carried statements put through the door.
    pub put: u64,
    /// Carried statements that were held already, byte for byte.
    pub held: u64,
    /// Key grants judged.
    pub grants: u64,
    /// Whole looks at who in a room still needs a key.
    pub keys: u64,
    /// Newcomers told that the room let them in.
    pub brought: u64,
}

impl Carried {
    /// A carried statement went in.
    pub(super) fn was_put(&self, st: &[u8]) {
        self.put.fetch_add(1, Ordering::Relaxed);
        if may_name_a_node(st) {
            self.a_node_may_be_named();
        }
    }

    pub(super) fn a_node_may_be_named(&self) {
        self.node_named.store(true, Ordering::Release);
    }

    /// Whether a node may have been named since this was last asked.
    pub(super) fn take_node_named(&self) -> bool {
        self.node_named.swap(false, Ordering::AcqRel)
    }

    pub(super) fn grant_judged(&self) {
        self.grants.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn keys_looked_at(&self) {
        self.keys.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn decision_brought(&self) {
        self.brought.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn counts(&self) -> CarriedCounts {
        CarriedCounts {
            put: self.put.load(Ordering::Relaxed),
            held: self.held.load(Ordering::Relaxed),
            grants: self.grants.load(Ordering::Relaxed),
            keys: self.keys.load(Ordering::Relaxed),
            brought: self.brought.load(Ordering::Relaxed),
        }
    }
}

/// Whether a row may name a node, or say whose one is: any but a room's
/// membership rows and its keys. A new member's node is named by the binding that
/// comes with their key.
fn may_name_a_node(st: &[u8]) -> bool {
    rows::decode_statement(st).map_or(true, |r| names_a_node(&r.family))
}

fn names_a_node(family: &str) -> bool {
    !family.starts_with("membership:") && Some(family) != family_of_dimension(KEY_GRANT_DIMENSION).as_deref()
}

impl RoomsHost {
    /// Whether this very statement is held here, byte for byte. One that brings
    /// words the held one lacks differs, and goes through the door.
    pub(super) async fn is_held(&self, st: &[u8]) -> bool {
        let Some(id) = statement_id_of(st) else { return false };
        let held = matches!(self.engine.federation_directory().edition2_statement(&id).await, Ok(Some(h)) if h == st);
        if held {
            self.carried.held.fetch_add(1, Ordering::Relaxed);
        }
        held
    }

    /// For tests: what was done twice and what was not.
    #[doc(hidden)]
    #[must_use]
    pub fn carried_counts(&self) -> CarriedCounts {
        self.carried.counts()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_row_that_may_name_a_node_leads_to_a_look_at_the_devices() {
        for family in ["membership:widening:v1", "membership:acceptance:v1"] {
            assert!(!names_a_node(family), "{family}");
        }
        let grant = family_of_dimension(KEY_GRANT_DIMENSION).expect("the grant family is registered");
        assert!(!names_a_node(&grant), "{grant}");
        for family in ["identity:occurrence:v1", crate::auth::ownership::OWNERSHIP_FAMILY, "transport_destination:v1"] {
            assert!(names_a_node(family), "{family}");
        }
        // What does not read may be anything.
        assert!(may_name_a_node(b"no row"));
    }

    #[test]
    fn a_look_is_owed_once_for_all_that_came() {
        let c = Carried::default();
        assert!(!c.take_node_named());
        c.was_put(b"no row");
        c.was_put(b"no row");
        assert!(c.take_node_named() && !c.take_node_named());
        assert_eq!(c.counts(), CarriedCounts { put: 2, held: 0, grants: 0, keys: 0, brought: 0 });
    }
}
