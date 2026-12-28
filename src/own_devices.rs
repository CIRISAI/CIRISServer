//! **Which of a person's keys lives on which of their nodes.**
//!
//! The app names a device by its NODE; a device is taken off the person's list
//! by its KEY (CC 3.3.6.4). No row says which key lives on which node, and a
//! phone that was lost will never write one. What there is: whoever adds a
//! device signs two rows for it with one key, the key's place on the list and
//! then, within a second, the ownership of its node (`add_device::on_join`).
//! [`pair`] reads that couple. It names a key only where the couple is plain;
//! where it is not, the caller says so and takes nothing off.

use std::collections::{BTreeMap, BTreeSet};

use ciris_persist::ask::rows;

use crate::gone::persist::prelude::Engine;

/// How long after a key's place on the list its node's ownership may be signed.
/// Both are signed in one answer: 0.4 to 3.3 s apart in the runs of 2026-12-28,
/// the longest on an overloaded machine.
const ADDED_WITHIN_MS: u64 = 10_000;
/// How long after the claim of the first node its device key may be seated: the
/// mail loop does that at its first pass.
const CLAIMED_WITHIN_MS: u64 = 600_000;

/// A row the person's key `kid` signed at `at_ms` about `of`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignedAt {
    pub kid: [u8; 32],
    pub at_ms: u64,
    pub of: String,
}

/// Node to device key. `seats`: every row by which the person put a key on the
/// list, or renewed it there; `bindings`: every ownership of a node they signed.
/// A node that was taken off and added again has two couples: the later counts.
/// `known`: what this device knows of itself.
pub(crate) fn pair(seats: &[SignedAt], bindings: &[SignedAt], known: Option<(&str, &str)>) -> BTreeMap<String, String> {
    let mut found: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut tell = |node: &str, at: u64, key: &str| {
        if found.get(node).is_none_or(|(before, _)| *before < at) {
            found.insert(node.to_owned(), (at, key.to_owned()));
        }
    };
    let taken = |of: &str| known.is_some_and(|(n, k)| n == of || k == of);
    let kids: BTreeSet<[u8; 32]> = seats.iter().chain(bindings).map(|s| s.kid).collect();
    for kid in kids {
        // What this key signed, in order; at one instant the seat comes first.
        let mut events: Vec<(u64, bool, &str)> = seats
            .iter()
            .map(|s| (s, false))
            .chain(bindings.iter().map(|b| (b, true)))
            .filter(|(s, _)| s.kid == kid)
            .map(|(s, is_binding)| (s.at_ms, is_binding, s.of.as_str()))
            .collect();
        events.sort_unstable();
        let mut used = vec![false; events.len()];
        // Added: the key, and right after it its node.
        for i in 1..events.len() {
            let ((at, false, key), (then, true, node)) = (events[i - 1], events[i]) else { continue };
            // Two added in one breath: whose node is whose cannot be read.
            let crowded = (i >= 2 && !events[i - 2].1 && then - events[i - 2].0 <= ADDED_WITHIN_MS)
                || events.get(i + 1).is_some_and(|(next, is_binding, _)| *is_binding && next - at <= ADDED_WITHIN_MS);
            if !crowded && !used[i - 1] && then - at <= ADDED_WITHIN_MS && !taken(key) && !taken(node) {
                tell(node, then, key);
                (used[i - 1], used[i]) = (true, true);
            }
        }
        // The first one: its node was claimed, and then its key was seated.
        for i in 1..events.len() {
            let ((at, true, node), (then, false, key)) = (events[i - 1], events[i]) else { continue };
            if !used[i - 1] && !used[i] && then - at <= CLAIMED_WITHIN_MS && !taken(key) && !taken(node) {
                tell(node, then, key);
                (used[i - 1], used[i]) = (true, true);
            }
        }
    }
    let mut out: BTreeMap<String, String> = found.into_iter().map(|(n, (_, k))| (n, k)).collect();
    out.extend(known.iter().map(|(n, k)| ((*n).to_owned(), (*k).to_owned())));
    out
}

/// The keys on `person`'s list and which node each lives on, as this node's
/// store tells it.
#[derive(Clone, Debug, Default)]
pub(crate) struct OwnDevices {
    /// Every live key of the list, the person's first key among them.
    pub live: BTreeSet<String>,
    /// Keys that were on the list and are not any more.
    #[allow(dead_code)] // read by the removal of a device, which waits for persist 63.9.0
    pub ended: BTreeSet<String>,
    /// Node to device key ([`pair`]).
    pub on: BTreeMap<String, String>,
}

impl OwnDevices {
    /// Whether a live key of the list, the person's first one aside, is placed on
    /// no node: then a node that is told no key may be the one that holds it.
    pub(crate) fn some_key_has_no_node(&self, person: &str) -> bool {
        self.live.iter().any(|k| k != person && !self.on.values().any(|v| v == k))
    }

    /// What `node` is to `person`, as far as this store tells.
    pub(crate) fn is(&self, person: &str, node: &str) -> Is {
        match self.on.get(node) {
            Some(k) if self.live.contains(k) => Is::Device,
            Some(_) => Is::Unclear,
            None if self.some_key_has_no_node(person) => Is::Unclear,
            None => Is::Server,
        }
    }

    /// Whether `key` is a live device key whose node is known and still among
    /// `nodes`, the person's: then that device reads what is written.
    pub(crate) fn is_on_a_node_of(&self, key: &str, nodes: &[String]) -> bool {
        self.live.contains(key) && self.on.iter().any(|(n, k)| k == key && nodes.contains(n))
    }
}

/// See [`OwnDevices::is`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Is {
    /// It holds a live key of the person's: it can read what they write and get.
    Device,
    /// It holds none: a server they own.
    Server,
    /// It cannot be told.
    Unclear,
}

/// Read them. `this` is this node and its own device key.
///
/// # Errors
/// A read of the store.
pub(crate) async fn read(engine: &Engine, person: &str, nodes: &[String], this: Option<(&str, &str)>) -> Result<OwnDevices, String> {
    let dir = engine.federation_directory();
    let whom = person.to_owned();
    let listed = ciris_persist::ask::seats::devices_of(dir.as_ref(), &whom, true, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref()))
        .await
        .map_err(|e| format!("devices_of: {e}"))?;
    let live: BTreeSet<String> = listed.iter().filter(|d| d.live).map(|d| d.key.clone()).collect();
    let ended: BTreeSet<String> = listed.into_iter().map(|d| d.key).filter(|k| !live.contains(k)).collect();
    let occurrence = ciris_verify_core::namespace_match::family_id(ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY);
    let ownership = ciris_verify_core::namespace_match::family_id(crate::auth::ownership::OWNERSHIP_FAMILY);
    // The rows about `of` in `family` that the person signed with a key other
    // than `of` itself (a device renews its own row).
    let signed = |family: String, of: String, row_type: Option<&'static str>| {
        let (dir, whom) = (dir.clone(), whom.clone());
        async move {
            let held = dir.edition2_statements_about(&family, &of).await.map_err(|e| format!("{family} about {of}: {e}"))?;
            Ok::<_, String>(
                held.iter()
                    .filter(|st| crate::room_binding::in_room_binding_of(st).is_none())
                    .filter_map(|st| rows::decode_statement(st).ok())
                    .filter(|r| r.iss == whom && r.payload.get_text("for_key_id").is_none())
                    .filter(|r| row_type.is_none_or(|t| r.row_type == t))
                    .filter(|r| ciris_verify_core::edition2::identity_ref(&r.kid) != of)
                    .map(|r| SignedAt { kid: r.kid, at_ms: r.asserted_at_ms, of: of.clone() })
                    .collect::<Vec<_>>(),
            )
        }
    };
    let (mut seats, mut bindings) = (Vec::new(), Vec::new());
    for k in live.iter().chain(&ended).filter(|k| k.as_str() != person) {
        seats.extend(signed(occurrence.clone(), k.clone(), None).await?);
    }
    for n in nodes {
        bindings.extend(signed(ownership.clone(), n.clone(), Some("delegates_to")).await?);
    }
    let on = pair(&seats, &bindings, this);
    Ok(OwnDevices { live, ended, on })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(kid: u8, at_ms: u64, of: &str) -> SignedAt {
        SignedAt { kid: [kid; 32], at_ms, of: of.to_owned() }
    }
    fn on(m: &BTreeMap<String, String>, n: &str) -> Option<String> {
        m.get(n).cloned()
    }

    /// The times of a run of 2026-12-28: a computer claimed, a tablet and a phone added.
    #[test]
    fn each_added_node_is_told_its_key_and_so_is_the_first() {
        let seats = [s(1, 1_002_900, "computer-key"), s(1, 1_050_391, "tablet-key"), s(1, 1_058_000, "phone-key")];
        let nodes = [s(1, 1_000_000, "computer"), s(1, 1_050_821, "tablet"), s(1, 1_058_444, "phone")];
        let m = pair(&seats, &nodes, None);
        assert_eq!(on(&m, "computer").as_deref(), Some("computer-key"));
        assert_eq!(on(&m, "tablet").as_deref(), Some("tablet-key"));
        assert_eq!(on(&m, "phone").as_deref(), Some("phone-key"));
    }

    /// Every row of that run, renewals included.
    #[test]
    fn renewals_in_between_change_nothing() {
        let seats = [s(1, 401, "computer-key"), s(1, 17_247, "computer-key"), s(1, 33_092, "tablet-key"), s(1, 40_701, "phone-key")];
        let nodes = [s(1, 0, "computer"), s(1, 16_907, "computer"), s(1, 33_522, "tablet"), s(1, 41_145, "phone")];
        let m = pair(&seats, &nodes, None);
        assert_eq!(on(&m, "computer").as_deref(), Some("computer-key"));
        assert_eq!(on(&m, "tablet").as_deref(), Some("tablet-key"));
        assert_eq!(on(&m, "phone").as_deref(), Some("phone-key"));
    }

    #[test]
    fn a_device_added_again_is_told_its_new_key() {
        let seats = [s(1, 1_000_000, "old-key"), s(1, 9_000_000, "new-key")];
        let nodes = [s(1, 1_000_400, "phone"), s(1, 9_000_400, "phone")];
        assert_eq!(on(&pair(&seats, &nodes, None), "phone").as_deref(), Some("new-key"));
    }

    #[test]
    fn a_node_is_a_server_only_when_every_key_has_its_place() {
        let of = |live: &[&str], on: &[(&str, &str)]| OwnDevices {
            live: live.iter().map(|k| (*k).to_owned()).collect(),
            ended: BTreeSet::new(),
            on: on.iter().map(|(n, k)| ((*n).to_owned(), (*k).to_owned())).collect(),
        };
        assert!(!of(&["alice", "computer-key"], &[("computer", "computer-key")]).some_key_has_no_node("alice"));
        assert!(of(&["alice", "computer-key", "phone-key"], &[("computer", "computer-key")]).some_key_has_no_node("alice"));
        // "It can still read your messages" is said of a device alone.
        let all = of(&["alice", "computer-key", "phone-key"], &[("computer", "computer-key"), ("phone", "phone-key")]);
        assert_eq!((all.is("alice", "phone"), all.is("alice", "server")), (Is::Device, Is::Server));
        let some = of(&["alice", "computer-key", "phone-key"], &[("computer", "computer-key")]);
        assert_eq!((some.is("alice", "computer"), some.is("alice", "server")), (Is::Device, Is::Unclear));
        let ended = of(&["alice", "computer-key"], &[("computer", "computer-key"), ("phone", "phone-key")]);
        assert_eq!(ended.is("alice", "phone"), Is::Unclear, "its key is off the list");
        // A key whose device was erased stays on the list; its node is the person's no more.
        let mine = ["computer".to_owned()];
        assert!(all.is_on_a_node_of("computer-key", &mine) && !all.is_on_a_node_of("phone-key", &mine) && !all.is_on_a_node_of("alice", &mine));
    }

    #[test]
    fn a_server_the_person_owns_is_told_no_key() {
        // Claimed long before the computer's key was seated, or long after a phone was added.
        let seats = [s(1, 5_000_000, "computer-key"), s(1, 9_000_000, "phone-key")];
        let nodes = [s(1, 1_000, "server"), s(1, 4_999_000, "computer"), s(1, 9_000_400, "phone"), s(1, 9_900_000, "second-server")];
        let m = pair(&seats, &nodes, None);
        assert_eq!((on(&m, "server"), on(&m, "second-server")), (None, None));
        assert_eq!((on(&m, "computer").as_deref(), on(&m, "phone").as_deref()), (Some("computer-key"), Some("phone-key")));
    }

    #[test]
    fn two_added_in_one_breath_are_told_nothing_wrong() {
        // Both keys before both nodes: only the couple that stands together could be read, and it would be wrong.
        let seats = [s(1, 100, "a-key"), s(1, 101, "b-key")];
        let nodes = [s(1, 500, "a"), s(1, 501, "b")];
        let m = pair(&seats, &nodes, None);
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn what_another_key_signed_is_not_mixed_in_and_this_device_knows_itself() {
        let seats = [s(1, 100, "tablet-key"), s(2, 110, "phone-key")];
        let nodes = [s(2, 120, "phone"), s(1, 130, "tablet")];
        let m = pair(&seats, &nodes, Some(("computer", "computer-key")));
        assert_eq!(on(&m, "tablet").as_deref(), Some("tablet-key"));
        assert_eq!(on(&m, "phone").as_deref(), Some("phone-key"));
        assert_eq!(on(&m, "computer").as_deref(), Some("computer-key"));
    }
}
