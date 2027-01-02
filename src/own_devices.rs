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
/// How long after a key's place on the list an ownership that no other key
/// explains may still be that of the key's own device, from a machine too slow for
/// [`ADDED_WITHIN_MS`].
const ADDED_LATE_MS: u64 = 60_000;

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
/// `known`: what this device knows of itself. `first_node`: where the person's
/// first key lives, as far as that is told without this; no added key does.
/// `claimed_by_itself`: whether a key can be that of a device which was claimed
/// first and then seated, and was not added by another one.
///
/// Whoever presses "remove" means the device they see, so a key is told a node
/// only where no other could be meant. (2027-01-01, in a test: an added device's
/// ownership is signed twice, the second for when it is announced. That read as two
/// devices added at once, and then every key was told the device before its own.)
pub(crate) fn pair(
    seats: &[SignedAt],
    bindings: &[SignedAt],
    known: Option<(&str, &str)>,
    first_node: Option<&str>,
    claimed_by_itself: &dyn Fn(&str) -> bool,
) -> BTreeMap<String, String> {
    let mut found: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let taken = |of: &str| first_node == Some(of) || known.is_some_and(|(n, k)| n == of || k == of);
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
        let owned_before = |node: &str, at: u64| events.iter().any(|(t, is_binding, of)| *is_binding && *of == node && *t < at);
        // Added: the key, and right after it its node. What is said of a device
        // that is known is none of an added one's.
        let others: Vec<usize> = (0..events.len()).filter(|n| !taken(events[*n].2)).collect();
        for i in 1..others.len() {
            let ((at, false, key), (then, true, node)) = (events[others[i - 1]], events[others[i]]) else { continue };
            // Two added in one breath: whose node is whose cannot be read. Another
            // row about the same key or node is none of another device; nor is one
            // about a node that was theirs already, where this one was not.
            let another = |n: &&usize| ![key, node].contains(&events[**n].2);
            let before = others[..i - 1].iter().rev().find(another).map(|n| events[*n]);
            let renewed = |n: &&usize| events[**n].1 && owned_before(events[**n].2, at) && !owned_before(node, at);
            let after = others[i + 1..].iter().filter(another).find(|n| !renewed(n)).map(|n| events[*n]);
            let crowded = before.is_some_and(|(t, is_binding, _)| !is_binding && then - t <= ADDED_WITHIN_MS)
                || after.is_some_and(|(t, is_binding, _)| is_binding && t - at <= ADDED_WITHIN_MS);
            if !crowded && !used[others[i - 1]] && then - at <= ADDED_WITHIN_MS {
                if found.get(node).is_none_or(|(before, _)| *before < then) {
                    found.insert(node.to_owned(), (then, key.to_owned()));
                }
                for (n, (t, is_binding, of)) in events.iter().enumerate() {
                    // The same answer's other rows with it.
                    used[n] |= if *is_binding { *of == node && *t >= at && t - at <= ADDED_WITHIN_MS } else { *of == key };
                }
            }
        }
        // The first one, until 0.7.13, or one added with a keyset: its node was
        // claimed, and then its key was seated. Where the first key's own node is
        // known there is none such.
        if first_node.is_some() {
            continue;
        }
        for i in 1..events.len() {
            let ((at, true, node), (then, false, key)) = (events[i - 1], events[i]) else { continue };
            if used[i - 1] || used[i] || then - at > CLAIMED_WITHIN_MS || taken(key) || taken(node) || !claimed_by_itself(key) {
                continue;
            }
            // A node that was added is not claimed, whether its key was told or not.
            let was_added = events.iter().enumerate().any(|(n, (t, is_binding, of))| {
                *is_binding && *of == node && events[..n].iter().any(|(s, b, k)| !b && *k != key && t - s <= ADDED_WITHIN_MS)
            });
            // A node that came after the key, and has none: it may be this one's.
            let may_be_anothers = events.iter().enumerate().skip(i + 1).any(|(n, (t, is_binding, of))| *is_binding && *of != node && !used[n] && t - then <= ADDED_LATE_MS);
            if !was_added && !may_be_anothers && found.get(node).is_none_or(|(_, k)| k == key) {
                found.insert(node.to_owned(), (then, key.to_owned()));
                (used[i - 1], used[i]) = (true, true);
            }
        }
    }
    let mut out: BTreeMap<String, String> = found.into_iter().map(|(n, (_, k))| (n, k)).collect();
    out.extend(known.iter().map(|(n, k)| ((*n).to_owned(), (*k).to_owned())));
    // A key lives on one device. Told two, it is told none.
    let twice: BTreeSet<String> = out.values().filter(|k| out.values().filter(|o| o == k).count() > 1).cloned().collect();
    out.retain(|n, k| !twice.contains(k) || known.is_some_and(|(kn, _)| kn == n));
    out
}

/// The keys on `person`'s list and which node each lives on, as this node's
/// store tells it.
#[derive(Clone, Debug, Default)]
pub(crate) struct OwnDevices {
    /// Every live key of the list, the person's first key among them.
    pub live: BTreeSet<String>,
    /// Keys that were on the list and are not any more.
    pub ended: BTreeSet<String>,
    /// Node to device key ([`pair`]).
    pub on: BTreeMap<String, String>,
    /// The node the person's first key lives on ([`first_on`]); `None` where that
    /// cannot be read, or where it lives on none (a key kept on a token).
    pub first_on: Option<String>,
    /// The first key lives on a device, and which one cannot be read.
    pub first_unplaced: bool,
    /// What each key's row says its device is.
    pub class: BTreeMap<String, String>,
    /// When each key was put on the list first (POSIX ms).
    pub since: BTreeMap<String, u64>,
}

impl OwnDevices {
    /// The live keys of the person's that live on `node`, the first one last: it
    /// is taken off after a second key of the same device.
    pub(crate) fn live_on(&self, person: &str, node: &str) -> Vec<String> {
        let mut out: Vec<String> = self.on.get(node).filter(|k| k.as_str() != person && self.live.contains(*k)).cloned().into_iter().collect();
        if self.first_on.as_deref() == Some(node) && self.live.contains(person) {
            out.push(person.to_owned());
        }
        out
    }

    /// The node a key lives on.
    pub(crate) fn node_of(&self, person: &str, key: &str) -> Option<String> {
        if key == person {
            return self.first_on.clone();
        }
        self.on.iter().find(|(_, k)| *k == key).map(|(n, _)| n.clone())
    }

    /// Every node a key of the person's that is off the list lived on, and that
    /// holds no live one, as far as this device can tell. That is no proof that it
    /// was taken off: a device that gave up its second key has one that is off the
    /// list, and where the first one lives may not be known here (2026-12-31: a
    /// phone took its person's computer off on that, in a test). Nothing is done on
    /// this alone; `device_removal` asks for the stated end of the ownership too.
    pub(crate) fn nodes_without_a_key(&self, person: &str) -> BTreeSet<String> {
        let held = self.on.iter().filter(|(_, k)| self.ended.contains(*k)).map(|(n, _)| n.clone());
        let first = self.first_on.clone().filter(|_| self.ended.contains(person));
        held.chain(first).filter(|n| self.live_on(person, n).is_empty()).collect()
    }

    /// Whether a live key of the list is placed on no node (the person's first one
    /// only where it lives on a device): then a node that is told no key may be the one that holds it.
    pub(crate) fn some_key_has_no_node(&self, person: &str) -> bool {
        self.first_unplaced || self.live.iter().any(|k| k != person && !self.on.values().any(|v| v == k))
    }

    /// What `node` is to `person`, as far as this store tells.
    pub(crate) fn is(&self, person: &str, node: &str) -> Is {
        if !self.live_on(person, node).is_empty() {
            return Is::Device;
        }
        match self.on.get(node) {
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

/// The node the person's first key lives on. On the device they began with, its
/// node is claimed with that key, and its mail loop then states by itself where
/// the person's invitations go: for a second key of that device until 0.7.13
/// (`on`, from [`pair`]; its row says [`crate::rooms::DEVICE_CLASS`], as no device
/// that was added does by itself), for the first key itself since (`own_rows`,
/// when that stated its row). On a device that was added the key comes first, and
/// then the claim.
///
/// A person whose first key lies on a token claims with it as well, and adds the
/// device they sit at by their own word, which names what it is
/// (`device_by_keyset`): that key lives on no device.
pub(crate) fn first_on(
    first: &[u8; 32],
    own_rows: &[u64],
    bindings: &[SignedAt],
    seats: &[SignedAt],
    on: &BTreeMap<String, String>,
    by_itself: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let earliest = |of: &str, rows: &[SignedAt]| rows.iter().filter(|r| r.kid == *first && r.of == of).map(|r| r.at_ms).min();
    let began = on.iter().filter(|(_, key)| by_itself(key)).find(|(node, key)| match (earliest(node, bindings), earliest(key, seats)) {
        (Some(claimed), Some(seated)) => claimed < seated,
        _ => false,
    });
    if let Some((node, _)) = began {
        return Some(node.clone());
    }
    first_on_by_its_own_row(first, own_rows, bindings)
}

/// [`first_on`] for a home that began with 0.7.14: the node claimed right before
/// the first key stated its own row.
fn first_on_by_its_own_row(first: &[u8; 32], own_rows: &[u64], bindings: &[SignedAt]) -> Option<String> {
    let at = *own_rows.iter().min()?;
    let before = bindings.iter().filter(|b| b.kid == *first && b.at_ms <= at && at - b.at_ms <= CLAIMED_WITHIN_MS);
    before.max_by_key(|b| b.at_ms).map(|b| b.of.clone())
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

/// The keys on a person's list, and those that were on it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Listed {
    /// Every live key, the person's first key among them.
    pub live: BTreeSet<String>,
    /// Keys a row names for the list that are not on it: taken off, or not on it
    /// yet.
    pub ended: BTreeSet<String>,
    /// What the rows say of them, one entry for each row.
    pub rows: Vec<ciris_persist::ask::seats::Device>,
}

impl Listed {
    /// Whether a row names `key` for the list.
    pub(crate) fn has(&self, key: &str) -> bool {
        self.live.contains(key) || self.ended.contains(key)
    }
}

/// The list of `person`, read now from the rows that put a key on it or took one
/// off (CC 3.3.6.4). The one place that is asked whose device a key is: the
/// tables of Persist's releases before 62 knew only devices that came with a
/// genesis bundle, and never let one of those go (CIRISPersist#1433).
///
/// # Errors
/// A read of the store.
pub(crate) async fn listed(engine: &Engine, person: &str) -> Result<Listed, String> {
    use ciris_persist::ask::seats::{devices_of, Reader};
    let dir = engine.federation_directory();
    let (person, of_ours) = (person.to_owned(), crate::rooms::own_keys());
    let read = |history| devices_of(dir.as_ref(), &person, history, Reader::of_keys(of_ours.as_ref()));
    // Asked with their history the rows alone answer, and a first key that never stated
    // a row of its own (a home from before 0.7.14) is named by none. Who is on the list
    // now is asked second: a key taken off in between reads as ended, and none that was
    // just added does.
    let rows = read(true).await.map_err(|e| format!("devices_of: {e}"))?;
    let live: BTreeSet<String> = read(false).await.map_err(|e| format!("devices_of: {e}"))?.into_iter().map(|d| d.key).collect();
    let ended = rows.iter().map(|d| d.key.clone()).filter(|k| !live.contains(k)).collect();
    Ok(Listed { live, ended, rows })
}

/// Whether `key` is a live key of `owner` (CC 3.3.6.4, CIRISServer#1171): on
/// their list now. A key that was taken off is none, their first one included;
/// where this node holds no list of theirs at all, the first key stands alone.
///
/// # Errors
/// The list could not be read. That is no "no": nothing was decided.
pub(crate) async fn owner_key(engine: &Engine, owner: &str, key: &str) -> Result<bool, String> {
    let list = listed(engine, owner).await?;
    Ok(list.live.contains(key) || (list.live.is_empty() && list.rows.is_empty() && key == owner))
}

/// Read them. `this` is this node and its own device key; the person's first key
/// where that is this device's.
///
/// # Errors
/// A read of the store.
pub(crate) async fn read(engine: &Engine, person: &str, nodes: &[String], this: Option<(&str, &str)>) -> Result<OwnDevices, String> {
    let dir = engine.federation_directory();
    let whom = person.to_owned();
    let Listed { live, ended, rows: listed } = listed(engine, person).await?;
    let class: BTreeMap<String, String> = listed.iter().filter_map(|d| Some((d.key.clone(), d.device_class.clone()?))).collect();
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
    // The first key's own row, by itself: no key is added by it.
    let first = ciris_verify_core::edition2::identity_ref_thumbprint(&whom);
    let own_rows: Vec<u64> = dir
        .edition2_statements_about(&occurrence, &whom)
        .await
        .map_err(|e| format!("{occurrence} about {whom}: {e}"))?
        .iter()
        .filter_map(|st| rows::decode_statement(st).ok())
        .filter(|r| Some(r.kid) == first && r.payload.get_text("for_key_id").is_none())
        .map(|r| r.asserted_at_ms)
        .collect();
    let mut since: BTreeMap<String, u64> = BTreeMap::new();
    for s in &seats {
        since.entry(s.of.clone()).and_modify(|at| *at = (*at).min(s.at_ms)).or_insert(s.at_ms);
    }
    // This device holds the first key: its node is known, and the key is told
    // apart from a device key.
    let (this_first, this) = match this {
        Some((n, k)) if k == whom => (Some(n.to_owned()), None),
        t => (None, t),
    };
    let first_node = this_first.clone().or_else(|| first_on_by_its_own_row(&first?, &own_rows, &bindings));
    let by_itself = |k: &str| class.get(k).is_some_and(|c| c == crate::rooms::DEVICE_CLASS);
    // A first key that states its own row lies on a device, not on a token.
    let claimed = |k: &str| own_rows.is_empty() || by_itself(k);
    let on = pair(&seats, &bindings, this, first_node.as_deref(), &claimed);
    let first_on = match (this_first, first) {
        (Some(n), _) => Some(n),
        (None, Some(kid)) => first_on(&kid, &own_rows, &bindings, &seats, &on, &by_itself),
        (None, None) => None,
    };
    let first_unplaced = first_on.is_none() && !own_rows.is_empty() && live.contains(&whom);
    Ok(OwnDevices { live, ended, on, first_on, first_unplaced, class, since })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The questions of Persist's releases before 62 that its own store does not
    /// answer, or answers without looking: no code here asks one (a comment may
    /// name it).
    #[test]
    fn no_code_asks_the_tables_of_before() {
        const GONE: &[&str] = &[
            "list_identity_occurrences_active",
            "list_identity_occurrences_for",
            "list_identity_occurrences_by_occurrence_key",
            "list_signed_identity_occurrences_for",
            "active_identities_for_occurrence",
            "list_live_consent_grants_by",
            "list_attestations_citing_by_dimension",
        ];
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).expect("src").flatten() {
                let p = e.path();
                if p.is_dir() {
                    files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let mut all = Vec::new();
        files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
        assert!(all.len() > 50, "the sources were not found");
        let mut found = Vec::new();
        for p in &all {
            for (n, line) in std::fs::read_to_string(p).expect("a source").lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if GONE.iter().any(|g| code.contains(&format!(".{g}(")) || code.trim_start().starts_with(&format!("{g}("))) {
                    found.push(format!("{}:{}", p.display(), n + 1));
                }
            }
        }
        assert!(found.is_empty(), "ask `own_devices::listed`, `seats::person_of_key` or `ask::consent` instead: {found:?}");
    }

    fn s(kid: u8, at_ms: u64, of: &str) -> SignedAt {
        SignedAt { kid: [kid; 32], at_ms, of: of.to_owned() }
    }
    fn paired(seats: &[SignedAt], bindings: &[SignedAt], known: Option<(&str, &str)>, first_node: Option<&str>) -> BTreeMap<String, String> {
        pair(seats, bindings, known, first_node, &|_| true)
    }
    fn on(m: &BTreeMap<String, String>, n: &str) -> Option<String> {
        m.get(n).cloned()
    }

    /// The times of a run of 2026-12-28: a computer claimed, a tablet and a phone added.
    #[test]
    fn each_added_node_is_told_its_key_and_so_is_the_first() {
        let seats = [s(1, 1_002_900, "computer-key"), s(1, 1_050_391, "tablet-key"), s(1, 1_058_000, "phone-key")];
        let nodes = [s(1, 1_000_000, "computer"), s(1, 1_050_821, "tablet"), s(1, 1_058_444, "phone")];
        let m = paired(&seats, &nodes, None, None);
        assert_eq!(on(&m, "computer").as_deref(), Some("computer-key"));
        assert_eq!(on(&m, "tablet").as_deref(), Some("tablet-key"));
        assert_eq!(on(&m, "phone").as_deref(), Some("phone-key"));
    }

    /// Every row of that run, renewals included.
    #[test]
    fn renewals_in_between_change_nothing() {
        let seats = [s(1, 401, "computer-key"), s(1, 17_247, "computer-key"), s(1, 33_092, "tablet-key"), s(1, 40_701, "phone-key")];
        let nodes = [s(1, 0, "computer"), s(1, 16_907, "computer"), s(1, 33_522, "tablet"), s(1, 41_145, "phone")];
        let m = paired(&seats, &nodes, None, None);
        assert_eq!(on(&m, "computer").as_deref(), Some("computer-key"));
        assert_eq!(on(&m, "tablet").as_deref(), Some("tablet-key"));
        assert_eq!(on(&m, "phone").as_deref(), Some("phone-key"));
    }

    #[test]
    fn a_device_added_again_is_told_its_new_key() {
        let seats = [s(1, 1_000_000, "old-key"), s(1, 9_000_000, "new-key")];
        let nodes = [s(1, 1_000_400, "phone"), s(1, 9_000_400, "phone")];
        assert_eq!(on(&paired(&seats, &nodes, None, None), "phone").as_deref(), Some("new-key"));
    }

    #[test]
    fn a_node_is_a_server_only_when_every_key_has_its_place() {
        let of = |live: &[&str], on: &[(&str, &str)]| OwnDevices {
            live: live.iter().map(|k| (*k).to_owned()).collect(),
            ended: BTreeSet::new(),
            on: on.iter().map(|(n, k)| ((*n).to_owned(), (*k).to_owned())).collect(),
            ..OwnDevices::default()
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

    /// The rows of a run of 2027-01-01: a laptop, then a phone and a tablet, each
    /// announced, so the second ownership signed for it is in force.
    #[test]
    fn a_device_that_is_announced_keeps_its_own_key() {
        let seats = [s(1, 585_875, "phone-key"), s(1, 593_401, "tablet-key")];
        let nodes = [s(1, 578_500, "laptop"), s(1, 586_300, "phone"), s(1, 586_301, "phone"), s(1, 593_800, "tablet"), s(1, 593_801, "tablet")];
        for first in [Some("laptop"), None] {
            let m = paired(&seats, &nodes, None, first);
            assert_eq!((on(&m, "phone").as_deref(), on(&m, "tablet").as_deref(), on(&m, "laptop")), (Some("phone-key"), Some("tablet-key"), None), "{first:?}");
        }
        // The laptop is announced right after, or in the middle of it.
        for at in [594_500, 593_600] {
            let mut nodes = nodes.to_vec();
            nodes.push(s(1, at, "laptop"));
            let m = paired(&seats, &nodes, None, Some("laptop"));
            assert_eq!((on(&m, "phone").as_deref(), on(&m, "tablet").as_deref()), (Some("phone-key"), Some("tablet-key")), "{at}");
        }
        // And the phone, where nobody can say whose the first key's node is.
        let mut again = nodes.to_vec();
        again.push(s(1, 594_500, "phone"));
        assert_eq!(on(&paired(&seats, &again, None, None), "tablet").as_deref(), Some("tablet-key"));
        // Announced again from the laptop, later, and a server added in between.
        let (mut seats, mut nodes) = (seats.to_vec(), nodes.to_vec());
        nodes.extend([s(1, 700_000, "phone"), s(1, 790_400, "server")]);
        seats.push(s(1, 790_000, "server-key"));
        let m = paired(&seats, &nodes, None, Some("laptop"));
        assert_eq!((on(&m, "phone").as_deref(), on(&m, "server").as_deref()), (Some("phone-key"), Some("server-key")));
    }

    /// Nobody is told a key that may be another device's.
    #[test]
    fn a_key_whose_node_cannot_be_read_is_told_none() {
        // The tablet's ownership could not be signed, or has not arrived here.
        let seats = [s(1, 100_000, "phone-key"), s(1, 200_000, "tablet-key")];
        let nodes = [s(1, 0, "laptop"), s(1, 100_400, "phone"), s(1, 100_401, "phone")];
        let m = paired(&seats, &nodes, None, Some("laptop"));
        assert_eq!((on(&m, "phone").as_deref(), on(&m, "laptop"), m.len()), (Some("phone-key"), None, 1));
        // Nor is it the key of a server claimed shortly before.
        let server = [s(1, 0, "laptop"), s(1, 50_000, "server")];
        assert!(paired(&seats[..1], &server, None, Some("laptop")).is_empty());
        assert!(pair(&seats[..1], &server, None, None, &|_| false).is_empty());
        // It was signed too late to be read as its.
        let late = [s(1, 0, "laptop"), s(1, 125_000, "phone"), s(1, 125_001, "phone")];
        assert!(paired(&seats[..1], &late, None, None).is_empty());
        // Two in one breath, each announced.
        let both = [s(1, 100, "a-key"), s(1, 101, "b-key")];
        let nodes = [s(1, 0, "laptop"), s(1, 500, "a"), s(1, 501, "a"), s(1, 502, "b"), s(1, 503, "b")];
        assert!(paired(&both, &nodes, None, None).is_empty());
    }

    #[test]
    fn a_server_the_person_owns_is_told_no_key() {
        // Claimed long before the computer's key was seated, or long after a phone was added.
        let seats = [s(1, 5_000_000, "computer-key"), s(1, 9_000_000, "phone-key")];
        let nodes = [s(1, 1_000, "server"), s(1, 4_999_000, "computer"), s(1, 9_000_400, "phone"), s(1, 9_900_000, "second-server")];
        let m = paired(&seats, &nodes, None, None);
        assert_eq!((on(&m, "server"), on(&m, "second-server")), (None, None));
        assert_eq!((on(&m, "computer").as_deref(), on(&m, "phone").as_deref()), (Some("computer-key"), Some("phone-key")));
    }

    #[test]
    fn two_added_in_one_breath_are_told_nothing_wrong() {
        // Both keys before both nodes: only the couple that stands together could be read, and it would be wrong.
        let seats = [s(1, 100, "a-key"), s(1, 101, "b-key")];
        let nodes = [s(1, 500, "a"), s(1, 501, "b")];
        let m = paired(&seats, &nodes, None, None);
        assert!(m.is_empty(), "{m:?}");
    }

    #[test]
    fn the_first_key_lives_where_a_row_followed_the_claim_by_itself() {
        let claims = [s(1, 1_000, "computer"), s(1, 9_000_000, "server")];
        let none = BTreeMap::new();
        let all = |_: &str| true;
        let of = |own: &[u64], claims: &[SignedAt], seats: &[SignedAt], on: &BTreeMap<String, String>, itself: &dyn Fn(&str) -> bool| first_on(&[1; 32], own, claims, seats, on, itself);
        // Since 0.7.14: the first key states its own row.
        assert_eq!(of(&[4_000, 20_000_000], &claims, &[], &none, &all).as_deref(), Some("computer"));
        // Until 0.7.13: a second key was seated, and the node announced right after,
        // which reads like a device that was added.
        let seats = [s(1, 4_000, "second"), s(1, 50_000, "phone-key")];
        let announced = [s(1, 1_000, "computer"), s(1, 5_000, "computer"), s(1, 51_000, "phone")];
        let on = paired(&seats, &announced, None, None);
        assert_eq!((on.get("computer").map(String::as_str), on.get("phone").map(String::as_str)), (Some("second"), Some("phone-key")));
        assert_eq!(of(&[], &announced, &seats, &on, &all).as_deref(), Some("computer"), "the phone was added: its key came first");
        // A key on a token: claimed with, and the laptop added by the person's word.
        let laptop = [s(1, 1_000, "laptop")];
        let seats = [s(1, 60_000, "laptop-key")];
        let on = paired(&seats, &laptop, None, None);
        assert_eq!(on.get("laptop").map(String::as_str), Some("laptop-key"));
        assert_eq!(of(&[], &laptop, &seats, &on, &|_| false), None, "the keyset would go with the laptop");
        // Another key's claim is not the first key's, and one long ago says nothing.
        assert_eq!(of(&[4_000], &[s(2, 1_000, "computer")], &[], &none, &all), None);
        assert_eq!(of(&[800_000], &claims[..1], &[], &none, &all), None);
    }

    #[test]
    fn a_device_taken_off_is_told_from_one_added_again() {
        let of = |live: &[&str], ended: &[&str], on: &[(&str, &str)], first: Option<&str>| OwnDevices {
            live: live.iter().map(|k| (*k).to_owned()).collect(),
            ended: ended.iter().map(|k| (*k).to_owned()).collect(),
            on: on.iter().map(|(n, k)| ((*n).to_owned(), (*k).to_owned())).collect(),
            first_on: first.map(str::to_owned),
            ..OwnDevices::default()
        };
        let names = |d: &OwnDevices| d.nodes_without_a_key("alice").into_iter().collect::<Vec<_>>();
        let phone = [("computer", "second"), ("phone", "phone-key")];
        // The computer gave up its second key and is no device taken off.
        let d = of(&["alice", "phone-key"], &["second"], &phone, Some("computer"));
        assert!(names(&d).is_empty());
        assert_eq!(d.live_on("alice", "computer"), ["alice"]);
        assert_eq!(names(&of(&["alice"], &["second", "phone-key"], &phone, Some("computer"))), ["phone"]);
        // Where nobody knows that the first key lives there, it looks like one: that
        // is why its stated end is asked for.
        assert_eq!(names(&of(&["alice", "phone-key"], &["second"], &phone, None)), ["computer"]);
        // The computer was lost: both of its keys go, the second one first.
        assert_eq!(of(&["alice", "second", "phone-key"], &[], &phone, Some("computer")).live_on("alice", "computer"), ["second", "alice"]);
        assert_eq!(names(&of(&["phone-key"], &["alice", "second"], &phone, Some("computer"))), ["computer"]);
        // The phone was added again with a new key.
        assert!(names(&of(&["alice", "new"], &["phone-key"], &[("phone", "new")], Some("computer"))).is_empty());
    }

    #[test]
    fn what_another_key_signed_is_not_mixed_in_and_this_device_knows_itself() {
        let seats = [s(1, 100, "tablet-key"), s(2, 110, "phone-key")];
        let nodes = [s(2, 120, "phone"), s(1, 130, "tablet")];
        let m = paired(&seats, &nodes, Some(("computer", "computer-key")), None);
        assert_eq!(on(&m, "tablet").as_deref(), Some("tablet-key"));
        assert_eq!(on(&m, "phone").as_deref(), Some("phone-key"));
        assert_eq!(on(&m, "computer").as_deref(), Some("computer-key"));
    }
}
