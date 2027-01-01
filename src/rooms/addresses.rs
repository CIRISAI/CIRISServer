//! **Where the other devices are** (0.7.11).
//!
//! WHAT WAS WRONG. A device that is not listed for everybody is reached by the
//! address in a code, and a code names the one device it was made on. Two people
//! became contacts over their first devices; a second device of either was told
//! to the other person by name (its owner binding is addressed to each contact)
//! and never by address, and learned no address of the contact's either. So all
//! that went between them went through the first device. With that one switched
//! off, or erased, the second device and the contact heard nothing of each other
//! any more (found on 2026-12-28 with a phone and a tablet; a device added since
//! 0.7.10 is listed only if its person says so, so this is nearly everybody's
//! second device).
//!
//! WHAT IS DONE. Over the links that stand, once a minute and at once after
//! something new came in, a node tells ([`RoomsHost::tell_addresses`]):
//!
//! * another device of its person: its own address, those of the person's other
//!   devices, and those of the contacts' devices, as far as it knows them;
//! * a contact's device: its own address, and those of the person's other devices
//!   that are named to this contact already, by a binding addressed to them.
//!
//! WHO LEARNS WHAT. A contact is told the address of no device they do not know
//! to be the person's, and nobody else is told anything. A relay sees a sealed
//! request between two nodes that are linked anyway. What is taken in is taken
//! from the person's own devices and from their contacts only, and an address
//! only of a device that this store reads as that very person's
//! ([`RoomsHost::take_addresses`]). A wrong address costs a dial: the link
//! proves the node's key, whatever led there.
//!
//! An address is a contact code naming one device, so the redial loop, the
//! contact's record and edge need nothing new. A node before 0.7.11 answers
//! `no_handler` and is left alone.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ciris_edge::mesh::frame::Status;
use ciris_persist::federation::edition2::contact::{list_dial_hints, ContactKind, DialHint, DialHints};
use ciris_verify_core::edition2::fedcode::{hint_parts, EmbeddedNode, FedCodeE2, Hint, Kind};
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint};

use super::{now_ms, RoomsHost, Voices};
use crate::auth::ownership::node_owner;

/// The request by which a node tells another one addresses.
pub(crate) const ADDRESSES_KIND: u32 = 0x0000_0A04;
/// How long one waits for its answer.
const TELL_WAIT: Duration = Duration::from_secs(10);
/// The most addresses in one request, told and taken.
const AT_ONCE: usize = 32;
/// The answer of a node that does not read yet whose a named device is: its
/// binding is on the way. It is told again with the next round.
const NOT_YET: &str = "not_yet";

/// What was told to whom since this node started: `(to, about)` and the code.
pub(crate) type Told = BTreeMap<(String, String), String>;

/// One device's address.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Address {
    person: String,
    node: String,
    code: String,
    /// As the store keeps it.
    record: DialHints,
}

/// `code` where it names one device of a person.
fn address_of(code: &str, at_ms: i64) -> Option<Address> {
    let c = FedCodeE2::decode(code).ok()?;
    let ([one], Kind::User) = (c.nodes.as_slice(), c.kind) else { return None };
    let mut hints = Vec::with_capacity(one.endpoint.hints.len());
    for h in &one.endpoint.hints {
        let (tag, body) = match h {
            Hint::Unknown { tag, body } => (*tag, body.clone()),
            known => hint_parts(known).ok()?,
        };
        hints.push(DialHint { tag, body });
    }
    let (person, node) = (identity_ref(&c.kid), identity_ref(&one.kid));
    let record = DialHints {
        node: node.clone(),
        transport_identity: one.endpoint.transport_identity.to_vec(),
        hints,
        identity: Some(person.clone()),
        kind: Some(ContactKind::User),
        recorded_at_ms: at_ms,
    };
    Some(Address { person, node, code: code.to_owned(), record })
}

/// Of a kept code, the part that names `node` alone (a person may have made one
/// that names several).
fn naming_only(code: &str, node: &str) -> Option<String> {
    let c = FedCodeE2::decode(code).ok()?;
    let kid = identity_ref_thumbprint(node)?;
    let one = c.nodes.into_iter().find(|n| n.kid == kid)?;
    FedCodeE2::user(c.kid, vec![one]).encode().ok()
}

/// The same place, whatever the code's letters.
fn same_place(a: &str, b: &str) -> bool {
    matches!((address_of(a, 0), address_of(b, 0)), (Some(a), Some(b)) if a.record == b.record)
}

/// Whose word may bring whose address: the person's own devices bring those of
/// the person's and of their contacts, a contact's device those of that contact.
fn may_bring(me: &str, sender: &str, about: &str, about_is_contact: bool) -> bool {
    if sender == me {
        about == me || about_is_contact
    } else {
        about == sender
    }
}

impl Voices {
    /// Another device of the person's own: its address, kept apart from the
    /// contacts' (it is no contact, and it is reached by the rows held).
    async fn own_device_code(&self, node: &str) -> Option<String> {
        self.kv.get(format!("owncode/{node}").as_bytes()).await.ok().flatten().and_then(|v| String::from_utf8(v).ok())
    }

    async fn put_own_device_code(&self, node: &str, code: &str) -> Result<(), String> {
        self.kv.put(format!("owncode/{node}").as_bytes(), code.as_bytes()).await.map_err(|e| e.to_string())
    }
}

impl RoomsHost {
    /// Tell the linked devices of this person and of their contacts what they
    /// lack ([`self`]). Answers how many addresses were taken.
    pub(crate) async fn tell_addresses(&self) -> usize {
        let Some(mesh) = self.mesh() else { return 0 };
        let me = mesh.key_id().to_owned();
        let mut linked = self.linked_nodes();
        linked.remove(&me);
        if linked.is_empty() {
            return 0;
        }
        let Ok(Some(person)) = node_owner(&self.engine, &me).await else { return 0 };
        let (Ok(voices), Some(person_kid), Some(my_kid)) = (self.voices().await, identity_ref_thumbprint(&person), identity_ref_thumbprint(&me)) else {
            return 0;
        };
        let dir = self.engine.federation_directory();
        // The person's own word on who is a contact, and which of their devices
        // is named to whom.
        let Ok(contacts) = crate::shared_read::contacts_of(dir.as_ref(), &person).await else { return 0 };
        let mut to: Vec<(String, String)> = Vec::new();
        for node in linked {
            if let Ok(Some(whose)) = node_owner(&self.engine, &node).await {
                if whose == person || contacts.iter().any(|c| c.contact == whose) {
                    to.push((node, whose));
                }
            }
        }
        if to.is_empty() {
            return 0;
        }
        // The person's devices: this one, and those that told this one.
        let mut own: Vec<(String, String)> = Vec::new();
        if mesh.takes_a_code() {
            if let Ok(code) = FedCodeE2::user(person_kid, vec![EmbeddedNode { kid: my_kid, endpoint: mesh.endpoint() }]).encode() {
                own.push((me.clone(), code));
            }
        }
        for node in crate::auth::ownership::nodes_owned_by(dir.as_ref(), &person).await.unwrap_or_default() {
            if node != me {
                if let Some(code) = voices.own_device_code(&node).await {
                    own.push((node, code));
                }
            }
        }
        // The contacts' devices, for the person's own ones.
        let mut theirs: Vec<(String, String)> = Vec::new();
        if to.iter().any(|(_, whose)| *whose == person) {
            for h in list_dial_hints(dir.as_ref()).await.unwrap_or_default() {
                let Some(who) = h.identity.as_deref().filter(|w| *w != person) else { continue };
                if !contacts.iter().any(|c| c.contact == who) || self.contact_removed(&person, who).await.unwrap_or(true) {
                    continue;
                }
                if let Some(code) = voices.contact_code(&h.node).await.ok().flatten().and_then(|c| naming_only(&c, &h.node)) {
                    theirs.push((h.node, code));
                }
            }
        }
        let mut taken = 0;
        for (node, whose) in to {
            if whose != person && self.contact_removed(&person, &whose).await.unwrap_or(true) {
                continue;
            }
            let mut tell: Vec<(String, String)> = own
                .iter()
                .filter(|(n, _)| whose == person || contacts.iter().any(|c| c.contact == whose && c.node == *n))
                .chain(theirs.iter().filter(|_| whose == person))
                .filter(|(n, _)| *n != node)
                .cloned()
                .collect();
            {
                let told = self.addresses_told.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                tell.retain(|(n, code)| told.get(&(node.clone(), n.clone())) != Some(code));
            }
            for part in tell.chunks(AT_ONCE) {
                let codes: Vec<&str> = part.iter().map(|(_, c)| c.as_str()).collect();
                let Ok(body) = serde_json::to_vec(&serde_json::json!({ "codes": codes })) else { break };
                match mesh.request_of_node(&node, ADDRESSES_KIND, body, TELL_WAIT).await {
                    Ok(Status::Ok) => {
                        taken += part.len();
                        tracing::info!(%node, own_device = whose == person, addresses = part.len(), "devices: a linked device was told where the others are");
                    }
                    // The next round tells it again.
                    Ok(Status::Busy) | Err(_) => break,
                    Ok(Status::Refused(why)) if why == NOT_YET => break,
                    Ok(Status::Refused(why)) => tracing::debug!(%node, %why, "devices: a linked device takes no addresses"),
                }
                let mut told = self.addresses_told.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                told.extend(part.iter().map(|(n, c)| ((node.clone(), n.clone()), c.clone())));
            }
        }
        taken
    }

    /// Take in what the node `sender` told ([`ADDRESSES_KIND`]). Whoever is
    /// neither the person's nor a contact's gets the same answer as one whose
    /// word was taken, so that nobody learns whether they were added.
    pub(crate) async fn take_addresses(&self, me: &str, sender: &str, body: &[u8]) -> Status {
        #[derive(serde::Deserialize)]
        struct Codes {
            codes: Vec<String>,
        }
        let Ok(said) = serde_json::from_slice::<Codes>(body) else { return Status::Refused("malformed".to_owned()) };
        let Ok(Some(person)) = node_owner(&self.engine, me).await else { return Status::Ok };
        let Ok(Some(whose)) = node_owner(&self.engine, sender).await else { return Status::Ok };
        if whose != person && self.is_contact(&person, &whose).await != Some(true) {
            return Status::Ok;
        }
        let Ok(voices) = self.voices().await else { return Status::Busy };
        let dir = self.engine.federation_directory();
        let (mut waits, mut new_own, mut new) = (false, false, Vec::new());
        for a in said.codes.iter().take(AT_ONCE).filter_map(|c| address_of(c, i64::try_from(now_ms()).unwrap_or(0))) {
            if a.node == me {
                continue;
            }
            let contact = a.person != person && self.is_contact(&person, &a.person).await == Some(true);
            if !may_bring(&person, &whose, &a.person, contact) {
                continue;
            }
            match node_owner(&self.engine, &a.node).await {
                Ok(Some(o)) if o == a.person => {}
                Ok(Some(_)) => continue,
                // Whose it is does not read here yet: the binding is on its way.
                Ok(None) | Err(_) => {
                    waits = true;
                    continue;
                }
            }
            if a.person == person {
                if voices.own_device_code(&a.node).await.as_deref() != Some(a.code.as_str()) && voices.put_own_device_code(&a.node, &a.code).await.is_ok() {
                    new_own = true;
                }
                continue;
            }
            if let Some(held) = voices.contact_code(&a.node).await.ok().flatten() {
                // The device itself knows best; another's word may be old and
                // does not replace an address that works.
                let works = sender != a.node && self.mesh().is_some_and(|m| m.knows_peer(&a.node));
                if works || naming_only(&held, &a.node).is_some_and(|h| same_place(&h, &a.code)) {
                    continue;
                }
            }
            let known = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await;
            if known.is_ok_and(|l| !l.iter().any(|h| h.identity.as_deref() == Some(a.person.as_str()))) {
                self.note_came_by_address(&person, &a.person).await;
            }
            if let Err(e) = dir.put_dial_hints(&a.record).await {
                tracing::info!(node = %a.node, error = %e, "devices: the address of a contact's device was not kept");
                continue;
            }
            if self.remember_contact_code(std::slice::from_ref(&a.node), &a.code).await.is_ok() {
                tracing::info!(node = %a.node, by_own_device = whose == person, "devices: a contact's other device can be reached from here now");
                new.push(a.node);
            }
        }
        if new_own || !new.is_empty() {
            let host = self.clone();
            crate::workload::spawn_carried(async move {
                for node in &new {
                    let _ = host.dial_contact(node, crate::room_mail::CONTACT_REDIAL_WAIT).await;
                }
                host.tell_addresses_once().await;
            });
        }
        if waits { Status::Refused(NOT_YET.to_owned()) } else { Status::Ok }
    }

    /// [`Self::tell_addresses`], one at a time; whoever comes while it runs is
    /// served by the next round.
    pub(crate) async fn tell_addresses_once(&self) {
        if self.addresses_telling.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.tell_addresses().await;
        self.addresses_telling.store(false, Ordering::SeqCst);
    }
}

/// Edge's handler of [`ADDRESSES_KIND`].
pub(crate) struct AddressesHandler {
    pub(crate) rooms: RoomsHost,
    pub(crate) me: String,
}

#[async_trait::async_trait]
impl ciris_edge::mesh::node::RequestHandler for AddressesHandler {
    async fn handle(&self, req: ciris_edge::mesh::node::IncomingRequest) -> (Status, Vec<u8>) {
        (self.rooms.take_addresses(&self.me, &req.sender_key_id, &req.payload).await, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_verify_core::edition2::fedcode::Endpoint;

    fn node(kid: u8, transport: u8, port: Option<u16>) -> EmbeddedNode {
        let hints = port.map(|port| Hint::Tcp { host: "192.0.2.7".to_owned(), port }).into_iter().collect();
        EmbeddedNode { kid: [kid; 32], endpoint: Endpoint { transport_identity: [transport; 64], hints } }
    }

    fn code(person: u8, nodes: Vec<EmbeddedNode>) -> String {
        FedCodeE2::user([person; 32], nodes).encode().expect("a code")
    }

    #[test]
    fn an_address_is_a_code_that_names_one_device_of_a_person() {
        let a = address_of(&code(1, vec![node(2, 3, Some(4242))]), 5).expect("one device");
        assert_eq!((a.person.as_str(), a.node.as_str()), (identity_ref(&[1; 32]).as_str(), identity_ref(&[2; 32]).as_str()));
        assert_eq!((a.record.transport_identity.as_slice(), a.record.hints.len(), a.record.recorded_at_ms), (&[3u8; 64][..], 1, 5));
        assert_eq!(a.record.identity.as_deref(), Some(a.person.as_str()));
        assert_eq!(address_of(&code(1, vec![]), 0), None, "none");
        assert_eq!(address_of(&code(1, vec![node(2, 3, None), node(4, 5, None)]), 0), None, "two");
        assert_eq!(address_of("no code", 0), None);
    }

    #[test]
    fn of_a_code_with_two_devices_each_is_told_alone() {
        let both = code(1, vec![node(2, 3, None), node(4, 5, Some(1))]);
        let one = naming_only(&both, &identity_ref(&[4; 32])).expect("it is in it");
        assert!(same_place(&one, &code(1, vec![node(4, 5, Some(1))])));
        assert!(!same_place(&one, &code(1, vec![node(4, 5, Some(2))])), "it moved");
        assert!(!same_place(&one, &code(9, vec![node(4, 5, Some(1))])), "somebody else's");
        assert_eq!(naming_only(&both, &identity_ref(&[9; 32])), None);
    }

    #[test]
    fn nobody_brings_the_address_of_somebody_else() {
        // An own device: the person's own and their contacts'.
        assert!(may_bring("ada", "ada", "ada", false));
        assert!(may_bring("ada", "ada", "ben", true));
        assert!(!may_bring("ada", "ada", "mallory", false));
        // A contact's device: that contact's alone.
        assert!(may_bring("ada", "ben", "ben", true));
        assert!(!may_bring("ada", "ben", "cleo", true), "another contact's");
        assert!(!may_bring("ada", "ben", "ada", false), "one's own");
    }
}
