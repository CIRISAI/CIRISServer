//! 0.7.8: how a contact first came to this device (`source` on each contact
//! of `GET /v1/contacts`, feature word `contacts:source`).
//!
//! WHY (the field, 2026-12-23). A person's second device listed its
//! contacts with no names, and the list said nothing else about them: not
//! that one was added by a code last week and another came over from the
//! person's phone that morning. The person tapped around to find somebody
//! and invited a wrong person. The list now says where each contact came
//! from, so an app can show it beside the name, or in place of one.
//!
//! The record is made once, when the contact is first recorded on this
//! device, and kept in the sealed store beside the contact's other marks
//! (`contact_accepted/…`, `contact_removed/…`). A later way never replaces
//! it: a contact added by a code that also arrives from the person's other
//! device stays "code". It goes when the contact is removed or ended here,
//! so a contact added again is a new contact with its own way.
//!
//! A contact recorded before 0.7.8 has no record, and none is made up for
//! it: the list leaves `source` out.

use anyhow::{anyhow, Result};

use super::{now_ms, store, Refusal, RoomsHost, Voices};
use std::collections::BTreeSet;

/// The way a contact first came to this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactHow {
    /// This person said yes to the contact's request.
    ContactRequest,
    /// Read from this person's own rows: they added the contact on another
    /// of their devices.
    OtherDevice,
    /// Added on this device by a contact code.
    Code,
    /// Added on this device from the members of a group of this person.
    Group,
    /// Added on this device by their ID alone.
    Id,
}

impl ContactHow {
    /// The word `GET /v1/contacts` states.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ContactRequest => "contact_request",
            Self::OtherDevice => "other_device",
            Self::Code => "code",
            Self::Group => "group",
            Self::Id => "id",
        }
    }

    /// The way of an add made on this device (`POST /v1/contacts`).
    ///
    /// * `by_code`: what was handed in is a contact code, not an ID.
    /// * `they_asked`: the person had asked first (their owner binding
    ///   addressed to this owner is held), so an add by their ID is this
    ///   owner's yes to it.
    /// * `from_group`: the app says the person was picked from the members
    ///   of a group, and that group is one of this owner's here.
    #[must_use]
    pub fn of_add(by_code: bool, they_asked: bool, from_group: bool) -> Self {
        if by_code {
            Self::Code
        } else if they_asked {
            Self::ContactRequest
        } else if from_group {
            Self::Group
        } else {
            Self::Id
        }
    }
}

/// How and when a contact first came to this device.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContactSource {
    /// The way.
    pub how: ContactHow,
    /// When it was first recorded on this device, POSIX ms.
    pub at_ms: u64,
    /// The name of the person's other device it came from
    /// ([`ContactHow::OtherDevice`]), where this node knew that name then.
    #[serde(default)]
    pub device: Option<String>,
}

impl ContactSource {
    /// As `GET /v1/contacts` states it: `{"how", "at", "device"}`, `at` in
    /// RFC 3339 and `device` a name or `null`.
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        let at = i64::try_from(self.at_ms)
            .ok()
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        serde_json::json!({ "how": self.how.word(), "at": at, "device": self.device })
    }
}

/// What to write for a contact whose way is `new`, given what is `kept` for
/// it. `None`: something is kept already, and it stands. Whatever is kept
/// stands, readable or not: a way that came later is never written as the
/// first.
fn to_keep(kept: Option<&[u8]>, new: &ContactSource) -> Option<Vec<u8>> {
    match kept {
        Some(_) => None,
        None => serde_json::to_vec(new).ok(),
    }
}

/// What is kept, read: `None` for nothing, and for bytes that do not read.
fn read(kept: Option<&[u8]>) -> Option<ContactSource> {
    serde_json::from_slice(kept?).ok()
}

/// One first record at a time: of two that come at once (an add, and the
/// list adopting the same contact from the person's rows) the first stands.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Voices {
    async fn contact_source(&self, person: &str, contact: &str) -> Result<Option<Vec<u8>>> {
        self.kv
            .get(format!("contact_source/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn put_contact_source(&self, person: &str, contact: &str, source: &[u8]) -> Result<()> {
        self.kv
            .put(format!("contact_source/{person}/{contact}").as_bytes(), source)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// The contacts of whom an address came here before the contact itself
    /// ([`RoomsHost::came_by_address`]).
    async fn by_address(&self, person: &str) -> Result<BTreeSet<String>> {
        let k = format!("by_address/{person}/");
        let kept = self.kv.list(k.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(kept.iter().filter_map(|(id, _)| Some(String::from_utf8_lossy(id).strip_prefix(&k)?.to_owned())).collect())
    }

    async fn set_by_address(&self, person: &str, contact: &str, is: bool) -> Result<()> {
        let k = format!("by_address/{person}/{contact}");
        if is { self.kv.put(k.as_bytes(), b"1").await } else { self.kv.delete(k.as_bytes()).await }.map_err(|e| anyhow!("{e}"))
    }

    /// Forget how `contact` came: it was removed or ended here.
    pub(super) async fn drop_contact_source(&self, person: &str, contact: &str) -> Result<()> {
        self.kv
            .delete(format!("contact_source/{person}/{contact}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

impl RoomsHost {
    /// **`contact` is recorded on this device for the first time, now, and
    /// this is how it came.** Written once: where a record is kept already
    /// nothing is written (`false`). `device` is the name of the person's
    /// other device it came from, where that is the way and the name is
    /// known.
    ///
    /// The caller says "first": it calls this only for a contact that was
    /// not held here before.
    ///
    /// # Errors
    /// The sealed store.
    pub async fn note_contact_source(
        &self,
        person: &str,
        contact: &str,
        how: ContactHow,
        device: Option<String>,
    ) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let _one = ONE.lock().await;
        let kept = voices.contact_source(person, contact).await.map_err(store)?;
        let new = ContactSource { how, at_ms: now_ms(), device };
        let Some(bytes) = to_keep(kept.as_deref(), &new) else {
            return Ok(false);
        };
        voices.put_contact_source(person, contact, &bytes).await.map_err(store)?;
        // The contacts list shows it, and it is no statement of the store.
        crate::shared_read::changed();
        Ok(true)
    }

    /// Another device told where one of `contact`'s is, and this device holds
    /// nothing of the contact yet. An address reads like a contact that was taken
    /// over here long ago, so it is noted that this one was not
    /// (`contacts_chat::adopt_contacts_of_owner` asks).
    #[doc(hidden)] // public for its test
    pub async fn note_came_by_address(&self, person: &str, contact: &str) {
        if let Ok(v) = self.voices().await {
            if let Err(e) = v.set_by_address(person, contact, true).await {
                tracing::info!(contact, error = %e, "contacts: that an address came before its contact is not kept");
            }
        }
    }

    /// The contacts of whom only an address came so far, and who are still to be
    /// taken over.
    pub(crate) async fn came_by_address(&self, person: &str) -> BTreeSet<String> {
        match self.voices().await {
            Ok(v) => v.by_address(person).await.unwrap_or_default(),
            Err(_) => BTreeSet::new(),
        }
    }

    /// The contact is taken over.
    pub(crate) async fn contact_taken_over(&self, person: &str, contact: &str) {
        if let Ok(v) = self.voices().await {
            let _ = v.set_by_address(person, contact, false).await;
        }
    }

    /// Whether `group` is a group of `person` on this device: a room that
    /// reads here, in which they are seated, and that is no chat of two.
    /// What an add "from a group" is checked against.
    pub async fn is_group_of(&self, person: &str, group: &str) -> bool {
        let Ok(Some(room)) = self.view(group).await else { return false };
        if self.pair_of_room(group).await.is_some() {
            return false;
        }
        matches!(self.speaker(&room, person).await, Ok(Some(key)) if room.roster.contains(&key))
    }

    /// How `contact` first came to this device. `None`: no record is kept (a
    /// contact recorded before 0.7.8), or the store did not answer. Never a
    /// guess.
    pub async fn contact_source(&self, person: &str, contact: &str) -> Option<ContactSource> {
        let kept = self.voices().await.ok()?.contact_source(person, contact).await.ok()?;
        read(kept.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(how: ContactHow, device: Option<&str>) -> ContactSource {
        ContactSource { how, at_ms: 1_798_000_000_123, device: device.map(str::to_owned) }
    }

    /// What `GET /v1/contacts` states: the three members, each time. The
    /// device is a name or `null`, never left out, and the time is RFC 3339.
    #[test]
    fn the_source_of_a_contact_as_the_list_states_it() {
        let by_code = source(ContactHow::Code, None).json();
        assert_eq!(by_code, serde_json::json!({ "how": "code", "at": "2026-12-23T04:26:40.123Z", "device": null }));
        assert_eq!(by_code.as_object().map(serde_json::Map::len), Some(3));
        let at = by_code["at"].as_str().expect("a time");
        assert_eq!(
            chrono::DateTime::parse_from_rfc3339(at).expect("RFC 3339").timestamp_millis(),
            1_798_000_000_123
        );

        let from_phone = source(ContactHow::OtherDevice, Some("Ana's phone")).json();
        assert_eq!(from_phone["how"], "other_device");
        assert_eq!(from_phone["device"], "Ana's phone");

        // The five ways, by the words the client reads.
        let words: Vec<&str> = [
            ContactHow::ContactRequest,
            ContactHow::OtherDevice,
            ContactHow::Code,
            ContactHow::Group,
            ContactHow::Id,
        ]
        .iter()
        .map(|h| h.word())
        .collect();
        assert_eq!(words, ["contact_request", "other_device", "code", "group", "id"]);
        // And the word kept in the store is the word stated.
        for how in [ContactHow::ContactRequest, ContactHow::OtherDevice, ContactHow::Code, ContactHow::Group, ContactHow::Id] {
            assert_eq!(serde_json::to_value(how).expect("a word"), serde_json::json!(how.word()));
        }
    }

    /// The first way stands. A contact added by a code that later arrives
    /// from the person's other device, or is added again by their ID, is
    /// still a contact added by a code, on the day it was.
    #[test]
    fn a_later_way_never_replaces_the_first() {
        let first = source(ContactHow::Code, None);
        let kept = to_keep(None, &first).expect("the first record is written");
        assert_eq!(read(Some(kept.as_slice())), Some(first.clone()));

        let mut later = source(ContactHow::OtherDevice, Some("Ana's laptop"));
        later.at_ms += 86_400_000;
        assert_eq!(to_keep(Some(kept.as_slice()), &later), None, "nothing is written over it");
        assert_eq!(to_keep(Some(kept.as_slice()), &source(ContactHow::Id, None)), None);
        assert_eq!(read(Some(kept.as_slice())), Some(first), "and what is kept reads as it was");

        // What is kept and does not read stands too: nothing later is
        // written as if it were the first, and nothing is stated for it.
        assert_eq!(to_keep(Some(&b"not a record"[..]), &later), None);
        assert_eq!(read(Some(&b"not a record"[..])), None);
        // A contact recorded before 0.7.8 keeps none: nothing is stated.
        assert_eq!(read(None), None);
    }

    /// The way of an add on this device, from what the add knows.
    #[test]
    fn the_way_of_an_add() {
        assert_eq!(ContactHow::of_add(true, false, false), ContactHow::Code);
        assert_eq!(ContactHow::of_add(true, true, true), ContactHow::Code, "a code was handed in, whatever else is so");
        assert_eq!(ContactHow::of_add(false, true, false), ContactHow::ContactRequest);
        assert_eq!(ContactHow::of_add(false, true, true), ContactHow::ContactRequest, "the yes to their request");
        assert_eq!(ContactHow::of_add(false, false, true), ContactHow::Group);
        assert_eq!(ContactHow::of_add(false, false, false), ContactHow::Id);
    }
}
