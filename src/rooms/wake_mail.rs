//! **How to wake a device, by sealed mail.**
//!
//! A phone tells each device of others its handles over the link between them
//! (`wake.rs`). A phone is open for a minute at a time, and whoever it has no link to
//! in that minute, or who is off, was told nothing and could wake nobody (the
//! owner's phone, 2027-01-01: a message in a chat showed at its next opening). So
//! the same goes as a letter too, the way an invitation does: sealed to the room key
//! on that device, kept for days, and again each time the phone is opened until it
//! was delivered.
//!
//! The phone's node signs it, over whom it is for and when. Who carries it can
//! neither read nor change it, and an old one takes back nothing that was told since.

use std::collections::BTreeMap;

use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::identity_ref_thumbprint;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::wake::{Mine, Theirs};
use super::{bytes_of, map, now_ms, store, t, text_of, Refusal, RoomsHost};

/// The letter's kind (`t`).
pub(super) const LETTER: &str = "wake_handles";
/// What the signature is over begins with this.
const DOMAIN: &[u8] = b"ciris:wake-handles:v1\0";
/// So many handles go into one letter.
const IN_ONE: usize = 60;
/// So many devices are written to in one upkeep; the others in the next.
const AT_ONCE: usize = 40;

/// What was written to a device last.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Written {
    /// What it said.
    said: String,
    /// Its envelopes.
    ids: Vec<String>,
    delivered: bool,
}

/// A letter without its signature.
fn letter(from: &str, to: &str, at_ms: u64, part: u32, gateways: &[String], rooms: &[(String, String)]) -> Vec<(&'static str, Value)> {
    vec![
        ("t", t(LETTER)),
        ("node", t(from)),
        ("to", t(to)),
        ("at_ms", Value::Uint(at_ms)),
        ("part", Value::Uint(u64::from(part))),
        ("gateways", Value::Array(gateways.iter().map(|g| t(g)).collect())),
        ("handles", Value::Array(rooms.iter().map(|(room, handle)| Value::Array(vec![t(room), t(handle)])).collect())),
    ]
}

fn signed_over(members: Vec<(&'static str, Value)>) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend(cde::encode(&map(members)));
    m
}

fn uint_of(v: &Value, k: &str) -> Option<u64> {
    v.get_text(k).and_then(Value::as_u64)
}

fn texts_of(v: &Value) -> Option<Vec<String>> {
    let Value::Array(a) = v else { return None };
    a.iter().map(|x| x.as_text().map(str::to_owned)).collect()
}

/// A letter as it was read: who wrote it, its part, and what it says. `None`: it does
/// not read.
fn read(v: &Value) -> Option<(String, String, u32, Theirs)> {
    let Value::Array(pairs) = v.get_text("handles")? else { return None };
    let mut rooms = BTreeMap::new();
    for p in pairs {
        let [room, handle]: [String; 2] = texts_of(p)?.try_into().ok()?;
        rooms.insert(room, handle);
    }
    let theirs = Theirs { gateways: texts_of(v.get_text("gateways")?)?, rooms, at_ms: uint_of(v, "at_ms")? };
    Some((text_of(v, "node")?, text_of(v, "to")?, u32::try_from(uint_of(v, "part")?).ok()?, theirs))
}

impl RoomsHost {
    /// Write to each device of others that was not told over a link, and was not
    /// written the same before.
    pub(super) async fn mail_handles(&self, gateways: &[String], mine: &[Mine]) {
        let mut by: BTreeMap<&str, (&str, BTreeMap<String, String>)> = BTreeMap::new();
        for m in mine {
            let Some(key) = &m.key else { continue };
            by.entry(&m.node).or_insert((key, BTreeMap::new())).1.insert(m.room.clone(), m.handle());
        }
        let mut written = 0;
        for (node, (key, rooms)) in by {
            let said = json!([gateways, rooms]).to_string();
            match self.write_to(node, key, &said, gateways, rooms, written < AT_ONCE).await {
                Ok(new) => written += usize::from(new),
                Err(e) => tracing::info!(node, why = %e, "wake: a device was not written how to wake this one; tried again"),
            }
        }
        if written > 0 {
            tracing::info!(devices = written, "wake: devices without a link were written how to wake this one");
        }
    }

    /// Whether a letter went out now.
    async fn write_to(&self, node: &str, key: &str, said: &str, gateways: &[String], rooms: BTreeMap<String, String>, may: bool) -> Result<bool, Refusal> {
        let voices = self.voices().await?;
        let k = format!("wake_written/{node}");
        let mut was: Written = voices.name_get(&k).await.map_err(store)?.and_then(|w| serde_json::from_str(&w).ok()).unwrap_or_default();
        let over_a_link = self.told_over_a_link(node, said);
        if was.said == said || over_a_link {
            let arrived = !was.ids.is_empty() && was.ids.iter().all(|id| self.was_delivered(id));
            if over_a_link || arrived {
                for id in was.ids.drain(..) {
                    let _ = voices.drop_outbox(&id).await;
                }
                if !was.delivered || was.said != said {
                    (was.delivered, was.said) = (true, said.to_owned());
                    voices.name_put(&k, &json!(was).to_string()).await.map_err(store)?;
                }
            }
            self.letter_to(node, Some(if was.delivered { Vec::new() } else { was.ids }));
            return Ok(false);
        }
        self.letter_to(node, None);
        if !may {
            return Ok(false);
        }
        let to = identity_ref_thumbprint(node).ok_or_else(|| store("a node that is no identity reference"))?;
        // Its record comes with the room; until then there is nothing to seal to.
        let Some(kem) = self.kem_of(key).await? else { return Ok(false) };
        for id in &was.ids {
            let _ = voices.drop_outbox(id).await;
        }
        let from = self.mesh().map(|m| m.key_id().to_owned()).ok_or_else(|| store("no mesh"))?;
        let signs = crate::node_key::node_engine(&self.engine).map_err(store)?;
        let at_ms = now_ms();
        let rooms: Vec<(String, String)> = rooms.into_iter().collect();
        let mut ids = Vec::new();
        for (part, some) in (0u32..).zip(rooms.chunks(IN_ONE)) {
            let mut members = letter(&from, node, at_ms, part, gateways, some);
            let sig = signs
                .composite_signer("ciris_server.wake_handles")
                .map_err(store)?
                .sign_composite(&signed_over(members.clone()))
                .await
                .map_err(store)?;
            members.push(("sig", Value::Bytes(sig)));
            let id = self.send_envelope(to, &kem, &cde::encode(&map(members))).await?;
            self.keep_long(&id).await;
            ids.push(id);
        }
        self.letter_to(node, Some(ids.clone()));
        let now = Written { said: said.to_owned(), ids, delivered: false };
        voices.name_put(&k, &json!(now).to_string()).await.map_err(store)?;
        Ok(true)
    }

    pub(super) fn was_delivered(&self, id: &str) -> bool {
        let mut raw = [0u8; 16];
        hex::decode_to_slice(id, &mut raw).is_ok() && self.inbox.outcome(&raw).as_deref() == Some("delivered")
    }

    /// Take a letter of another device.
    ///
    /// # Errors
    /// It does not read, is for another device, or its signature is not its
    /// sender's.
    pub(super) async fn on_handles_letter(&self, v: &Value) -> Result<(), String> {
        let (from, to, part, theirs) = read(v).ok_or("it does not read")?;
        let me = self.mesh().map(|m| m.key_id().to_owned()).ok_or("no mesh")?;
        if to != me || from == me {
            return Err("it is for another device".to_owned());
        }
        let sig = bytes_of(v, "sig").ok_or("it is not signed")?;
        let rooms: Vec<(String, String)> = theirs.rooms.clone().into_iter().collect();
        let over = signed_over(letter(&from, &to, theirs.at_ms, part, &theirs.gateways, &rooms));
        let dir = self.engine.federation_directory();
        ciris_persist::federation::edition2::composite_verify::verify_composite_via_directory(dir.as_ref(), &over, &from, &sig, now_ms())
            .await
            .map_err(|e| format!("its signature: {e}"))?;
        self.take_handles(&from, part, theirs).await.map_err(|r| r.to_string())?;
        tracing::info!(node = %from, "wake: a device wrote how to wake it");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_letter_reads_as_it_was_written_and_what_is_signed_names_whom_it_is_for() {
        let rooms = vec![("group-a".to_owned(), "h1".to_owned()), ("group-b".to_owned(), "h2".to_owned())];
        let gateways = vec!["g1".to_owned(), "g2".to_owned()];
        let members = letter("phone", "laptop", 7, 1, &gateways, &rooms);
        let v = cde::decode(&cde::encode(&map(members.clone()))).unwrap();
        let (from, to, part, theirs) = read(&v).expect("it reads");
        assert_eq!((from.as_str(), to.as_str(), part, theirs.at_ms), ("phone", "laptop", 1, 7));
        assert_eq!(theirs.gateways, gateways);
        let again: Vec<_> = theirs.rooms.into_iter().collect();
        assert_eq!(signed_over(letter(&from, &to, 7, 1, &gateways, &again)), signed_over(members));
        assert_ne!(signed_over(letter("phone", "other", 7, 1, &gateways, &rooms)), signed_over(letter("phone", "laptop", 7, 1, &gateways, &rooms)));
        assert!(read(&map(vec![("t", t(LETTER))])).is_none());
    }
}
