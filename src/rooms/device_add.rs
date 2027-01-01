//! 0.6 rev 19: the persist half of ADD A DEVICE ([`crate::add_device`]).
//!
//! Every row is persist 62's producer's, signed by the key that owns it; no
//! row shape is made here.
//!
//! * The new device (B) drafts its device key's `key:record` issued by the
//!   person (`produce::key_record` with `issuer: Some(person)`), signed by the
//!   device key ([`RoomsHost::device_join_offer`]). It is carried in the join.
//! * The owner's node (A), after the owner matched the two screens and
//!   confirmed, puts that record and writes the person's voice of the
//!   `identity:occurrence` row `DeviceUnderPerson` (`produce::occurrence`,
//!   signed by the person's pen), carrying the device's
//!   `room_binding_xwing_pubkey` ([`RoomsHost::seat_device`]).
//! * B signs the device key's own voice over that statement
//!   (`produce::further_voice`, [`RoomsHost::device_voice`]) and puts the
//!   person's rows, its record, the person's statement and its voice
//!   ([`RoomsHost::accept_seat`]); A puts the same voice
//!   ([`RoomsHost::put_device_voice`]). The row is then concluded on both,
//!   and persist's `seats::devices_of(person)` lists the device as live
//!   ([`RoomsHost::device_seated`]).
//!
//! This is `ensure_device_occurrence` split across two nodes: the same
//! producers, the same order, the person's pen on A and the device's on B.

use super::{identity_ref, pr, rows, seats, store, write_failed, Digest32, KeyRecord, Refusal, RoomsHost, RowId, Writer};
use ciris_persist::federation::edition2::ingest::StatementOutcome;

/// What B sends in its join: the device key's record and binding key.
#[derive(Clone)]
pub struct JoinOffer {
    /// The device key's identity reference (the occurrence key).
    pub device: String,
    /// The device key's `key:record` statement, issued by the person and
    /// signed by the device key.
    pub record: Vec<u8>,
    /// The device's room-binding X-Wing public key (1216 bytes).
    pub binding: Vec<u8>,
}

/// What A wrote for a confirmed join.
#[derive(Clone)]
pub struct Seated {
    /// The device key.
    pub device: String,
    /// The `identity:occurrence` row.
    pub row: RowId,
    /// The person's statement of that row.
    pub statement: Vec<u8>,
    /// The signed rows B needs before it can admit the person's statement:
    /// the person's `key:record` and the voices of the roster head it cites.
    pub carry: Vec<Vec<u8>>,
}

/// The most rows of the list's past a new device is handed in its join.
const CARRIED_MOST: usize = 1_000;

fn refuse(reason: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::new(409, reason, detail)
}

/// The identity types a `key:record`'s payload states (`identity_type`: one
/// text, or an array of texts).
fn identity_types(payload: &ciris_verify_core::cde::Value) -> Vec<String> {
    use ciris_verify_core::cde::Value;
    match payload.get_text("identity_type") {
        Some(Value::Text(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_text).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

/// **The person's voice that makes a key a device of theirs**, drafted and not
/// signed: `identity:occurrence`, `DeviceUnderPerson`, over the device key's own
/// `record`. The device key, and the draft. Pure: whoever holds the person's pen
/// draws it up from the parts and signs what it drew up itself
/// ([`RoomsHost::seat_device`], and `crate::device_by_keyset` off the node).
///
/// # Errors
/// `add_device.record_*` when the record is not a device key's record issued by
/// this person; `add_device.occurrence_refused`, persist's producer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn device_occurrence_draft(
    pen: &super::Pen,
    record: &[u8],
    binding: &[u8],
    device_class: &str,
    head: &Digest32,
    further: &[Digest32],
    cites: &[Digest32],
    now_ms: u64,
) -> Result<(String, super::Draft), Refusal> {
    use ciris_persist::ask::produce::{Occurrence, OccurrenceKind};
    let person = pen.iss.as_str();
    let r = rows::decode_statement(record)
        .map_err(|why| refuse("add_device.record_malformed", format!("the device key record does not decode: {why}")))?;
    if r.family != ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY {
        return Err(refuse("add_device.record_malformed", format!("a {} row, not a key:record", r.family)));
    }
    let device = identity_ref(&r.kid);
    if r.sub != device || r.iss != person || device == person {
        return Err(refuse(
            "add_device.record_not_issued_by_the_person",
            format!("the record names key {} issued by {}; a device key's record issued by {person} is needed", r.sub, r.iss),
        ));
    }
    let types = identity_types(&r.payload);
    let bound: Vec<&str> = types.iter().map(String::as_str).collect();
    if bound.is_empty() || bound.iter().any(|t| matches!(*t, "node" | "agent")) {
        return Err(refuse(
            "add_device.record_not_a_device_key",
            format!("the record's identity types are {types:?}; a person's device key is a user key"),
        ));
    }
    let d = pr::occurrence(
        pen,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson { bound_key_types: &bound },
            identity_key_id: person,
            occurrence_key_id: &device,
            device_class,
            asserted_at_ms: now_ms,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head,
            further_heads: further,
            cites,
            room_binding_xwing_pubkey: Some(binding),
            at: ciris_persist::ask::produce::BindingScope::SelfScope,
            for_key_id: None,
        },
    )
    .map_err(|e| refuse("add_device.occurrence_refused", e.to_string()))?;
    Ok((device, d))
}

impl RoomsHost {
    /// Put one statement and require the door kept it. A refusal is the
    /// door's, by its words.
    async fn put_kept(&self, st: &[u8], what: &str) -> Result<StatementOutcome, Refusal> {
        let out = self
            .engine
            .put_edition2_statement(st, None)
            .await
            .map_err(|e| write_failed(what, e))?;
        tracing::debug!(what, outcome = ?out, "add-device: statement put");
        self.wake().await;
        Ok(out)
    }

    /// **B**: the device key of `person` on this node (minted once, sealed at
    /// rest, the same key the rooms use), its `key:record` issued by the
    /// person, and its room-binding key. Nothing is put: B does not hold the
    /// person's own record yet.
    ///
    /// # Errors
    /// The sealed store, or persist's producer.
    pub async fn device_join_offer(&self, person: &str) -> Result<JoinOffer, Refusal> {
        let voices = self.voices().await?;
        let dw = Writer::of(self.device_key(person).await?)
            .await
            .map_err(store)?;
        let binding = voices
            .binding(person)
            .await
            .map_err(store)?
            .public_key()
            .as_bytes()
            .to_vec();
        let dkey = ciris_persist::federation::edition2::produce::composite_public_key(dw.signer())
            .await
            .map_err(|e| store(format!("device key: {e}")))?;
        let d = pr::key_record(&KeyRecord {
            key: &dkey,
            identity_types: &["user"],
            asserted_at_ms: super::now_ms(),
            valid_until_ms: None,
            evidence: None,
            room: None,
            issuer: Some(person),
        })
        .map_err(|e| write_failed("key_record (device key, issued by the person)", e))?;
        let record = dw
            .sign(&d)
            .await
            .map_err(|e| write_failed("key_record (device key)", e))?;
        Ok(JoinOffer {
            device: dw.pen.iss.clone(),
            record,
            binding,
        })
    }

    /// What a change of `person`'s device list names as its head here, and the
    /// further ones of a list that forked.
    pub(crate) async fn list_heads(&self, person: &str) -> Result<(Digest32, Vec<Digest32>), Refusal> {
        let dir = self.engine.federation_directory();
        let heads = ciris_persist::federation::edition2::occurrence::current_roster_heads(dir.as_ref(), person)
            .await
            .ok()
            .flatten();
        match heads {
            Some((h, f)) => Ok((h.0, f.into_iter().map(|r| r.0).collect())),
            None => {
                let st = self
                    .person_record(person)
                    .await?
                    .ok_or_else(|| Refusal::new(409, "rooms.person_record_not_held", person.to_owned()))?;
                Ok((RowId::of_statement(&st).ok_or_else(|| store("person key record"))?.0, Vec::new()))
            }
        }
    }

    /// What the store that a device key would lie in is sealed by: whether by
    /// this device's hardware, and persist's words for it. Read from the store as
    /// it was opened, never from a marker or a name beside it.
    ///
    /// # Errors
    /// The sealed store.
    pub(crate) async fn device_key_store(&self) -> Result<(bool, String), Refusal> {
        let said = self.voices().await?.kv.custody().to_owned();
        Ok((said.starts_with("Hardware:"), said))
    }

    /// **A**: seat the device of a confirmed join under `person` (whose pen
    /// this is): put the device key's record (issued by the person), then the
    /// person's voice of the `DeviceUnderPerson` occurrence. Refused, with
    /// nothing written, when the record is not a device key's record issued
    /// by this person.
    ///
    /// # Errors
    /// `add_device.record_*` refusals by name, or the store's.
    pub async fn seat_device(
        &self,
        person: &Writer,
        record: &[u8],
        binding: &[u8],
        device_class: &str,
    ) -> Result<Seated, Refusal> {
        // Draft the occurrence first: a refusal by the producer writes nothing.
        let dir = self.engine.federation_directory();
        // The first key adds over the list as it began; any other key over the list
        // as it stands now, naming what put it there and what it stands on.
        let (head, further, cites) = if identity_ref(&person.pen.kid) == person.iss() {
            let (head, further) = self.list_heads(person.iss()).await?;
            (head, further, Vec::new())
        } else {
            let c = seats::next_list_change(dir.as_ref(), &person.iss().to_owned(), &identity_ref(&person.pen.kid), &[])
                .await
                .map_err(|e| store(format!("next_list_change: {e}")))?;
            (c.head, c.further_heads, c.cites)
        };
        let (device, d) =
            device_occurrence_draft(&person.pen, record, binding, device_class, &head, &further, &cites, super::now_ms())?;
        self.put_kept(record, "key:record (device key, issued by the person)").await?;
        let statement = person
            .sign(&d)
            .await
            .map_err(|e| write_failed("identity:occurrence (person's voice)", e))?;
        self.put_kept(&statement, "identity:occurrence (person's voice)").await?;
        let row = RowId::of_statement(&statement).ok_or_else(|| write_failed("identity:occurrence", "no row id"))?;
        // What B needs to admit the person's statement: the person's record
        // and every voice of the heads the row cites.
        let mut carry: Vec<Vec<u8>> = dir
            .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, person.iss())
            .await
            .map_err(store)?;
        // A list that was changed reads only with everything the change stands on.
        // The new device has none of it, and is served the person's rows only once
        // it reads as theirs.
        let named: std::collections::BTreeSet<RowId> = std::iter::once(&head).chain(further.iter()).chain(cites.iter()).map(|h| RowId(*h)).collect();
        let past = if cites.is_empty() { named } else { rows::past(dir.as_ref(), &named).await.map_err(|e| store(format!("the past of the list: {e}")))? };
        if past.len() > CARRIED_MOST {
            tracing::warn!(rows = past.len(), "add-device: the list stands on more rows than are carried; the rest comes with the person's rows");
        }
        for h in past.iter().take(CARRIED_MOST).map(|r| &r.0) {
            for v in dir.edition2_voices(&RowId(*h)).await.map_err(store)? {
                if !carry.contains(&v) {
                    carry.push(v);
                }
            }
        }
        tracing::info!(person = %person.iss(), device = %device, row = %super::row_hex(&row), carry = carry.len(),
            "add-device: the person's voice of the device occurrence is written; the device's voice is awaited");
        Ok(Seated {
            device,
            row,
            statement,
            carry,
        })
    }

    /// **B**: the device key's own voice over the person's statement
    /// (`produce::further_voice`), signed, not put.
    ///
    /// # Errors
    /// The sealed store, or persist's producer.
    pub async fn device_voice(&self, person: &str, statement: &[u8]) -> Result<Vec<u8>, Refusal> {
        let dw = Writer::of(self.device_key(person).await?)
            .await
            .map_err(store)?;
        let d = pr::further_voice(statement, &dw.pen).map_err(|e| write_failed("further_voice (device)", e))?;
        dw.sign(&d).await.map_err(|e| write_failed("further_voice (device)", e))
    }

    /// **B**: put what the owner's node carried, this device's record, the
    /// person's statement and the device's voice, in that order.
    ///
    /// # Errors
    /// The door's refusal of any of them, by its words.
    pub async fn accept_seat(
        &self,
        carry: &[Vec<u8>],
        record: &[u8],
        statement: &[u8],
        voice: &[u8],
    ) -> Result<RowId, Refusal> {
        for st in carry {
            self.put_kept(st, "the person's rows (carried)").await?;
        }
        self.accept_own_seat(record, statement, voice).await
    }

    /// **B**: [`Self::accept_seat`] where the person's list was changed before:
    /// some of what it stands on is for the person's own devices alone, and this
    /// one is not known to be theirs yet. Answers those that were not taken.
    ///
    /// # Errors
    /// The door's refusal of the seat itself.
    pub(crate) async fn accept_seat_in_part(
        &self,
        carry: &[Vec<u8>],
        record: &[u8],
        statement: &[u8],
        voice: &[u8],
    ) -> Result<Vec<Vec<u8>>, Refusal> {
        let later = self.take_what_goes(carry.to_vec()).await;
        self.accept_own_seat(record, statement, voice).await?;
        Ok(later)
    }

    /// Put what this node takes now of `rows`; answers the others.
    pub(crate) async fn take_what_goes(&self, rows: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut later = Vec::new();
        for st in rows {
            if let Err(e) = self.put_kept(&st, "the person's rows (carried)").await {
                tracing::debug!(refusal = %e, "add-device: a row of the person's list is not taken yet");
                later.push(st);
            }
        }
        later
    }

    async fn accept_own_seat(&self, record: &[u8], statement: &[u8], voice: &[u8]) -> Result<RowId, Refusal> {
        self.put_kept(record, "key:record (device key, issued by the person)").await?;
        self.put_kept(statement, "identity:occurrence (person's voice)").await?;
        self.put_kept(voice, "identity:occurrence (device's voice)").await?;
        RowId::of_statement(statement).ok_or_else(|| write_failed("identity:occurrence", "no row id"))
    }

    /// Put a statement about who another node of the person belongs to.
    ///
    /// # Errors
    /// The door's.
    pub(crate) async fn take_node_row(&self, st: &[u8]) -> Result<(), Refusal> {
        self.put_kept(st, "who a node of the person belongs to").await.map(|_| ())
    }

    /// **A**: put the device's voice of the occurrence row it was seated by.
    /// Refused unless it is a voice of `row` signed by `device`.
    ///
    /// # Errors
    /// `add_device.voice_*` refusals, or the door's.
    pub async fn put_device_voice(&self, row: &RowId, device: &str, voice: &[u8]) -> Result<(), Refusal> {
        let r = rows::decode_statement(voice)
            .map_err(|why| refuse("add_device.voice_malformed", format!("the device's voice does not decode: {why}")))?;
        if r.row_id != *row || identity_ref(&r.kid) != device {
            return Err(refuse(
                "add_device.voice_not_the_devices",
                format!("a voice of row {} by {}, not of {} by {device}", super::row_hex(&r.row_id), identity_ref(&r.kid), super::row_hex(row)),
            ));
        }
        self.put_kept(voice, "identity:occurrence (device's voice)").await?;
        Ok(())
    }

    /// Is `device` a live device of `person`, as persist's seat lane reads it
    /// (`seats::devices_of`)?
    ///
    /// # Errors
    /// The seat lane's.
    pub async fn device_seated(&self, person: &str, device: &str) -> Result<bool, Refusal> {
        let dir = self.engine.federation_directory();
        let ds = seats::devices_of(dir.as_ref(), &person.to_owned(), false, ciris_persist::ask::seats::Reader::of_keys(crate::rooms::own_keys().as_ref()))
            .await
            .map_err(store)?;
        Ok(ds.iter().any(|d| d.key == device && d.live))
    }

    /// How many `key:record` and `identity:occurrence` rows this node holds
    /// about `key` (a deny writes none).
    ///
    /// # Errors
    /// The store's.
    pub async fn rows_about_key(&self, key: &str) -> Result<usize, Refusal> {
        let dir = self.engine.federation_directory();
        let recs = dir
            .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, key)
            .await
            .map_err(store)?
            .len();
        let fam = ciris_verify_core::namespace_match::family_id(
            ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY,
        );
        let occ = rows::rows_about_in_family(dir.as_ref(), &fam, &key.to_owned()).await.map_err(store)?.len();
        Ok(recs + occ)
    }

    /// CIRISServer#951: the person's pen on a device added later, which never
    /// holds the person's own key. Its device key is a key of the person
    /// (its `key:record` is issued by the person, and the person's voice
    /// placed it), so it signs AS the person: `iss` the person, `kid` the
    /// device key. `None` until that device is a live device of the person
    /// (`seats::devices_of`), and when no device key was ever minted here.
    ///
    /// # Errors
    /// The sealed store; the seat lane's.
    pub async fn seated_device_pen(&self, person: &str) -> Result<Option<Writer>, Refusal> {
        let voices = self.voices().await?;
        if !voices.has_device(person).await.map_err(store)? {
            return Ok(None);
        }
        let mut dw = Writer::of(self.device_key(person).await?)
            .await
            .map_err(store)?;
        if !self.device_seated(person, &dw.pen.iss).await? {
            return Ok(None);
        }
        dw.pen.iss = person.to_owned();
        Ok(Some(dw))
    }

    /// The person whose device key on this node is a live device of theirs,
    /// with that device's pen ([`Self::seated_device_pen`]): the room-mail
    /// loop's pen on a device added later.
    ///
    /// # Errors
    /// As [`Self::seated_device_pen`].
    pub async fn any_seated_device_pen(&self) -> Result<Option<Writer>, Refusal> {
        // Rooms left included: the person's device stays theirs after a leave.
        let mut people: Vec<String> = self.voices().await?.all_with_left().await.map_err(store)?.into_iter().map(|v| v.person).collect();
        people.sort();
        people.dedup();
        for p in people {
            if let Some(w) = self.seated_device_pen(&p).await? {
                return Ok(Some(w));
            }
        }
        Ok(None)
    }

    /// The device key `person` has on this node, as an identity reference
    /// (minted once).
    ///
    /// # Errors
    /// The sealed store.
    pub async fn device_key_of(&self, person: &str) -> Result<String, Refusal> {
        let dw = Writer::of(self.device_key(person).await?)
            .await
            .map_err(store)?;
        Ok(dw.pen.iss.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Voices;
    use std::path::Path;
    use std::sync::Arc;

    fn every_file(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(every_file(&p));
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
        out
    }

    /// The seeds of a device key, both halves, and of the key invitations are
    /// sealed to lie in the sealed store and nowhere in plain: not in it, not in
    /// the node's database, not in what either writes beside it (the WAL), while
    /// the store is open and after it was closed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_secrets_of_a_device_key_are_nowhere_in_plain() {
        use base64::Engine as _;
        let tmp = std::env::temp_dir().join(format!("device-key-secrets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let signer = crate::ceremony_sign::seed_signer(&[7; 32], &[8; 32]).await.unwrap();
        let dsn = format!("sqlite:///{}", tmp.join("ciris_engine.db").display());
        let engine = Arc::new(ciris_persist::prelude::Engine::with_signer(signer, &dsn).await.unwrap());
        let voices = Voices::open(&engine, &tmp.join("data")).await.unwrap();
        let (_, minted) = voices.device_minting("somebody").await.unwrap();
        assert!(minted);
        voices.binding("somebody").await.unwrap();
        let seeds = voices.kv.get(b"device/somebody").await.unwrap().expect("the device key's seeds");
        let xwing = voices.kv.get(b"binding/somebody").await.unwrap().expect("the binding key's seed");
        assert_eq!((seeds.len(), xwing.len()), (64, 32), "both halves are one entry");
        let secrets = [&seeds[..32], &seeds[32..], &xwing[..]];

        let look = |when: &str| {
            let files = every_file(&tmp);
            assert!(files.iter().any(|(p, _)| p.ends_with("server-room-voices.db")), "the sealed store is where it is looked for");
            for (path, bytes) in &files {
                for s in secrets {
                    // In base64 the first 30 bytes read the same whatever follows.
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&s[..30]);
                    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&s[..30]);
                    let hex = hex::encode(s);
                    for (form, what) in [("raw", s), ("hex", hex.as_bytes()), ("base64", b64.as_bytes()), ("base64url", url.as_bytes())] {
                        assert!(!bytes.windows(what.len()).any(|w| w == what), "{when}: {} holds a secret, {form}", path.display());
                    }
                }
            }
        };
        look("open");
        drop(voices);
        drop(engine);
        look("closed");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
