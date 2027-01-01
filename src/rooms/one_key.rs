//! **One key for each device** (CC 3.3.6.4: "A producer MUST seat at most one
//! key for each device ... Where the genesis key is held on a device, it is that
//! device's key").
//!
//! The device a person began with holds their first key. Until 0.7.13 it also
//! minted a device key of its own and put it on the person's list, so it counted
//! twice in every question the person's devices decide together. It speaks with
//! the first key now: a new home mints no other, and an earlier home gives its
//! second one up ([`RoomsHost::give_up_second_key`]).
//!
//! What contacts need of a device, the key an invitation is sealed to, stands on
//! its occurrence. For the first key that is the person's own pair row
//! (`OccurrenceKind::SelfRoute`, signed by the first key itself); it adds no key
//! to the list, and every reader since persist 63.1.0 knows it. Only the newest
//! such row counts, so each of them states the same.

use super::{identity_ref, now_ms, pr, seats, store, write_failed, Pen, Refusal, RoomsHost, RowId, Writer};
use ciris_persist::ask::seats::RemovalStep;
use std::collections::BTreeSet;

/// Whether `person` is a pen of the person's FIRST key: the key their id names.
pub(super) fn signs_with_the_first(person: &Writer) -> bool {
    identity_ref(&person.pen.kid) == person.pen.iss
}

/// How often a second key that stayed is looked at again.
const SECOND_KEY_EVERY: std::time::Duration = std::time::Duration::from_secs(300);
/// The most rows one pass signs toward giving the second key up.
const STEPS: usize = 4;

/// Where giving up the second key stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondKey {
    /// This device holds one key of the person's.
    None,
    /// It stays for now: the two are not more than half of the list, or a row of
    /// the first key is still to come.
    Stays,
    /// It came off the list now, and is used no more.
    GivenUp,
}

impl RoomsHost {
    /// This device's own key of `person`, as the pen of a key that speaks for
    /// itself (`iss` the key). `person`: the pen this device opens for them.
    pub(super) async fn device_of(&self, person: &Writer) -> Result<Writer, Refusal> {
        let voices = self.voices().await?;
        if signs_with_the_first(person) {
            if !voices.flag(&first_here(person.iss())).await.map_err(store)? {
                voices.set_flag(&first_here(person.iss())).await.map_err(store)?;
                self.report_device_keys().await;
            }
            if !voices.has_device(person.iss()).await.map_err(store)? {
                return Ok(person.clone());
            }
        }
        Writer::of(self.device_key(person.iss()).await?).await.map_err(store)
    }

    /// The person's keys this device signs with: its device key where one was
    /// minted here, and the person's first key where it lives here.
    pub(crate) async fn keys_here(&self, person: &str) -> Result<BTreeSet<String>, Refusal> {
        let voices = self.voices().await?;
        let mut out = BTreeSet::new();
        if voices.has_device(person).await.map_err(store)? {
            out.insert(self.device_key_of(person).await?);
        }
        if voices.flag(&first_here(person)).await.map_err(store)? {
            out.insert(person.to_owned());
        }
        Ok(out)
    }

    /// The person's own pair row, which carries this device's binding key `bpub`
    /// where the first key is this device's: at `self`, for one contact
    /// (`for_key_id`), or at `federation`.
    pub(super) async fn put_own_pair_row(&self, person: &Writer, bpub: &[u8], for_key_id: Option<&str>, at_federation: bool) -> Result<RowId, Refusal> {
        use ciris_persist::ask::produce::{BindingScope, Occurrence, OccurrenceKind};
        // Off the list, this key states nothing any more: a row that does not know
        // of the removal would undo it.
        if !self.live_keys(person.iss()).await?.contains(person.iss()) {
            return Err(Refusal::new(409, "rooms.device_not_live", "That device isn't active any more.".to_owned()));
        }
        // The person's key record is what everybody who is given this row holds.
        let record = self
            .person_record(person.iss())
            .await?
            .ok_or_else(|| Refusal::new(409, "rooms.person_record_not_held", person.iss().to_owned()))?;
        let head = RowId::of_statement(&record).ok_or_else(|| store("person key record"))?.0;
        let d = pr::occurrence(
            &person.pen,
            &Occurrence {
                kind: OccurrenceKind::SelfRoute,
                identity_key_id: person.iss(),
                occurrence_key_id: person.iss(),
                device_class: super::DEVICE_CLASS,
                asserted_at_ms: now_ms(),
                valid_until_ms: None,
                hardware_attestation: None,
                encryption_pubkeys: None,
                transport: None,
                dial_hints: &[],
                head: &head,
                further_heads: &[],
                cites: &[],
                room_binding_xwing_pubkey: Some(bpub),
                at: if at_federation { BindingScope::Federation } else { BindingScope::SelfScope },
                for_key_id,
            },
        )
        .map_err(|e| write_failed("identity:occurrence (the person's first key)", e))?;
        Ok(self.sign_put(person, &d, "identity:occurrence (the person's first key)").await?.0)
    }

    /// The newest row by which the first key says where invitations go, and that is
    /// for no single contact: the public one where there is one.
    pub(super) async fn own_pair_row_for_all(&self, person: &str) -> Option<Vec<u8>> {
        let fam = ciris_verify_core::namespace_match::family_id(ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY);
        let held = self.engine.federation_directory().edition2_statements_about(&fam, person).await.ok()?;
        let of = |st: &Vec<u8>| {
            let r = ciris_persist::ask::rows::decode_statement(st).ok()?;
            let own = identity_ref(&r.kid) == person && super::text_of(&r.payload, "identity_key_id").as_deref() == Some(person);
            let public = super::text_of(&r.payload, "cohort_scope").as_deref() == Some("federation");
            (own && r.payload.get_text("for_key_id").is_none()).then_some((public, r.asserted_at_ms))
        };
        held.into_iter().filter_map(|st| of(&st).map(|k| (k, st))).max_by_key(|(k, _)| *k).map(|(_, st)| st)
    }

    /// **Give up the second key** this device put on the person's list before
    /// 0.7.14. Called with the pen of the first key, by the mail loop and before a
    /// removal of another device.
    ///
    /// First everybody who is to know the person's devices is given the first
    /// key's row, with the same binding key. Then the first key asks for the
    /// second one's removal and the second says yes, and it is off at once.
    /// Nobody loses anything by it: what the key signed stays good.
    ///
    /// Only where the two are more than half of the list. With four keys or more
    /// they are not, so this device decides nothing alone either way; there the
    /// removal would take a day, in which no lost device could be removed.
    ///
    /// # Errors
    /// A read, a draft or a signature. What was signed stays; asked again later.
    pub async fn give_up_second_key(&self, person: &Writer) -> Result<SecondKey, Refusal> {
        let voices = self.voices().await?;
        if !signs_with_the_first(person) || !voices.has_device(person.iss()).await.map_err(store)? {
            return Ok(SecondKey::None);
        }
        let whom = person.iss().to_owned();
        let second = Writer::of(self.device_key(&whom).await?).await.map_err(store)?;
        let key = second.pen.iss.clone();
        let live = self.live_keys(&whom).await?;
        // Off the list itself, the first key decides nothing here.
        if !live.contains(&whom) || (live.contains(&key) && live.len() > 3) {
            return Ok(SecondKey::Stays);
        }
        let bpub = voices.binding(&whom).await.map_err(store)?.public_key().as_bytes().to_vec();
        if !self.first_keys_row_is_out(person, &bpub).await? {
            return Ok(SecondKey::Stays);
        }
        for _ in 0..STEPS {
            let step = if live.contains(&key) {
                self.engine
                    .device_removal_next(&whom, &key, &person.pen, None)
                    .await
                    .map_err(|e| store(format!("device_removal_next (this device's second key): {e}")))?
            } else {
                RemovalStep::Removed { is_final: true }
            };
            match &step {
                RemovalStep::Removed { .. } => {
                    self.withdraw_copies_of(person, &key).await?;
                    self.retire_device_key(&key).await?;
                    self.report_device_keys().await;
                    tracing::info!(person = %whom, key = %key, "device keys: this device's second key is off the person's list; the person's first key is this device's key");
                    return Ok(SecondKey::GivenUp);
                }
                RemovalStep::Ask(d) => {
                    self.sign_put(person, d, "device keys: this device's second key is given up").await?;
                }
                // The second key's own yes lands it.
                RemovalStep::Wait { request, .. } => {
                    if !self.agree(request, &second, &whom).await? {
                        break;
                    }
                    // Its own request silences no device.
                    let _ = self.engine.acknowledge_removal_request(request).await;
                }
                _ => break,
            }
        }
        tracing::info!(key = %key, "device keys: this device's second key is not off the list yet; tried again");
        Ok(SecondKey::Stays)
    }

    /// [`Self::give_up_second_key`], for the mail loop: each pass asks, and it is
    /// looked at again every [`SECOND_KEY_EVERY`] where it stays.
    pub(super) async fn second_key_when_due(&self, person: &Writer) -> Result<(), Refusal> {
        if !signs_with_the_first(person) || !self.voices().await?.has_device(person.iss()).await.map_err(store)? {
            return Ok(());
        }
        let due = {
            let mut at = self.second_key_at.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let due = at.is_none_or(|at| at.elapsed() >= SECOND_KEY_EVERY);
            if due {
                *at = Some(std::time::Instant::now());
            }
            due
        };
        if due {
            self.give_up_second_key(person).await?;
        }
        Ok(())
    }

    /// The live keys of `person`'s list.
    pub(crate) async fn live_keys(&self, person: &str) -> Result<BTreeSet<String>, Refusal> {
        let dir = self.engine.federation_directory();
        let own = crate::rooms::own_keys();
        let listed = seats::devices_of(dir.as_ref(), &person.to_owned(), false, seats::Reader::of_keys(own.as_ref())).await.map_err(store)?;
        Ok(listed.into_iter().filter(|d| d.live).map(|d| d.key).collect())
    }

    /// Whether the first key's row is wherever the person's devices are to be
    /// known: with their other devices, with each contact, and in public where a
    /// node of theirs is announced. What is missing is given now.
    async fn first_keys_row_is_out(&self, person: &Writer, bpub: &[u8]) -> Result<bool, Refusal> {
        use ciris_persist::ask::occurrence_plan::{plan_occurrences, OwedScope};
        let dir = self.engine.federation_directory();
        let whom = person.iss().to_owned();
        let own = crate::rooms::own_keys();
        let listed = seats::devices_of(dir.as_ref(), &whom, false, seats::Reader::of_keys(own.as_ref())).await.map_err(store)?;
        if !listed.iter().any(|d| d.key == whom && d.room_binding_xwing_pubkey.as_deref() == Some(bpub)) {
            self.put_own_pair_row(person, bpub, None, false).await?;
        }
        let owed = || async {
            let plan = plan_occurrences(dir.as_ref(), &whom, &[]).await.map_err(|e| store(format!("plan_occurrences: {e}")))?;
            Ok::<_, Refusal>(plan.owed.into_iter().filter(|o| o.device == whom).map(|o| o.scope).collect::<Vec<_>>())
        };
        let missing = owed().await?;
        for scope in &missing {
            match scope {
                OwedScope::SelfScope => {}
                OwedScope::Addressed(c) => drop(self.put_own_pair_row(person, bpub, Some(c), false).await?),
                OwedScope::Federation => drop(self.put_own_pair_row(person, bpub, None, true).await?),
                other => tracing::debug!(scope = ?other, "device keys: no row of the first key is made for this audience"),
            }
        }
        if missing.is_empty() {
            return Ok(true);
        }
        tracing::info!(places = missing.len(), "device keys: the first key's row is given to everybody who is to have one of this person's devices");
        self.wake().await;
        Ok(!owed().await?.iter().any(|s| matches!(s, OwedScope::SelfScope | OwedScope::Addressed(_) | OwedScope::Federation)))
    }

    /// Say yes, with `pen`, to the change `request` of `speaks_as`'s list: a
    /// further voice on the row itself, so whoever is given the change is given
    /// the yes. `false` where this key has spoken on it already.
    ///
    /// # Errors
    /// The store's; the signature.
    pub(crate) async fn agree(&self, request: &RowId, pen: &Writer, speaks_as: &str) -> Result<bool, Refusal> {
        let voices = self.engine.federation_directory().edition2_voices(request).await.map_err(store)?;
        let spoke = |st: &Vec<u8>| ciris_persist::ask::rows::decode_statement(st).is_ok_and(|r| r.kid == pen.pen.kid);
        let Some(st) = voices.first() else { return Err(store("the request is not held here")) };
        if voices.iter().any(spoke) {
            return Ok(false);
        }
        let as_person = Pen { kid: pen.pen.kid, iss: speaks_as.to_owned() };
        let d = pr::further_voice(st, &as_person).map_err(|e| write_failed("a yes to a removal", e))?;
        self.sign_put(pen, &d, "a yes to a removal").await?;
        Ok(true)
    }

    /// The requests against `target`, a key that is on its list now. So none of
    /// them is over: one that had landed was undone by something the key signed
    /// afterwards, and stands again.
    ///
    /// # Errors
    /// The store's.
    pub(crate) async fn requests_against(&self, target: &str) -> Result<Vec<seats::AskedRemoval>, Refusal> {
        let asks = seats::removal_requests_against(self.engine.federation_directory().as_ref(), &target.to_owned()).await.map_err(store)?;
        Ok(asks.asked.into_iter().map(|a| seats::AskedRemoval { landed: false, ..a }).collect())
    }

    /// Take back what `asker`, a pen of this device that speaks for its own key,
    /// asked against `target`, and has not landed. `voice_head`: the head of the
    /// voice's list, in a room. Answers how many requests.
    ///
    /// # Errors
    /// The store's; the signature.
    pub(crate) async fn take_back_requests(&self, asker: &Writer, target: &str, voice_head: Option<&super::Digest32>) -> Result<usize, Refusal> {
        let dir = self.engine.federation_directory();
        let own = identity_ref(&asker.pen.kid);
        let mut n = 0;
        for a in self.requests_against(target).await?.iter().filter(|a| a.asked_by == own) {
            let voices = dir.edition2_voices(&a.request).await.map_err(store)?;
            let asked = |st: &&Vec<u8>| ciris_persist::ask::rows::decode_statement(st).is_ok_and(|r| r.kid == asker.pen.kid);
            let Some(st) = voices.iter().find(asked) else { continue };
            let d = match voice_head {
                None => pr::claim_withdraw(&asker.pen, st, None, now_ms()),
                Some(h) => pr::claim_withdraw_voiced(&asker.pen, st, None, Some(h), &[], now_ms()),
            }
            .map_err(|e| write_failed("a removal request taken back", e))?;
            self.sign_put(asker, &d, "a removal request taken back").await?;
            n += 1;
        }
        Ok(n)
    }

    /// The copies of `key`'s occurrence given to contacts and to everybody are
    /// withdrawn: `key` is off the list, and nobody is to seal anything to it.
    ///
    /// # Errors
    /// The planner's read.
    pub(crate) async fn withdraw_copies_of(&self, person: &Writer, key: &str) -> Result<usize, Refusal> {
        use ciris_persist::ask::occurrence_plan::{plan_occurrences, OwedScope, PlannedDraft};
        let dir = self.engine.federation_directory();
        let plan = plan_occurrences(dir.as_ref(), &person.iss().to_owned(), &[])
            .await
            .map_err(|e| store(format!("plan_occurrences: {e}")))?;
        let record = self.person_record(person.iss()).await?.and_then(|r| RowId::of_statement(&r));
        let Some(record) = record else { return Err(Refusal::new(409, "rooms.person_record_not_held", person.iss().to_owned())) };
        let now = now_ms();
        let mut done = 0;
        for w in plan.withdrawals.iter().filter(|w| w.device == key && w.scope != OwedScope::SelfScope) {
            let head = w.heads.first().copied().unwrap_or(record.0);
            let cites = [record.0];
            let template = pr::Eviction {
                placement: pr::GrantPlacement::SelfScope,
                identity_key_id: person.iss(),
                occurrence_key_id: &w.device,
                author: None,
                for_key_id: None,
                revoked_at_ms: now,
                effective_at_ms: now,
                head: &head,
                further_heads: &[],
                cites: &cites,
                trusted_through: &[],
                asserted_at_ms: now,
            };
            let d = match w.draft(&person.pen, &template) {
                Ok(PlannedDraft::Addressed { draft, .. } | PlannedDraft::Row(draft)) => draft,
                Err(e) => {
                    tracing::warn!(key, scope = ?w.scope, error = %e, "device keys: the end of a copy could not be drafted");
                    continue;
                }
            };
            self.sign_put(person, &d, "identity:occurrence_revocation (a copy of a removed device's row)").await?;
            done += 1;
        }
        if done > 0 {
            tracing::info!(key, copies = done, "device keys: the copies of a removed key's row are withdrawn");
            self.wake().await;
        }
        Ok(done)
    }

    /// TEST ONLY: put a second key of this device on the person's list, as every
    /// version until 0.7.13 did on the device the person began with.
    ///
    /// # Errors
    /// The door's.
    #[doc(hidden)]
    pub async fn second_key_for_tests(&self, person: &Writer) -> Result<String, Refusal> {
        let dw = Writer::of(self.device_key(person.iss()).await?).await.map_err(store)?;
        let bpub = self.voices().await?.binding(person.iss()).await.map_err(store)?.public_key().as_bytes().to_vec();
        self.put_device_occurrence(person, &dw, &bpub, None, false).await?;
        Ok(dw.pen.iss)
    }
}

/// The note that the person's first key lives on this device.
pub(super) fn first_here(person: &str) -> String {
    format!("first_here/{person}")
}
