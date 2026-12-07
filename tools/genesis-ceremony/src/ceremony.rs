//! Steps 1 to 4 of `formal/ceremony/CEREMONY.md` section 3, in order, as a
//! state machine that refuses to run a step out of order or under the wrong
//! key:
//!
//! 1. each holder's `key:record` (`accord_holder`, no `valid_until`, the
//!    custody evidence);
//! 2. each seat's `key:record` (`node`, `valid_until` at most 365 days) and
//!    its `identity:occurrence` binding;
//! 3. each holder's pre-signed `accord:invoke:constitutional` halt, sealed;
//! 4. the genesis `ceg-genesis-bundle/2`, one statement per holder, minted
//!    only once every holder's halt of step 3 exists.
//!
//! The Constitution ruling of 2026-11-29 is enforced here, at mint:
//!
//! - every holder signs its halt and its bundle statement under its GENESIS
//!   key, the key its step-1 record holds (whose thumbprint is its identity
//!   reference); a statement under any other key is refused at mint;
//! - no holder key rotates beside an open bundle: the step-1 key of each
//!   holder is pinned until the bundle is minted;
//! - the halts are pre-signed under the keys the first bundle seats (the same
//!   pinned keys), and the bundle is minted only after all of them;
//! - a serve seat's binding carries a `tcp` dial hint and cites its own key
//!   record (in `refs.head` and `refs.also.cites`);
//! - no bundle reuses a spent recovery commitment: every commitment is fresh,
//!   distinct, over no signing key, and not among the prior commitments the
//!   caller supplies;
//! - the seat's X-Wing keys stand at the top level of its
//!   `identity:occurrence` payload (never inside `transport_destination`),
//!   `device_class` `server`, and `identity_key_id` = `occurrence_key_id` =
//!   `author` = CWT `sub` = the seat's identity reference.
//!
//! "A grant names ONE duty" belongs to the owner-bindings and community
//! records of steps 9 and 10, which this tool does not mint.

use std::collections::{BTreeMap, BTreeSet};

use crate::cose;
use crate::signer::CeremonySigner;
use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::accord_halt::{ACCORD_ROW_TYPE, FAMILY_CONSTITUTIONAL};
use ciris_verify_core::edition2::fedcode::Hint;
use ciris_verify_core::edition2::genesis::{
    BINDING_FAMILY, GENESIS_BUNDLE_TYP, REQUIRED_SCOPE, SEAT_DEVICE_CLASS, XWING_PK_M_LEN, XWING_PUBKEY_LEN,
};
use ciris_verify_core::edition2::keys::{KEY_RECORD_FAMILY, KEY_RECORD_MAX_SECS};
use ciris_verify_core::edition2::recovery::recovery_commitment;
use ciris_verify_core::edition2::{
    cose_key, dial_hints_value, has_tcp_hint, hash_digest_value, identity_ref_thumbprint, object_id, row_id,
    row_ref, thumbprint, Digest32,
};

/// The scopes only an owner grants (CC 4.4.3.19): never in a charter.
pub const OWNER_ONLY_SCOPES: [&str; 3] = [
    "infra:network_presence",
    "infra:hold_community_membership",
    "infra:hold_family_membership",
];

/// A refusal at mint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyError(pub String);

impl core::fmt::Display for CeremonyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CeremonyError {}

fn err<T>(s: impl Into<String>) -> Result<T, CeremonyError> {
    Err(CeremonyError(s.into()))
}

/// The terms every holder agrees before anything is signed (`ceremony.json`,
/// `terms.json`).
#[derive(Debug, Clone)]
pub struct Terms {
    /// The lineage's name, `family_key_id` (= `accord_root` = every halt's and
    /// voice's CWT `sub`).
    pub family_key_id: String,
    /// The one instant every statement carries as `asserted_at`, ms.
    pub t0_ms: u64,
    /// The charter's scope set.
    pub scope: Vec<String>,
    /// The charter's `halt_fuse_secs`.
    pub halt_fuse_secs: u32,
    /// How long a pre-signed halt stays valid: `valid_until = t0 + this`.
    pub halt_validity_ms: u64,
    /// How long a seat's key record lives: `valid_until = t0 + this`, at most
    /// 365 days.
    pub seat_validity_ms: u64,
    /// Recovery commitments any earlier bundle carried (spent or not): none
    /// may return.
    pub prior_commitments: BTreeSet<Digest32>,
}

/// A holder, by name, with its signer and the public half of its recovery key.
pub struct HolderInput<'a> {
    /// The holder's name (A1, B1, ...): a label of the package, never signed.
    pub name: String,
    /// The holder's genesis key.
    pub signer: &'a dyn CeremonySigner,
    /// The holder's one recovery key (public half only; its private half never
    /// comes near the ceremony machine).
    pub recovery_key: CompositePublicKey,
}

/// A seat's public transport material (`<name>.transport.json`).
#[derive(Debug, Clone)]
pub struct Transport {
    /// `transport_destination.app_name`.
    pub app_name: String,
    /// `transport_destination.aspects`.
    pub aspects: Vec<String>,
    /// The Reticulum X25519 key.
    pub reticulum_x25519_pubkey: [u8; 32],
    /// The Reticulum Ed25519 key.
    pub reticulum_ed25519_pubkey: [u8; 32],
    /// `transit_xwing_pubkey`, `pk_M ‖ pk_X`.
    pub transit_xwing_pubkey: Vec<u8>,
    /// `onion_hop_xwing_pubkey`, `pk_M ‖ pk_X`.
    pub onion_hop_xwing_pubkey: Vec<u8>,
}

impl Transport {
    /// The Reticulum destination hash: SHA-256 over the name hash (first 10
    /// bytes of SHA-256 of `app_name.aspect...`) and the identity hash (first
    /// 16 bytes of SHA-256 of `x25519 ‖ ed25519`), first 16 bytes.
    #[must_use]
    pub fn destination_hash(&self) -> [u8; 16] {
        use sha2::{Digest, Sha256};
        let mut name = self.app_name.clone();
        for a in &self.aspects {
            name.push('.');
            name.push_str(a);
        }
        let nh = Sha256::digest(name.as_bytes());
        let mut id = Sha256::new();
        id.update(self.reticulum_x25519_pubkey);
        id.update(self.reticulum_ed25519_pubkey);
        let ih = id.finalize();
        let mut h = Sha256::new();
        h.update(&nh[..10]);
        h.update(&ih[..16]);
        let d = h.finalize();
        d[..16].try_into().expect("16")
    }
}

/// A serve seat.
pub struct SeatInput<'a> {
    /// The seat's name (canonical-1, ...): a label of the package.
    pub name: String,
    /// The seat's node key, held by its operator, offline.
    pub signer: &'a dyn CeremonySigner,
    /// Its transport keys.
    pub transport: Transport,
    /// Its dial hints, most preferred first; at least one `tcp`.
    pub dial_hints: Vec<Hint>,
}

/// One minted statement.
#[derive(Debug, Clone)]
pub struct Statement {
    /// The CEREMONY.md step.
    pub step: u32,
    /// The trace's kind (`key:record`, `identity:occurrence`,
    /// `accord:invoke:constitutional`, `ceg-genesis-bundle/2`).
    pub kind: &'static str,
    /// Its index among its kind at its step.
    pub index: usize,
    /// The package file name.
    pub file: String,
    /// The signed bytes.
    pub bytes: Vec<u8>,
    /// Its row id (a row) or object id (a bundle voice).
    pub id: Digest32,
    /// Withheld from the public package (a pre-signed halt).
    pub withheld: bool,
}

/// Where the ceremony stands. Each step may run only from the stage before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Nothing signed.
    Open,
    /// Step 1 done.
    HolderRecords,
    /// Step 2 done.
    Seats,
    /// Step 3 done: every holder's halt sealed.
    Halts,
    /// Step 4 done: the bundle exists.
    Bundle,
}

/// A holder as step 1 pinned it.
#[derive(Debug, Clone)]
pub struct PinnedHolder {
    /// Name.
    pub name: String,
    /// Identity reference.
    pub identity_ref: String,
    /// The genesis key's thumbprint (pinned until the bundle is minted).
    pub kid: Digest32,
    /// Its key record's row id.
    pub record: Digest32,
    /// The charter's commitment over its recovery key.
    pub recovery_commitment: Digest32,
    /// The commitment over its signing key (the trace's
    /// `signing_key_commitments`).
    pub signing_key_commitment: Digest32,
}

/// A seat as step 2 placed it.
#[derive(Debug, Clone)]
pub struct PlacedSeat {
    /// Name.
    pub name: String,
    /// Identity reference.
    pub identity_ref: String,
    /// Its key's thumbprint.
    pub kid: Digest32,
    /// Its key record's row id.
    pub record: Digest32,
    /// Its binding's row id.
    pub binding: Digest32,
    /// The commitment over its signing key.
    pub signing_key_commitment: Digest32,
    /// Its transport keys.
    pub transport: Transport,
}

/// The ceremony.
pub struct Ceremony {
    terms: Terms,
    stage: Stage,
    holders: Vec<PinnedHolder>,
    seats: Vec<PlacedSeat>,
    halted: BTreeSet<String>,
    statements: Vec<Statement>,
    bundle_object_id: Option<Digest32>,
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// A set in the deterministic order (sorted by each element's encoding, no
/// duplicate).
fn cde_set(mut v: Vec<Value>) -> Result<Vec<Value>, CeremonyError> {
    v.sort_by_key(cde::encode);
    let enc: Vec<Vec<u8>> = v.iter().map(cde::encode).collect();
    if enc.windows(2).any(|w| w[0] == w[1]) {
        return err("a set repeats an element");
    }
    Ok(v)
}

fn row_id_of(bytes: &[u8], row_type: &str, family: &str, sub: &str, author: &str) -> Digest32 {
    let (_, payload, _) = cose::parts(bytes);
    row_id(row_type, family, sub, Some(author), &payload)
}

impl Ceremony {
    /// Open a ceremony on agreed terms.
    ///
    /// # Errors
    /// Terms the bundle's payload rule or the charter rules refuse.
    pub fn open(terms: Terms) -> Result<Self, CeremonyError> {
        if terms.family_key_id.is_empty() {
            return err("family_key_id is empty");
        }
        for r in REQUIRED_SCOPE {
            if !terms.scope.iter().any(|s| s == r) {
                return err(format!("the charter's scope lacks {r}"));
            }
        }
        for s in &terms.scope {
            if OWNER_ONLY_SCOPES.contains(&s.as_str()) {
                return err(format!("the charter carries {s}, which only an owner grants"));
            }
        }
        if terms.halt_fuse_secs == 0 {
            return err("halt_fuse_secs is zero");
        }
        if terms.halt_validity_ms == 0 {
            return err("a halt must be valid after its asserted_at");
        }
        if terms.seat_validity_ms == 0 || terms.seat_validity_ms > KEY_RECORD_MAX_SECS * 1000 {
            return err("a seat's key record ends within 365 days of its asserted_at, and after it");
        }
        Ok(Self {
            terms,
            stage: Stage::Open,
            holders: Vec::new(),
            seats: Vec::new(),
            halted: BTreeSet::new(),
            statements: Vec::new(),
            bundle_object_id: None,
        })
    }

    /// The stage.
    #[must_use]
    pub fn stage(&self) -> Stage {
        self.stage
    }

    /// The terms.
    #[must_use]
    pub fn terms(&self) -> &Terms {
        &self.terms
    }

    /// The holders, as step 1 pinned them.
    #[must_use]
    pub fn holders(&self) -> &[PinnedHolder] {
        &self.holders
    }

    /// The seats, as step 2 placed them.
    #[must_use]
    pub fn seats(&self) -> &[PlacedSeat] {
        &self.seats
    }

    /// Every statement minted, in ceremony order.
    #[must_use]
    pub fn statements(&self) -> &[Statement] {
        &self.statements
    }

    /// The bundle's object id, once step 4 ran.
    #[must_use]
    pub fn bundle_object_id(&self) -> Option<Digest32> {
        self.bundle_object_id
    }

    fn expect_stage(&self, want: Stage, step: &str) -> Result<(), CeremonyError> {
        if self.stage != want {
            return err(format!("{step} runs only after {want:?}; the ceremony is at {:?}", self.stage));
        }
        Ok(())
    }

    /// The holder `signer` must be: its step-1 key, unrotated.
    fn pinned(&self, signer: &dyn CeremonySigner) -> Result<&PinnedHolder, CeremonyError> {
        let ir = signer.identity_ref();
        let Some(h) = self.holders.iter().find(|h| h.identity_ref == ir) else {
            return err("a key that is no holder of step 1 (a rotated or foreign key seats nobody)");
        };
        if h.kid != signer.kid() || identity_ref_thumbprint(&ir) != Some(h.kid) {
            return err(format!("holder {} signs under a key other than its genesis key", h.name));
        }
        Ok(h)
    }

    /// Step 1: each holder's own `key:record`.
    ///
    /// # Errors
    /// A custody that cannot be seated, a repeated holder, or a recovery
    /// commitment that is spent, shared, or over a signing key.
    pub fn step1_holder_records(&mut self, holders: &[HolderInput<'_>]) -> Result<(), CeremonyError> {
        self.expect_stage(Stage::Open, "step 1")?;
        if holders.len() < 2 {
            return err("a genesis needs at least two holders");
        }
        let t0 = self.terms.t0_ms;
        let mut commitments = BTreeSet::new();
        for (index, h) in holders.iter().enumerate() {
            let Some(c) = h.signer.custody() else {
                return err(format!("holder {} states no custody", h.name));
            };
            if c.pq_custody != "removable_offline" {
                return err(format!("holder {}: pq_custody {} (a seated holder is removable_offline)", h.name, c.pq_custody));
            }
            if c.hardware_class.is_empty() || c.chain.is_empty() {
                return err(format!("holder {}: no hardware class or no attestation chain", h.name));
            }
            let ir = h.signer.identity_ref();
            if self.holders.iter().any(|x| x.identity_ref == ir || x.name == h.name) {
                return err(format!("holder {} is listed twice", h.name));
            }
            let rc = recovery_commitment(core::slice::from_ref(&h.recovery_key));
            if thumbprint(&h.recovery_key) == h.signer.kid() {
                return err(format!("holder {}: the recovery key is the signing key", h.name));
            }
            if self.terms.prior_commitments.contains(&rc) {
                return err(format!("holder {}: the recovery commitment was carried by an earlier bundle", h.name));
            }
            if !commitments.insert(rc) {
                return err(format!("holder {}: shares a recovery commitment", h.name));
            }
            let payload = Value::Map(vec![
                (text("key"), cose_key(h.signer.public_key())),
                (text("author"), text(&ir)),
                (text("asserted_at"), Value::Uint(t0)),
                (text("identity_type"), Value::Array(vec![text("accord_holder")])),
                (
                    text("attestation_evidence"),
                    Value::Map(vec![
                        (
                            text("chain"),
                            Value::Array(c.chain.iter().map(|d| Value::Bytes(d.clone())).collect()),
                        ),
                        (text("pq_custody"), text(&c.pq_custody)),
                        (text("hardware_class"), text(&c.hardware_class)),
                    ]),
                ),
            ]);
            let bytes = cose::sign_row(h.signer, &ir, ACCORD_ROW_TYPE, KEY_RECORD_FAMILY, &payload)
                .map_err(|e| CeremonyError(e.0))?;
            let id = row_id_of(&bytes, ACCORD_ROW_TYPE, KEY_RECORD_FAMILY, &ir, &ir);
            self.holders.push(PinnedHolder {
                name: h.name.clone(),
                identity_ref: ir,
                kid: h.signer.kid(),
                record: id,
                recovery_commitment: rc,
                signing_key_commitment: recovery_commitment(core::slice::from_ref(h.signer.public_key())),
            });
            self.statements.push(Statement {
                step: 1,
                kind: "key:record",
                index,
                file: format!("holder-record-{index}.cose"),
                bytes,
                id,
                withheld: false,
            });
        }
        self.stage = Stage::HolderRecords;
        Ok(())
    }

    /// Step 2: each seat's `key:record` and its `identity:occurrence` binding,
    /// both signed by the seat's own key, offline.
    ///
    /// # Errors
    /// A seat with no tcp hint, X-Wing keys off their length or reused, a seat
    /// that is also a holder, or a recovery commitment over a seat's key.
    pub fn step2_seats(&mut self, seats: &[SeatInput<'_>]) -> Result<(), CeremonyError> {
        self.expect_stage(Stage::HolderRecords, "step 2")?;
        if seats.is_empty() {
            return err("a genesis needs at least one serve seat");
        }
        let t0 = self.terms.t0_ms;
        let valid_until = t0 + self.terms.seat_validity_ms;
        for (index, s) in seats.iter().enumerate() {
            let ir = s.signer.identity_ref();
            if self.holders.iter().any(|h| h.identity_ref == ir) || self.seats.iter().any(|x| x.identity_ref == ir) {
                return err(format!("seat {}: its key is a holder's or another seat's", s.name));
            }
            if !has_tcp_hint(&s.dial_hints) {
                return err(format!("seat {}: no tcp dial hint (a fresh node holding only the genesis cannot dial it)", s.name));
            }
            let t = &s.transport;
            if t.transit_xwing_pubkey.len() != XWING_PUBKEY_LEN || t.onion_hop_xwing_pubkey.len() != XWING_PUBKEY_LEN {
                return err(format!("seat {}: an X-Wing key is not {XWING_PUBKEY_LEN} bytes", s.name));
            }
            let (tm, tx) = t.transit_xwing_pubkey.split_at(XWING_PK_M_LEN);
            let (om, ox) = t.onion_hop_xwing_pubkey.split_at(XWING_PK_M_LEN);
            if tm == om || tx == ox {
                return err(format!("seat {}: transit and onion-hop X-Wing keys share a half", s.name));
            }
            let ed = s.signer.public_key().ed25519_half();
            for other in [&t.reticulum_x25519_pubkey[..], &t.reticulum_ed25519_pubkey[..], &ed[..]] {
                if other == tx || other == ox {
                    return err(format!("seat {}: an X-Wing X25519 half repeats another key on the row", s.name));
                }
            }
            let skc = recovery_commitment(core::slice::from_ref(s.signer.public_key()));
            if self.holders.iter().any(|h| h.recovery_commitment == skc) {
                return err(format!("seat {}: a holder's recovery commitment commits to this seat's key", s.name));
            }

            // The seat's key record.
            let rec_payload = Value::Map(vec![
                (text("key"), cose_key(s.signer.public_key())),
                (text("author"), text(&ir)),
                (text("asserted_at"), Value::Uint(t0)),
                (text("valid_until"), Value::Uint(valid_until)),
                (text("identity_type"), Value::Array(vec![text("node")])),
            ]);
            let rec = cose::sign_row(s.signer, &ir, ACCORD_ROW_TYPE, KEY_RECORD_FAMILY, &rec_payload)
                .map_err(|e| CeremonyError(e.0))?;
            let rec_id = row_id_of(&rec, ACCORD_ROW_TYPE, KEY_RECORD_FAMILY, &ir, &ir);

            // Its binding: the seat's own occurrence, citing its own record.
            let hints = dial_hints_value(&s.dial_hints).map_err(|e| CeremonyError(format!("seat {}: dial hints {e:?}", s.name)))?;
            let aspects = cde_set(t.aspects.iter().map(|a| text(a)).collect())?;
            let bind_payload = Value::Map(vec![
                (
                    text("refs"),
                    Value::Map(vec![
                        (text("head"), row_ref(&rec_id)),
                        (text("also"), Value::Map(vec![(text("cites"), Value::Array(vec![row_ref(&rec_id)]))])),
                    ]),
                ),
                (text("author"), text(&ir)),
                (text("dial_hints"), hints),
                (text("asserted_at"), Value::Uint(t0)),
                (text("device_class"), text(SEAT_DEVICE_CLASS)),
                (text("identity_key_id"), text(&ir)),
                (text("occurrence_key_id"), text(&ir)),
                (text("transit_xwing_pubkey"), Value::Bytes(t.transit_xwing_pubkey.clone())),
                (
                    text("transport_destination"),
                    Value::Map(vec![
                        (text("aspects"), Value::Array(aspects)),
                        (text("app_name"), text(&t.app_name)),
                        (text("destination_hash"), Value::Bytes(t.destination_hash().to_vec())),
                        (text("reticulum_x25519_pubkey"), Value::Bytes(t.reticulum_x25519_pubkey.to_vec())),
                        (text("reticulum_ed25519_pubkey"), Value::Bytes(t.reticulum_ed25519_pubkey.to_vec())),
                    ]),
                ),
                (text("onion_hop_xwing_pubkey"), Value::Bytes(t.onion_hop_xwing_pubkey.clone())),
            ]);
            // `sub` = `occurrence_key_id` = `identity_key_id` = `author` = the seat.
            let bind = cose::sign_row(s.signer, &ir, ACCORD_ROW_TYPE, BINDING_FAMILY, &bind_payload)
                .map_err(|e| CeremonyError(e.0))?;
            let bind_id = row_id_of(&bind, ACCORD_ROW_TYPE, BINDING_FAMILY, &ir, &ir);

            self.seats.push(PlacedSeat {
                name: s.name.clone(),
                identity_ref: ir,
                kid: s.signer.kid(),
                record: rec_id,
                binding: bind_id,
                signing_key_commitment: skc,
                transport: t.clone(),
            });
            self.statements.push(Statement {
                step: 2,
                kind: "key:record",
                index,
                file: format!("seat-record-{index}.cose"),
                bytes: rec,
                id: rec_id,
                withheld: false,
            });
            self.statements.push(Statement {
                step: 2,
                kind: "identity:occurrence",
                index,
                file: format!("seat-binding-{index}.cose"),
                bytes: bind,
                id: bind_id,
                withheld: false,
            });
        }
        self.stage = Stage::Seats;
        Ok(())
    }

    /// Step 3: each holder's pre-signed halt (`accord:invoke:constitutional`),
    /// under its genesis key, sealed. `nonce` is 32 fresh random bytes per
    /// holder, drawn by the caller.
    ///
    /// # Errors
    /// A signer that is no holder of step 1 or not its genesis key, a holder
    /// that already halted, a repeated nonce.
    pub fn step3_halt(&mut self, signer: &dyn CeremonySigner, nonce: [u8; 32]) -> Result<(), CeremonyError> {
        if self.stage != Stage::Seats {
            return err(format!("step 3 runs only after step 2; the ceremony is at {:?}", self.stage));
        }
        let h = self.pinned(signer)?.clone();
        if self.halted.contains(&h.identity_ref) {
            return err(format!("holder {} already sealed its halt", h.name));
        }
        let t0 = self.terms.t0_ms;
        let fam = self.terms.family_key_id.clone();
        let payload = Value::Map(vec![
            (text("nonce"), Value::Bytes(nonce.to_vec())),
            (text("author"), text(&h.identity_ref)),
            (text("accord_root"), text(&fam)),
            (text("asserted_at"), Value::Uint(t0)),
            (text("valid_until"), Value::Uint(t0 + self.terms.halt_validity_ms)),
            (text("invocation_id"), text(&format!("genesis-halt-{}", h.name))),
        ]);
        for s in self.statements.iter().filter(|s| s.step == 3) {
            let (_, p, _) = cose::parts(&s.bytes);
            let p = cde::decode(&p).expect("minted");
            if p.get_text("nonce") == payload.get_text("nonce") {
                return err("two halts share a nonce");
            }
        }
        // The halt's `sub` is the accord's `family_key_id` (= `accord_root`).
        let bytes = cose::sign_row(signer, &fam, ACCORD_ROW_TYPE, FAMILY_CONSTITUTIONAL, &payload)
            .map_err(|e| CeremonyError(e.0))?;
        let id = row_id_of(&bytes, ACCORD_ROW_TYPE, FAMILY_CONSTITUTIONAL, &fam, &h.identity_ref);
        let index = self.holders.iter().position(|x| x.identity_ref == h.identity_ref).expect("pinned");
        self.halted.insert(h.identity_ref.clone());
        self.statements.push(Statement {
            step: 3,
            kind: "accord:invoke:constitutional",
            index,
            file: format!("halt-SEALED-{index}.cose"),
            bytes,
            id,
            withheld: true,
        });
        if self.halted.len() == self.holders.len() {
            // Keep the halts in holder order.
            self.statements.sort_by_key(|s| (s.step, if s.step == 3 { s.index } else { 0 }));
            self.stage = Stage::Halts;
        }
        Ok(())
    }

    /// The bundle's payload (CC 2.6.1.11): version 1, no `prev`, the holders
    /// and seats of steps 1 and 2 as sets, every record and binding in
    /// `refs.also.cites`, and the charter with one fresh recovery commitment
    /// per holder.
    ///
    /// # Errors
    /// Only once every halt of step 3 exists (CEREMONY.md: step 4 is published
    /// only once step 3 exists for every holder).
    pub fn bundle_payload(&self) -> Result<Value, CeremonyError> {
        if self.stage < Stage::Halts {
            return err("the bundle is minted only once every holder's halt is sealed");
        }
        let mut cites: Vec<Value> = self.holders.iter().map(|h| row_ref(&h.record)).collect();
        for s in &self.seats {
            cites.push(row_ref(&s.record));
            cites.push(row_ref(&s.binding));
        }
        let cites = cde_set(cites)?;
        let holders = cde_set(self.holders.iter().map(|h| text(&h.identity_ref)).collect())?;
        let serve = cde_set(self.seats.iter().map(|s| text(&s.identity_ref)).collect())?;
        let scope = cde_set(self.terms.scope.iter().map(|s| text(s)).collect())?;
        let rc: BTreeMap<String, Digest32> =
            self.holders.iter().map(|h| (h.identity_ref.clone(), h.recovery_commitment)).collect();
        // No commitment over a signing key the bundle seats.
        let signing: BTreeSet<Digest32> = self
            .holders
            .iter()
            .map(|h| h.signing_key_commitment)
            .chain(self.seats.iter().map(|s| s.signing_key_commitment))
            .collect();
        if rc.values().any(|c| signing.contains(c)) {
            return err("a recovery commitment commits to a signing key the bundle seats");
        }
        Ok(Value::Map(vec![
            (text("refs"), Value::Map(vec![(text("also"), Value::Map(vec![(text("cites"), Value::Array(cites))]))])),
            (
                text("charter"),
                Value::Map(vec![
                    (text("scope"), Value::Array(scope)),
                    (text("halt_fuse_secs"), Value::Uint(u64::from(self.terms.halt_fuse_secs))),
                    (
                        text("recovery_commitments"),
                        Value::Map(rc.iter().map(|(k, v)| (text(k), hash_digest_value(v))).collect()),
                    ),
                ]),
            ),
            (text("holders"), Value::Array(holders)),
            (text("version"), Value::Uint(1)),
            (text("asserted_at"), Value::Uint(self.terms.t0_ms)),
            (text("serve_nodes"), Value::Array(serve)),
            (text("family_key_id"), text(&self.terms.family_key_id)),
        ]))
    }

    /// Step 4: one holder's statement over the bundle, under its genesis key.
    /// Every holder signs the one payload ([`Self::bundle_payload`]).
    ///
    /// # Errors
    /// Before every halt exists; a signer that is no holder or not its genesis
    /// key; a holder that already signed.
    pub fn step4_voice(&mut self, signer: &dyn CeremonySigner) -> Result<(), CeremonyError> {
        if self.stage != Stage::Halts {
            return err(format!("step 4 runs only after every halt is sealed; the ceremony is at {:?}", self.stage));
        }
        let h = self.pinned(signer)?.clone();
        let index = self.holders.iter().position(|x| x.identity_ref == h.identity_ref).expect("pinned");
        if self.statements.iter().any(|s| s.step == 4 && s.index == index) {
            return err(format!("holder {} already signed the bundle", h.name));
        }
        let payload = self.bundle_payload()?;
        let pb = cde::encode(&payload);
        let oid = object_id(GENESIS_BUNDLE_TYP, None, &pb);
        let bytes = cose::sign_object(
            signer,
            GENESIS_BUNDLE_TYP,
            &self.terms.family_key_id,
            self.terms.t0_ms / 1000,
            &payload,
        )
        .map_err(|e| CeremonyError(e.0))?;
        self.statements.push(Statement {
            step: 4,
            kind: GENESIS_BUNDLE_TYP,
            index,
            file: format!("voice-{index}.cose"),
            bytes,
            id: oid,
            withheld: false,
        });
        self.bundle_object_id = Some(oid);
        let voices = self.statements.iter().filter(|s| s.step == 4).count();
        if voices == self.holders.len() {
            self.statements.sort_by_key(|s| (s.step, if s.step >= 3 { s.index } else { 0 }));
            self.stage = Stage::Bundle;
        }
        Ok(())
    }

    /// The rows the bundle names, by row id (for the reader's `rows`).
    #[must_use]
    pub fn named_rows(&self) -> BTreeMap<Digest32, Vec<u8>> {
        self.statements
            .iter()
            .filter(|s| s.step <= 2)
            .map(|s| (s.id, s.bytes.clone()))
            .collect()
    }

    /// The bundle's statements.
    #[must_use]
    pub fn voices(&self) -> Vec<Vec<u8>> {
        self.statements.iter().filter(|s| s.step == 4).map(|s| s.bytes.clone()).collect()
    }

    /// The pre-signed halts.
    #[must_use]
    pub fn halts(&self) -> Vec<Vec<u8>> {
        self.statements.iter().filter(|s| s.step == 3).map(|s| s.bytes.clone()).collect()
    }
}
