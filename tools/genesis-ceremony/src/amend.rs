//! An amend: a later bundle over a predecessor (CC 2.6.1.11; CC 3.2 "What
//! moves the head"), here one that changes the charter only.
//!
//! - it names the predecessor's object id in `refs.prev`, with `version` one
//!   greater and the same `family_key_id`;
//! - it seats the same holders at the same keys and the same seats at the same
//!   records and bindings, with the same recovery commitments: no holder
//!   rotates and no commitment changes in this step, so no added or
//!   re-committing holder's voice is owed;
//! - its statements are signed under the keys the predecessor seats;
//! - it counts at a strict majority of the PREDECESSOR's holders, read from
//!   the predecessor's Valid placement (never assumed);
//! - `refs.also.cites` names the predecessor's records and bindings again, so
//!   the bundle and the rows it names verify with no key from outside them.
//!
//! The charter change this tool makes is a scope addition. CC 3.2 "A chain
//! from a root grant" says the successor's charter "carries `sub_delegation`";
//! CIRISVerify v23.8.0's charter is a closed map with no such member (a
//! `sub_delegation` member is `genesis_bundle_schema`), so it is carried as
//! the scope string `sub_delegation` in `charter.scope`.

use std::collections::{BTreeMap, BTreeSet};

use crate::cose;
use crate::signer::CeremonySigner;
use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::accord_halt::{ACCORD_ROW_TYPE, FAMILY_CONSTITUTIONAL};
use ciris_verify_core::edition2::genesis::{
    read_genesis_bundles, GenesisInput, GenesisPlacement, GenesisVerdict, Predecessor, GENESIS_BUNDLE_TYP,
};
use ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY;
use ciris_verify_core::edition2::recovery::recovery_commitment;
use ciris_verify_core::edition2::{
    cose_key, hash_digest_value, object_id, row_id, row_ref, strict_majority, thumbprint, Digest32,
};
use ciris_verify_core::trust_anchor_store::TrustAnchorStore;

/// A holder the amend adds: its genesis key (which signs its own record, its
/// pre-signed halt and the amend) and the public half of its recovery key.
pub struct AddedHolder<'a> {
    /// Name (a package label).
    pub name: String,
    /// Its genesis key, with its custody evidence.
    pub signer: &'a dyn CeremonySigner,
    /// Its recovery key, public half.
    pub recovery_key: CompositePublicKey,
}

/// The change an amend makes. No holder's signing key changes in an amend
/// (no rotation in the same step); a holder is re-seated only by recovery or a
/// rotation bundle of its own, which this tool does not mint.
#[derive(Default)]
pub struct Changes<'a> {
    /// Scopes to add to the charter (for example `sub_delegation`).
    pub add_scope: Vec<String>,
    /// Holders (by identity reference) whose recovery commitment changes, with
    /// the public half of each one's new recovery key.
    pub recommit: Vec<(String, CompositePublicKey)>,
    /// Holders to add.
    pub add_holders: Vec<AddedHolder<'a>>,
    /// Serve nodes to seat, each by its own two signed rows.
    pub add_seats: Vec<NewSeat>,
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn set(mut v: Vec<Value>) -> Vec<Value> {
    v.sort_by_key(cde::encode);
    v.dedup();
    v
}

/// The count the predecessor's charter sets: a strict majority of ITS
/// holders, read from its placement. An added holder's voice is owed besides
/// and never counts toward it.
#[must_use]
pub fn count_needed(pred: &GenesisPlacement) -> usize {
    strict_majority(pred.holders.len())
}

/// A serve node a successor adds: the two rows the node signed on its own host
/// (`POST /v1/ceremony/pipeline/seat-drafts`), read by [`NewSeat::read`].
#[derive(Clone)]
pub struct NewSeat {
    /// The node's identity reference.
    pub identity_ref: String,
    /// Its composite public key.
    pub key: CompositePublicKey,
    /// Its `key:record`: row id, statement, and end (POSIX ms).
    pub record: (Digest32, Vec<u8>, u64),
    /// Its seat binding: row id and statement.
    pub binding: (Digest32, Vec<u8>),
    /// The binding's payload, for a person to read.
    pub binding_payload: Value,
}

impl NewSeat {
    /// Read a seat's two statements with no trust in who handed them over:
    /// the record is the node key's own and Valid under that key, the binding
    /// is one the bundle reader places (both X-Wing keys, at least one tcp
    /// hint, the record cited), and both state `cohort_scope` `federation`
    /// (only a lineage's first bundle places the rows it names, CC 2.1).
    ///
    /// # Errors
    /// The first of these that does not hold.
    pub fn read(record: &[u8], binding: &[u8]) -> Result<Self, String> {
        let of = |b: &[u8], what: &str| -> Result<(Digest32, Value), String> {
            let Ok(Value::Tag(18, inner)) = cde::decode(b) else { return Err(format!("the seat's {what} is not a COSE_Sign1")) };
            let p = inner.as_array().and_then(|a| a.get(2)).and_then(Value::as_bytes).ok_or(format!("the seat's {what} has no payload"))?;
            let v = cde::decode(p).map_err(|e| format!("the seat's {what}: {e:?}"))?;
            if v.get_text("cohort_scope").and_then(Value::as_text) != Some("federation") {
                return Err(format!("the seat's {what} does not state cohort_scope federation: a later bundle cannot seat it"));
            }
            Ok((crate::package::row_id_of(b)?, v))
        };
        let (record_id, record_payload) = of(record, "key record")?;
        let (binding_id, binding_payload) = of(binding, "binding")?;
        let kr = ciris_persist::ceremony::check_key_record(record).map_err(|e| format!("the seat's key record: {e}"))?;
        let until = record_payload
            .get_text("valid_until")
            .and_then(Value::as_u64)
            .ok_or("the seat's key record has no valid_until")?;
        ciris_persist::ceremony::check_seat_binding(binding, &kr.key, &record_id).map_err(|e| format!("the seat's binding: {e}"))?;
        Ok(Self {
            identity_ref: ciris_persist::ceremony::identity_ref_of(&kr.key),
            key: kr.key,
            record: (record_id, record.to_vec(), until),
            binding: (binding_id, binding.to_vec()),
            binding_payload,
        })
    }
}

/// An added holder as the payload names it.
struct Added {
    identity_ref: String,
    record: Digest32,
    commitment: Digest32,
}

fn payload(
    pred: &GenesisPlacement,
    add_scope: &[String],
    recommit: &BTreeMap<String, Digest32>,
    added: &[Added],
    seats: &[NewSeat],
    t1_ms: u64,
) -> Result<Value, String> {
    if t1_ms <= pred.asserted_at {
        return Err("the successor's asserted_at must be later than its predecessor's".into());
    }
    let mut scope = pred.charter.scope.clone();
    for s in add_scope {
        if crate::ceremony::OWNER_ONLY_SCOPES.contains(&s.as_str()) {
            return Err(format!("{s} is a scope only an owner grants"));
        }
        if !scope.contains(s) {
            scope.push(s.clone());
        }
    }
    if scope == pred.charter.scope && recommit.is_empty() && added.is_empty() && seats.is_empty() {
        return Err("the amend changes nothing".into());
    }
    for s in &pred.seats {
        if s.valid_until <= t1_ms {
            return Err(format!("seat {}'s record ends before the successor's instant: re-seat it first", s.identity_ref));
        }
    }
    let mut serve: Vec<String> = pred.seats.iter().map(|s| s.identity_ref.clone()).collect();
    for s in seats {
        if serve.contains(&s.identity_ref) {
            return Err(format!("{} is already a seat", s.identity_ref));
        }
        if pred.holders.iter().any(|h| h.identity_ref == s.identity_ref) || added.iter().any(|a| a.identity_ref == s.identity_ref) {
            return Err(format!("{} is a holder; a holder is not a seat", s.identity_ref));
        }
        if s.record.2 <= t1_ms {
            return Err(format!("added seat {}'s record ends before the successor's instant", s.identity_ref));
        }
        serve.push(s.identity_ref.clone());
    }
    let mut cites: Vec<Value> = pred.holders.iter().map(|h| row_ref(&h.record)).collect();
    cites.extend(added.iter().map(|a| row_ref(&a.record)));
    for s in &pred.seats {
        cites.push(row_ref(&s.record));
        cites.push(row_ref(&s.binding));
    }
    for s in seats {
        cites.push(row_ref(&s.record.0));
        cites.push(row_ref(&s.binding.0));
    }
    for w in &pred.transparency_services {
        cites.push(row_ref(&w.record));
    }
    let c = &pred.charter;
    let mut rc: BTreeMap<String, Digest32> = c.recovery_commitments.clone();
    for (h, d) in recommit {
        rc.insert(h.clone(), *d);
    }
    for a in added {
        rc.insert(a.identity_ref.clone(), a.commitment);
    }
    let mut charter = vec![
        (text("scope"), Value::Array(set(scope.iter().map(|s| text(s)).collect()))),
        (text("recovery_commitments"), Value::Map(rc.iter().map(|(k, v)| (text(k), hash_digest_value(v))).collect())),
    ];
    for (k, v) in [
        ("halt_fuse_secs", c.halt_fuse_secs),
        ("attach_window_secs", c.attach_window_secs),
        ("receipt_cadence_secs", c.receipt_cadence_secs),
        ("receipt_quorum", c.receipt_quorum),
    ] {
        if let Some(n) = v {
            charter.push((text(k), Value::Uint(u64::from(n))));
        }
    }
    if !c.transparency_services.is_empty() {
        charter.push((
            text("transparency_services"),
            Value::Array(set(c.transparency_services.iter().map(|s| text(s)).collect())),
        ));
    }
    let mut holders: Vec<Value> = pred.holders.iter().map(|h| text(&h.identity_ref)).collect();
    holders.extend(added.iter().map(|a| text(&a.identity_ref)));
    Ok(Value::Map(vec![
        (
            text("refs"),
            Value::Map(vec![
                (text("prev"), row_ref(&pred.object_id)),
                (text("also"), Value::Map(vec![(text("cites"), Value::Array(set(cites)))])),
            ]),
        ),
        (text("charter"), Value::Map(charter)),
        (text("holders"), Value::Array(set(holders))),
        (text("version"), Value::Uint(u64::from(pred.version) + 1)),
        (text("asserted_at"), Value::Uint(t1_ms)),
        (text("serve_nodes"), Value::Array(set(serve.iter().map(|s| text(s)).collect()))),
        (text("family_key_id"), text(&pred.family_key_id)),
    ]))
}

/// The unsigned payload of a scope-only amend (the `amend` subcommand's).
///
/// # Errors
/// As [`mint`]'s payload rules.
pub fn successor_payload(pred: &GenesisPlacement, add_scope: &[String], t1_ms: u64) -> Result<Value, String> {
    successor_payload_seating(pred, add_scope, &[], t1_ms)
}

/// [`successor_payload`], also seating `seats`.
///
/// # Errors
/// As [`mint`]'s payload rules.
pub fn successor_payload_seating(pred: &GenesisPlacement, add_scope: &[String], seats: &[NewSeat], t1_ms: u64) -> Result<Value, String> {
    payload(pred, add_scope, &BTreeMap::new(), &[], seats, t1_ms)
}

/// A signed amend.
pub struct Amend {
    /// The payload.
    pub payload: Value,
    /// Its object id.
    pub object_id: Digest32,
    /// One statement per signer: the counting holders first, then each added holder.
    pub voices: Vec<Vec<u8>>,
    /// Their identity references, in `voices` order.
    pub signers: Vec<String>,
    /// Rows the amend adds and cites (each added holder's key record), by row id.
    pub rows: BTreeMap<Digest32, Vec<u8>>,
    /// Each added holder's pre-signed halt, sealed (never published).
    pub halts: Vec<Vec<u8>>,
}

/// Sign a payload under the given signers with no rule checked: a test
/// harness for showing that Verify itself refuses what [`mint`] refuses.
///
/// # Errors
/// A signer's failure.
#[doc(hidden)]
pub fn sign_payload(family_key_id: &str, payload: &Value, signers: &[&dyn CeremonySigner]) -> Result<Vec<Vec<u8>>, String> {
    let iat = payload.get_text("asserted_at").and_then(Value::as_u64).ok_or("asserted_at")? / 1000;
    signers
        .iter()
        .map(|s| cose::sign_object(*s, GENESIS_BUNDLE_TYP, family_key_id, iat, payload).map_err(|e| e.0))
        .collect()
}

/// Mint an amend over a Valid predecessor, enforcing at mint:
///
/// 1. the counting signers are holders the predecessor seats, each under the
///    key it seats (its genesis key: no rotation), at least a strict majority
///    of the predecessor's holders;
/// 2. a holder whose recovery commitment changes is among those signers;
/// 3. an added holder signs too, under the key its own new record holds, and
///    does not count toward (1);
/// 4. no successor of this predecessor is already known (`known`: the
///    `(prev, object id)` of every successor minted or seen): two successors
///    of one bundle are a fork, and only their shared charter stays in force.
///
/// Every new recovery commitment is fresh: never one the lineage named, never
/// shared, never over a signing key the bundle seats.
///
/// # Errors
/// The first rule broken.
#[allow(clippy::too_many_arguments)]
pub fn mint(
    pred: &GenesisPlacement,
    changes: &Changes<'_>,
    signers: &[&dyn CeremonySigner],
    t1_ms: u64,
    known: &[(Digest32, Digest32)],
    halt_validity_ms: u64,
    mut nonce: impl FnMut() -> [u8; 32],
) -> Result<Amend, String> {
    // (4)
    if let Some((_, other)) = known.iter().find(|(prev, _)| *prev == pred.object_id) {
        return Err(format!(
            "a successor of {} already exists ({}): a second one would fork the lineage",
            hex::encode(pred.object_id),
            hex::encode(other)
        ));
    }
    // (1) the counting signers.
    let mut counting: Vec<&dyn CeremonySigner> = Vec::new();
    let mut seen = BTreeSet::new();
    let added_refs: BTreeSet<String> = changes.add_holders.iter().map(|a| a.signer.identity_ref()).collect();
    for s in signers {
        let ir = s.identity_ref();
        if added_refs.contains(&ir) {
            return Err(format!("{ir} is an added holder: it signs as one, never toward the count"));
        }
        let Some(h) = pred.holders.iter().find(|h| h.identity_ref == ir) else {
            return Err(format!("{ir} is no holder the predecessor seats (no rotation beside an amend)"));
        };
        if h.kid != s.kid() {
            return Err(format!("{ir} signs under a key other than the one the predecessor seats"));
        }
        if !seen.insert(ir) {
            return Err("a holder signs twice".into());
        }
        counting.push(*s);
    }
    let need = count_needed(pred);
    if counting.len() < need {
        return Err(format!(
            "{} counting voices; a strict majority of the predecessor's {} holders is {need}",
            counting.len(),
            pred.holders.len()
        ));
    }

    // The commitments in force and every signing key the bundle will seat.
    let mut lineage: BTreeSet<Digest32> = pred.lineage_commitments.clone();
    lineage.extend(pred.spent_commitments.iter().copied());
    let mut signing: BTreeSet<Digest32> = pred.holders.iter().map(|h| recovery_commitment(core::slice::from_ref(&h.key))).collect();
    signing.extend(pred.seats.iter().map(|s| recovery_commitment(core::slice::from_ref(&s.key))));
    signing.extend(changes.add_holders.iter().map(|a| recovery_commitment(core::slice::from_ref(a.signer.public_key()))));
    let mut fresh = BTreeSet::new();
    let mut check_commitment = |who: &str, d: Digest32| -> Result<(), String> {
        if lineage.contains(&d) {
            return Err(format!("{who}: a recovery commitment this lineage already named never returns"));
        }
        if signing.contains(&d) {
            return Err(format!("{who}: the recovery commitment commits to a signing key the bundle seats"));
        }
        if !fresh.insert(d) {
            return Err(format!("{who}: shares a recovery commitment"));
        }
        Ok(())
    };

    // (2) re-commitments.
    let mut recommit = BTreeMap::new();
    for (h, key) in &changes.recommit {
        if pred.holders.iter().all(|x| &x.identity_ref != h) {
            return Err(format!("{h} is no holder of the predecessor"));
        }
        if !counting.iter().any(|s| &s.identity_ref() == h) {
            return Err(format!("{h}'s recovery commitment changes, so {h} must sign the amend"));
        }
        let d = recovery_commitment(core::slice::from_ref(key));
        check_commitment(h, d)?;
        recommit.insert(h.clone(), d);
    }

    // (3) added holders: each one's own record, halt and signature.
    let mut rows = BTreeMap::new();
    let mut halts = Vec::new();
    let mut added = Vec::new();
    for a in &changes.add_holders {
        let ir = a.signer.identity_ref();
        if pred.holders.iter().any(|h| h.identity_ref == ir) || pred.seats.iter().any(|s| s.identity_ref == ir) {
            return Err(format!("added holder {} is already seated", a.name));
        }
        let Some(c) = a.signer.custody() else { return Err(format!("added holder {} states no custody", a.name)) };
        if c.pq_custody != "removable_offline" || c.chain.is_empty() || c.hardware_class.is_empty() {
            return Err(format!("added holder {}: custody cannot be seated", a.name));
        }
        if thumbprint(&a.recovery_key) == a.signer.kid() {
            return Err(format!("added holder {}: the recovery key is the signing key", a.name));
        }
        let d = recovery_commitment(core::slice::from_ref(&a.recovery_key));
        check_commitment(&a.name, d)?;
        let rec = Value::Map(vec![
            (text("key"), cose_key(a.signer.public_key())),
            (text("author"), text(&ir)),
            (text("asserted_at"), Value::Uint(t1_ms)),
            // Only a lineage's FIRST bundle places the rows it names; a row a
            // later bundle adds states its own placement (CC 2.1, Verify
            // v23.16.0: `cohort_scope` refused when absent).
            (text("cohort_scope"), text("federation")),
            (text("identity_type"), Value::Array(vec![text("accord_holder")])),
            (
                text("attestation_evidence"),
                Value::Map(vec![
                    (text("chain"), Value::Array(c.chain.iter().map(|d| Value::Bytes(d.clone())).collect())),
                    (text("pq_custody"), text(&c.pq_custody)),
                    (text("hardware_class"), text(&c.hardware_class)),
                ]),
            ),
        ]);
        let bytes = cose::sign_row(a.signer, &ir, ACCORD_ROW_TYPE, KEY_RECORD_FAMILY, &rec).map_err(|e| e.0)?;
        let id = row_id(ACCORD_ROW_TYPE, KEY_RECORD_FAMILY, &ir, Some(&ir), &cde::encode(&rec));
        rows.insert(id, bytes);
        // Its halt, pre-signed before the amend that seats it.
        let halt = Value::Map(vec![
            (text("nonce"), Value::Bytes(nonce().to_vec())),
            (text("author"), text(&ir)),
            (text("accord_root"), text(&pred.family_key_id)),
            (text("asserted_at"), Value::Uint(t1_ms)),
            (text("valid_until"), Value::Uint(t1_ms + halt_validity_ms)),
            (text("invocation_id"), text(&format!("genesis-halt-{}", a.name))),
        ]);
        halts.push(
            cose::sign_row(a.signer, &pred.family_key_id, ACCORD_ROW_TYPE, FAMILY_CONSTITUTIONAL, &halt).map_err(|e| e.0)?,
        );
        added.push(Added { identity_ref: ir, record: id, commitment: d });
    }

    let p = payload(pred, &changes.add_scope, &recommit, &added, &changes.add_seats, t1_ms)?;
    for s in &changes.add_seats {
        rows.insert(s.record.0, s.record.1.clone());
        rows.insert(s.binding.0, s.binding.1.clone());
    }
    let mut all: Vec<&dyn CeremonySigner> = counting.clone();
    all.extend(changes.add_holders.iter().map(|a| a.signer));
    let voices = sign_payload(&pred.family_key_id, &p, &all)?;
    Ok(Amend {
        object_id: object_id(GENESIS_BUNDLE_TYP, None, &cde::encode(&p)),
        signers: all.iter().map(|s| s.identity_ref()).collect(),
        payload: p,
        voices,
        rows,
        halts,
    })
}

/// Read the amend through Verify over its predecessor: it must be Valid.
///
/// # Errors
/// What Verify answered instead.
pub fn check(
    amend: &Amend,
    pred: &GenesisPlacement,
    rows: &BTreeMap<Digest32, Vec<u8>>,
    roots: &TrustAnchorStore,
) -> Result<GenesisPlacement, String> {
    let preds = [Predecessor::Valid(pred)];
    let mut rows = rows.clone();
    rows.extend(amend.rows.iter().map(|(k, v)| (*k, v.clone())));
    let r = read_genesis_bundles(&GenesisInput {
        statements: &amend.voices,
        rows: &rows,
        anchor: None,
        predecessors: &preds,
        attestation_roots: roots,
    });
    if !r.refused.is_empty() {
        return Err(format!("statements refused: {:?}", r.refused));
    }
    let [b] = r.bundles.as_slice() else { return Err("not one bundle".into()) };
    if !b.refused.is_empty() {
        return Err(format!("amend statements refused: {:?}", b.refused));
    }
    match &b.verdict {
        GenesisVerdict::Valid(p) => Ok((**p).clone()),
        other => Err(format!("the amend is not Valid: {other:?}")),
    }
}

/// Write an amend's package: `voice-<i>.cose` (one per signing holder),
/// `terms.json` (with `prev`), `SHA256SUMS`. The rows it cites are the
/// predecessor package's own files.
///
/// # Errors
/// I/O.
pub fn write(dir: &std::path::Path, amend: &Amend, pred: &GenesisPlacement) -> std::io::Result<()> {
    use sha2::{Digest, Sha256};
    std::fs::create_dir_all(dir)?;
    let mut sums = BTreeMap::new();
    for (i, v) in amend.voices.iter().enumerate() {
        let name = format!("voice-{i}.cose");
        std::fs::write(dir.join(&name), v)?;
        sums.insert(name, hex::encode(Sha256::digest(v)));
    }
    for (i, b) in amend.rows.values().enumerate() {
        let name = format!("holder-record-added-{i}.cose");
        std::fs::write(dir.join(&name), b)?;
        sums.insert(name, hex::encode(Sha256::digest(b)));
    }
    if !amend.halts.is_empty() {
        let sealed = dir.join("sealed");
        std::fs::create_dir_all(&sealed)?;
        for (i, b) in amend.halts.iter().enumerate() {
            std::fs::write(sealed.join(format!("halt-SEALED-added-{i}.cose")), b)?;
        }
    }
    let p = &amend.payload;
    let scope: Vec<String> = p
        .get_text("charter")
        .and_then(|c| c.get_text("scope"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_text).map(str::to_owned).collect())
        .unwrap_or_default();
    let terms = serde_json::json!({
        "asserted_at_ms": p.get_text("asserted_at").and_then(Value::as_u64),
        "bundle_object_id": hex::encode(amend.object_id),
        "count": {"holders": pred.holders.len(), "needed": count_needed(pred), "signed": amend.signers},
        "family_key_id": pred.family_key_id,
        "prev": hex::encode(pred.object_id),
        "scope": scope,
        "version": pred.version + 1,
    });
    let mut s = serde_json::to_string_pretty(&terms).expect("json");
    s.push('\n');
    std::fs::write(dir.join("terms.json"), &s)?;
    sums.insert("terms.json".into(), hex::encode(Sha256::digest(s.as_bytes())));
    let mut out = String::new();
    for (n, h) in sums {
        out.push_str(&format!("{h}  {n}\n"));
    }
    std::fs::write(dir.join("SHA256SUMS"), out)
}
