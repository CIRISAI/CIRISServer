//! A successor written by `amend`, opened again for a holder to sign
//! (`sign-amend`) and for anyone to check (`check-amend`).
//!
//! A holder signs an object that moves the trust root, so nothing in the
//! directory is taken on trust. [`open`] reads the predecessor through Verify
//! under the attestation roots and the holders' thumbprints, reads each added
//! seat's own two statements, REBUILDS the payload from those alone, and
//! refuses the directory unless its payload is that payload byte for byte.
//! What [`summary`] prints is therefore everything the successor changes.

use std::collections::BTreeMap;
use std::path::Path;

use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::genesis::{
    read_genesis_bundles, Anchor, GenesisInput, GenesisPlacement, GenesisVerdict, Predecessor, GENESIS_BUNDLE_TYP,
};
use ciris_verify_core::edition2::fedcode::Hint;
use ciris_verify_core::edition2::{identity_ref_thumbprint, object_id, read_dial_hints, Digest32};
use ciris_verify_core::trust_anchor_store::TrustAnchorStore;

use crate::amend::{count_needed, sign_payload, successor_payload_seating, NewSeat};
use crate::draft::utc;
use crate::package;
use crate::signer::CeremonySigner;

/// The unsigned payload's file name.
pub const PAYLOAD: &str = "successor-payload.cbor";

/// A predecessor package, read Valid through Verify.
pub struct Pred {
    /// Its placement.
    pub placement: GenesisPlacement,
    /// The rows it names.
    pub rows: BTreeMap<Digest32, Vec<u8>>,
}

/// Read a predecessor package under `roots` and the holders' thumbprints in
/// its `terms.json`.
///
/// # Errors
/// I/O, or any reading but Valid.
pub fn read_predecessor(dir: &Path, roots: &TrustAnchorStore) -> Result<Pred, String> {
    let loaded = package::load(dir)?;
    let kids = loaded.terms["holders"]
        .as_array()
        .ok_or("terms.json: no holders")?
        .iter()
        .map(|h| h["identity_ref"].as_str().and_then(identity_ref_thumbprint).ok_or("terms.json: a holder's identity_ref"))
        .collect::<Result<_, _>>()?;
    let anchor = Anchor::Thumbprints(kids);
    let r = read_genesis_bundles(&GenesisInput {
        statements: &loaded.voices,
        rows: &loaded.rows,
        anchor: Some(&anchor),
        predecessors: &[],
        attestation_roots: roots,
    });
    match r.bundles.as_slice() {
        [b] => match &b.verdict {
            GenesisVerdict::Valid(p) => Ok(Pred { placement: (**p).clone(), rows: loaded.rows }),
            other => Err(format!("the predecessor is not Valid: {other:?}")),
        },
        _ => Err(format!("{} bundles in the predecessor package", r.bundles.len())),
    }
}

/// A seat as the node's `seat-drafts` answer gives it (JSON with
/// `record.statement` and `binding.statement`, hex), read by [`NewSeat::read`].
///
/// # Errors
/// I/O, a malformed answer, or rows that cannot be seated.
pub fn read_seat_answer(path: &Path) -> Result<NewSeat, String> {
    let name = path.display();
    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(path).map_err(|e| format!("{name}: {e}"))?)
        .map_err(|e| format!("{name}: {e}"))?;
    let st = |k: &str| -> Result<Vec<u8>, String> {
        hex::decode(j[k]["statement"].as_str().ok_or(format!("{name}: no {k}.statement"))?).map_err(|e| format!("{name}: {k}: {e}"))
    };
    let seat = NewSeat::read(&st("record")?, &st("binding")?).map_err(|e| format!("{name}: {e}"))?;
    if j["seat"].as_str().is_some_and(|s| s != seat.identity_ref) {
        return Err(format!("{name}: its rows are {}'s, not the seat it names", seat.identity_ref));
    }
    Ok(seat)
}

/// Write an unsigned successor: its payload, its terms, and each added seat's
/// two rows.
///
/// # Errors
/// The directory already holds one; a payload rule; I/O.
pub fn write(dir: &Path, pred: &GenesisPlacement, add_scope: &[String], seats: &[NewSeat], t1_ms: u64) -> Result<Digest32, String> {
    if dir.join(PAYLOAD).exists() || dir.join("successor-terms.json").exists() {
        return Err(format!("{} already holds a successor; it is not overwritten", dir.display()));
    }
    let payload = successor_payload_seating(pred, add_scope, seats, t1_ms)?;
    let bytes = cde::encode(&payload);
    let oid = object_id(GENESIS_BUNDLE_TYP, None, &bytes);
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    std::fs::create_dir_all(dir).map_err(io)?;
    for (i, s) in seats.iter().enumerate() {
        std::fs::write(dir.join(format!("seat-record-added-{i}.cose")), &s.record.1).map_err(io)?;
        std::fs::write(dir.join(format!("seat-binding-added-{i}.cose")), &s.binding.1).map_err(io)?;
    }
    let terms = serde_json::json!({
        "prev": hex::encode(pred.object_id),
        "version": pred.version + 1,
        "family_key_id": pred.family_key_id,
        "asserted_at_ms": t1_ms,
        "bundle_object_id": hex::encode(oid),
        "count": {"holders": pred.holders.len(), "needed": count_needed(pred)},
        "payload": package::json_of(&payload),
        "signed": false,
    });
    std::fs::write(dir.join("successor-terms.json"), serde_json::to_string_pretty(&terms).expect("json") + "\n").map_err(io)?;
    std::fs::write(dir.join(PAYLOAD), &bytes).map_err(io)?;
    Ok(oid)
}

/// A successor opened for signing or checking.
pub struct Successor {
    /// The payload.
    pub payload: Value,
    /// Its object id.
    pub object_id: Digest32,
    /// `asserted_at`.
    pub t1_ms: u64,
    /// The scopes it adds.
    pub added_scope: Vec<String>,
    /// The seats it adds.
    pub seats: Vec<NewSeat>,
}

fn files(dir: &Path, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).map_err(io)? {
        let p = e.map_err(io)?.path();
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if name.starts_with(prefix) && name.ends_with(".cose") {
            out.push((name, std::fs::read(&p).map_err(io)?));
        }
    }
    out.sort();
    Ok(out)
}

/// Open the successor in `dir` over `pred` (the module header's rule).
///
/// # Errors
/// I/O; a seat whose rows cannot be seated; a payload that is not exactly the
/// predecessor's plus the added scopes and seats.
pub fn open(dir: &Path, pred: &GenesisPlacement) -> Result<Successor, String> {
    let bytes = std::fs::read(dir.join(PAYLOAD)).map_err(|e| format!("{}: {e}", dir.join(PAYLOAD).display()))?;
    let payload = cde::decode(&bytes).map_err(|e| format!("the payload does not decode: {e:?}"))?;
    let t1_ms = payload.get_text("asserted_at").and_then(Value::as_u64).ok_or("the payload has no asserted_at")?;
    let added_scope: Vec<String> = payload
        .get_text("charter")
        .and_then(|c| c.get_text("scope"))
        .and_then(Value::as_array)
        .ok_or("the payload has no charter scope")?
        .iter()
        .filter_map(Value::as_text)
        .filter(|s| !pred.charter.scope.iter().any(|p| p == s))
        .map(str::to_owned)
        .collect();
    let (records, bindings) = (files(dir, "seat-record-added-")?, files(dir, "seat-binding-added-")?);
    if records.len() != bindings.len() {
        return Err(format!("{} added records and {} added bindings", records.len(), bindings.len()));
    }
    let seats = records
        .iter()
        .zip(&bindings)
        .map(|((n, r), (_, b))| NewSeat::read(r, b).map_err(|e| format!("{n}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    if cde::encode(&successor_payload_seating(pred, &added_scope, &seats, t1_ms)?) != bytes {
        return Err("the payload is not the predecessor's plus the added scopes and seats: nothing to sign".into());
    }
    Ok(Successor { object_id: object_id(GENESIS_BUNDLE_TYP, None, &bytes), payload, t1_ms, added_scope, seats })
}

/// The successor as a holder reads it before signing.
#[must_use]
pub fn summary(s: &Successor, pred: &GenesisPlacement) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let _ = writeln!(o, "  trust root    {}", pred.family_key_id);
    let _ = writeln!(o, "  replaces      version {}, {}", pred.version, hex::encode(pred.object_id));
    let _ = writeln!(o, "  with          version {}, {}", pred.version + 1, hex::encode(s.object_id));
    let _ = writeln!(o, "  dated         {}", utc(s.t1_ms));
    let _ = writeln!(o, "  needs         {} of {} holders", count_needed(pred), pred.holders.len());
    let _ = writeln!(o, "  holders, recovery commitments and existing servers: unchanged");
    for c in &s.added_scope {
        let _ = writeln!(o, "  ADDS SCOPE    {c}");
    }
    for n in &s.seats {
        let _ = writeln!(o, "  ADDS SERVER   {}", n.identity_ref);
        let _ = writeln!(o, "    ed25519     {}", hex::encode(n.key.ed25519_half()));
        let _ = writeln!(o, "    key until   {}", utc(n.record.2));
        let _ = writeln!(o, "    record row  {}", hex::encode(n.record.0));
        let _ = writeln!(o, "    binding row {}", hex::encode(n.binding.0));
        for h in hints(&n.binding_payload) {
            let _ = writeln!(o, "    reached at  {h}");
        }
    }
    o
}

/// The binding's dial hints as text, most preferred first.
#[must_use]
pub fn hints(binding_payload: &Value) -> Vec<String> {
    fn find<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Map(m) => m.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, x)| x).or_else(|| m.iter().find_map(|(_, x)| find(x, key))),
            Value::Array(a) => a.iter().find_map(|x| find(x, key)),
            Value::Tag(_, i) => find(i, key),
            _ => None,
        }
    }
    let Some(a) = find(binding_payload, "dial_hints").and_then(Value::as_array) else { return vec!["(none readable)".into()] };
    let whole = Value::Array(a.to_vec());
    match read_dial_hints(&whole) {
        Ok(hs) => hs.iter().map(hint_text).collect(),
        Err(e) => vec![format!("(not readable: {e:?}) {}", package::json_of(&whole))],
    }
}

/// One dial hint as a holder reads it: the address it dials.
fn hint_text(h: &Hint) -> String {
    let at = |host: &str, port: u16| if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    match h {
        Hint::Tcp { host, port } => format!("tcp {}", at(host, *port)),
        Hint::Udp { host, port } => format!("udp {}", at(host, *port)),
        Hint::Http { url } => url.clone(),
        other => format!("{other:?}"),
    }
}

/// Sign the successor as one holder of the predecessor, under the key it
/// seats. The statement is read back through Verify before it is returned.
///
/// # Errors
/// A signer the predecessor does not seat; the signer's error; Verify refusing it.
pub fn voice(s: &Successor, pred: &Pred, signer: &dyn CeremonySigner, roots: &TrustAnchorStore) -> Result<Vec<u8>, String> {
    let ir = signer.identity_ref();
    if !pred.placement.holders.iter().any(|h| h.identity_ref == ir && h.kid == signer.kid()) {
        return Err(format!("{ir} is no holder the trust root in force seats at this key: nothing signed"));
    }
    let st = sign_payload(&pred.placement.family_key_id, &s.payload, &[signer])?.remove(0);
    match verdict(s, pred, std::slice::from_ref(&st), roots)? {
        GenesisVerdict::Valid(_) => Ok(st),
        // One voice of several: held, short of the count, and nothing else wrong.
        GenesisVerdict::Nothing(i) if i.token() == "genesis_bundle_count_unmet" => Ok(st),
        other => Err(format!("Verify refuses the signed successor: {other:?}")),
    }
}

/// Verify's reading of the successor under `voices`.
///
/// # Errors
/// A voice refused, or over another object.
pub fn verdict(s: &Successor, pred: &Pred, voices: &[Vec<u8>], roots: &TrustAnchorStore) -> Result<GenesisVerdict, String> {
    let mut rows = pred.rows.clone();
    for n in &s.seats {
        rows.insert(n.record.0, n.record.1.clone());
        rows.insert(n.binding.0, n.binding.1.clone());
    }
    let preds = [Predecessor::Valid(&pred.placement)];
    let r = read_genesis_bundles(&GenesisInput { statements: voices, rows: &rows, anchor: None, predecessors: &preds, attestation_roots: roots });
    if !r.refused.is_empty() {
        return Err(format!("voices refused: {:?}", r.refused));
    }
    let [b] = r.bundles.as_slice() else { return Err(format!("the voices are over {} bundles, not one", r.bundles.len())) };
    if !b.refused.is_empty() {
        return Err(format!("voices refused: {:?}", b.refused));
    }
    if b.object_id != s.object_id {
        return Err("the voices are over another successor".into());
    }
    Ok(b.verdict.clone())
}

/// The voices written in `dir`.
///
/// # Errors
/// I/O.
pub fn voices(dir: &Path) -> Result<Vec<Vec<u8>>, String> {
    Ok(files(dir, "voice-")?.into_iter().map(|(_, b)| b).collect())
}

/// Check the signed successor: Valid, with exactly the predecessor's seats
/// and the added ones. Answers its placement and every statement a node
/// imports (`POST /v1/trust-root/import`): the added rows, then the voices.
///
/// # Errors
/// Any reading but Valid.
pub fn check(dir: &Path, pred: &Pred, roots: &TrustAnchorStore) -> Result<(GenesisPlacement, Vec<Vec<u8>>), String> {
    let s = open(dir, &pred.placement)?;
    let voices = voices(dir)?;
    if voices.is_empty() {
        return Err("no holder has signed yet".into());
    }
    let p = match verdict(&s, pred, &voices, roots)? {
        GenesisVerdict::Valid(p) => *p,
        GenesisVerdict::Nothing(i) if i.token() == "genesis_bundle_count_unmet" => {
            return Err(format!("{} signed; {} of {} holders are needed", voices.len(), count_needed(&pred.placement), pred.placement.holders.len()))
        },
        other => return Err(format!("the successor is not Valid: {other:?}")),
    };
    let mut want: Vec<String> = pred.placement.seats.iter().map(|x| x.identity_ref.clone()).chain(s.seats.iter().map(|x| x.identity_ref.clone())).collect();
    let mut got: Vec<String> = p.seats.iter().map(|x| x.identity_ref.clone()).collect();
    want.sort();
    got.sort();
    if want != got {
        return Err(format!("Verify seats {got:?}, not {want:?}"));
    }
    let mut out: Vec<Vec<u8>> = s.seats.iter().flat_map(|n| [n.record.1.clone(), n.binding.1.clone()]).collect();
    out.extend(voices);
    Ok((p, out))
}
