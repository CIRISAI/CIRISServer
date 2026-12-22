//! `sign-draft` and `voice-draft`: an accord holder signs an edition-2 row
//! draft (persist's `Draft`, CC 2.6.1), and the further-voice draft of a
//! signed row is made for the next holder (CC 2.6.1.9).
//!
//! A draft is three byte strings: the protected header, the payload, and the
//! `Sig_structure` the signer signs. This module never trusts the third: it
//! recomputes `["Signature1", protected, b"", payload]` and refuses a draft
//! whose stated bytes differ, so what the holder is shown (decoded from the
//! payload and the header) is what is signed. The statement is assembled by
//! persist's own `Draft::assemble`, read back through Verify's
//! `verify_row_statement` under the signer's key, and refused unless Valid
//! and naming the draft's row.

use std::collections::BTreeMap;

use ciris_persist::ask::produce::{further_voice, Pen};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_id, sig_structure, verify_row_statement, Digest32, Verdict, VerifiedRow};

use crate::signer::CeremonySigner;

const H_KID: i64 = 4;
const H_CWT: i64 = 15;
const H_TYP: i64 = 16;
const H_ROW_TYPE: i64 = -70001;
const H_FAMILY: i64 = -70002;
const C_ISS: i64 = 1;
const C_SUB: i64 = 2;

/// What a draft's protected header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The key that is to sign (`kid`).
    pub kid: Digest32,
    /// The signer's identity reference (CWT `iss`).
    pub iss: String,
    /// The row's subject (CWT `sub`).
    pub sub: String,
    /// `typ`.
    pub typ: String,
    /// The row type (-70001).
    pub row_type: String,
    /// The family (-70002).
    pub family: String,
}

/// A draft as persist's `Draft::to_json` writes it:
/// `{"protected": hex, "payload": hex, "sig_structure": hex}`, or a node's
/// draft route's whole answer, `{"draft": {...}, ...}` (CIRISServer#1045: on
/// 2026-12-20 the tool took only the inner draft, as `ciris-server ceremony
/// sign-draft` already took both). Other members are ignored.
///
/// # Errors
/// Not JSON, or a member missing or not hex.
pub fn draft_of_json(text: &str) -> Result<Draft, String> {
    let outer: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("the draft is not JSON: {e}"))?;
    // The route's answer carries the draft under `draft`; the draft itself
    // has no such member. The bytes read are the same either way.
    let j = match outer.get("draft") {
        Some(inner) if inner.is_object() && outer.get("protected").is_none() => inner.clone(),
        _ => outer,
    };
    let member = |k: &str| -> Result<Vec<u8>, String> {
        let s = j[k].as_str().ok_or(format!("the draft has no {k}"))?;
        hex::decode(s).map_err(|_| format!("the draft's {k} is not hex"))
    };
    Ok(Draft { protected: member("protected")?, payload: member("payload")?, sig_structure: member("sig_structure")? })
}

/// The draft's JSON form, persist's own (`Draft::to_json`).
#[must_use]
pub fn json_of_draft(d: &Draft) -> String {
    serde_json::to_string_pretty(&d.to_json()).expect("json") + "\n"
}

/// Check a draft is one row draft whose `sig_structure` is its own, and read
/// its header.
///
/// # Errors
/// A `sig_structure` that is not `["Signature1", protected, b"", payload]`,
/// a header or payload that does not decode deterministically, or a header
/// that is no row header.
pub fn check_draft(d: &Draft) -> Result<Header, String> {
    if d.sig_structure != sig_structure(&d.protected, &d.payload) {
        return Err("the draft's sig_structure is not the Sig_structure of its own protected header and payload: \
                    refusing to sign bytes other than the ones shown"
            .into());
    }
    let h = cde::decode(&d.protected).map_err(|e| format!("the protected header does not decode: {e:?}"))?;
    if cde::encode(&h) != d.protected {
        return Err("the protected header is not in the deterministic encoding".into());
    }
    let p = cde::decode(&d.payload).map_err(|e| format!("the payload does not decode: {e:?}"))?;
    if cde::encode(&p) != d.payload {
        return Err("the payload is not in the deterministic encoding".into());
    }
    p.as_map().ok_or("the payload is not a map")?;
    let text = |v: Option<&Value>, what: &str| v.and_then(Value::as_text).map(str::to_owned).ok_or(format!("the header has no {what}"));
    let cwt = h.get_int(H_CWT).ok_or("the header has no CWT claims")?;
    let kid: Digest32 = h
        .get_int(H_KID)
        .and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or("the header's kid is not 32 bytes")?;
    Ok(Header {
        kid,
        iss: text(cwt.get_int(C_ISS), "iss")?,
        sub: text(cwt.get_int(C_SUB), "sub")?,
        typ: text(h.get_int(H_TYP), "typ")?,
        row_type: text(h.get_int(H_ROW_TYPE), "row type (a draft of a row)")?,
        family: text(h.get_int(H_FAMILY), "family")?,
    })
}

/// A value for a person to read: bytes as hex, tags dropped, text as text.
fn brief(v: &Value) -> serde_json::Value {
    use serde_json::json;
    match v {
        Value::Bytes(b) => json!(hex::encode(b)),
        Value::Text(t) => json!(t),
        Value::Uint(_) | Value::Nint(_) => v.as_i64().map_or_else(|| json!(v.as_u64()), |n| json!(n)),
        Value::Array(a) => serde_json::Value::Array(a.iter().map(brief).collect()),
        Value::Map(m) => {
            let mut o = serde_json::Map::new();
            for (k, x) in m {
                let key = k.as_text().map_or_else(|| k.as_i64().map_or_else(|| format!("{k:?}"), |n| n.to_string()), str::to_owned);
                o.insert(key, brief(x));
            }
            serde_json::Value::Object(o)
        },
        Value::Tag(_, inner) => brief(inner),
        Value::Bool(b) => json!(b),
        Value::Null => serde_json::Value::Null,
        other => json!(format!("{other:?}")),
    }
}

/// Every 32-byte digest inside `v`, as hex, in order.
fn digests(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Bytes(b) if b.len() == 32 => out.push(hex::encode(b)),
        Value::Array(a) => a.iter().for_each(|x| digests(x, out)),
        Value::Map(m) => m.iter().for_each(|(_, x)| digests(x, out)),
        Value::Tag(_, inner) => digests(inner, out),
        _ => {},
    }
}

/// POSIX milliseconds as `YYYY-MM-DD HH:MM:SS UTC`.
#[must_use]
pub fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil from days (H. Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The draft as a person reads it: who signs, the row, and every member of
/// the payload (the named ones first). Public data only.
///
/// # Errors
/// As [`check_draft`].
pub fn summary(d: &Draft) -> Result<String, String> {
    let h = check_draft(d)?;
    let p = cde::decode(&d.payload).map_err(|e| format!("{e:?}"))?;
    let author = p.get_text("author").and_then(Value::as_text);
    let rid = row_id(&h.row_type, &h.family, &h.sub, author, &d.payload);
    let mut s = String::new();
    let mut line = |k: &str, v: String| s.push_str(&format!("  {k:<14}{v}\n"));
    line("signer (iss)", h.iss.clone());
    line("signer kid", hex::encode(h.kid));
    line("row type", h.row_type.clone());
    line("family", h.family.clone());
    line("sub", h.sub.clone());
    line("row id", hex::encode(rid));
    let shown = ["dimension", "scope", "projects", "cohort_scope", "author", "refs", "asserted_at"];
    for k in shown {
        let Some(v) = p.get_text(k) else { continue };
        let text = match (k, v.as_u64()) {
            ("asserted_at", Some(ms)) => format!("{ms} ({})", utc(ms)),
            // Each ref by the ids it names (`head <id>`, `prev <id>`, ...).
            ("refs", _) if v.as_map().is_some() => v
                .as_map()
                .into_iter()
                .flatten()
                .map(|(rk, rv)| {
                    let mut ids = Vec::new();
                    digests(rv, &mut ids);
                    let name = rk.as_text().unwrap_or("?");
                    if ids.is_empty() {
                        format!("{name} {}", brief(rv))
                    } else {
                        format!("{name} {}", ids.join(", "))
                    }
                })
                .collect::<Vec<_>>()
                .join("; "),
            _ => match brief(v) {
                serde_json::Value::String(t) => t,
                other => other.to_string(),
            },
        };
        line(k, text);
    }
    for (k, v) in p.as_map().into_iter().flatten() {
        let Some(name) = k.as_text() else { continue };
        if !shown.contains(&name) {
            line(name, brief(v).to_string());
        }
    }
    Ok(s)
}

/// Sign `d` with `signer` and return the statement with Verify's reading of
/// it. Refused BEFORE the signer is asked when the draft names another key
/// (so no touch or PIN is spent on a draft made for someone else), and
/// AFTER when Verify does not read the statement Valid, as this signer, over
/// this row.
///
/// # Errors
/// As [`check_draft`]; a draft for another key; the signer's error; Verify's
/// refusal.
pub fn sign(d: &Draft, signer: &dyn CeremonySigner) -> Result<(Vec<u8>, VerifiedRow), String> {
    let h = check_draft(d)?;
    if h.kid != signer.kid() || h.iss != signer.identity_ref() {
        return Err(format!(
            "this draft is for {} (kid {}); the key presented is {} (kid {}): nothing signed",
            h.iss,
            hex::encode(h.kid),
            signer.identity_ref(),
            hex::encode(signer.kid())
        ));
    }
    let sig = signer.sign(&d.sig_structure).map_err(|e| format!("signing failed: {e}"))?;
    let statement = d.assemble(sig);
    let v = check_statement(&statement, signer)?;
    let p = cde::decode(&d.payload).map_err(|e| format!("{e:?}"))?;
    let want = row_id(&h.row_type, &h.family, &h.sub, p.get_text("author").and_then(Value::as_text), &d.payload);
    if v.row_id != want || v.kid != h.kid || v.iss != h.iss {
        return Err("Verify reads the statement as another row or signer than the draft's: not written".into());
    }
    Ok((statement, v))
}

/// Verify's edition-2 row-statement check of `statement` under the signer's
/// own key: Valid, or the reason.
///
/// # Errors
/// Any verdict but Valid.
pub fn check_statement(statement: &[u8], signer: &dyn CeremonySigner) -> Result<VerifiedRow, String> {
    let mut keys = BTreeMap::new();
    keys.insert(signer.kid(), signer.public_key().clone());
    match verify_row_statement(statement, &keys) {
        Verdict::Valid(v) => Ok(*v),
        Verdict::Invalid(i) => Err(format!("Verify refuses the signed statement: {i:?}")),
        Verdict::Waiting { missing } => Err(format!("Verify cannot read the signed statement under the signer's key: waits on {missing:?}")),
    }
}

/// Read a statement file: raw COSE_Sign1 bytes, or the same as hex text.
///
/// # Errors
/// Unreadable, or hex text that does not decode.
pub fn read_statement(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // A tag-18 COSE_Sign1 begins 0xd2; hex text begins with an ASCII digit.
    if raw.first() == Some(&0xd2) {
        return Ok(raw);
    }
    hex::decode(raw.trim_ascii()).map_err(|_| format!("{}: neither COSE_Sign1 bytes nor hex", path.display()))
}

/// The further-voice draft of `statement`'s row for the holder whose
/// identity reference is `voicer` (persist's `further_voice`; the pen is the
/// key the reference names, as a holder's genesis key never rotated).
///
/// # Errors
/// `voicer` is no identity reference; persist refuses the statement.
pub fn voice_draft(statement: &[u8], voicer: &str) -> Result<Draft, String> {
    let pen = Pen::from_identity_ref(voicer).ok_or(format!("{voicer} is not an identity reference"))?;
    further_voice(statement, &pen).map_err(|e| format!("persist refuses to draft a further voice: {e}"))
}

// ------------------------------------------------------------------ a later trust root's voice (0.7.7)

/// A node's statement of the bundle a later trust root extends, as its
/// `POST /v1/accord/canonical/voice-draft` answers it (`predecessor`). Used
/// only to tell the holder which seats the successor adds and drops; it is
/// checked against the payload's own `refs.prev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Predecessor {
    /// Its object id.
    pub object_id: Digest32,
    /// Its version.
    pub version: u64,
    /// Its serve nodes.
    pub serve_nodes: Vec<String>,
}

/// The `predecessor` member of a node's voice-draft answer; `None` when the
/// file is a bare draft or names none.
#[must_use]
pub fn predecessor_of_json(text: &str) -> Option<Predecessor> {
    let j: serde_json::Value = serde_json::from_str(text).ok()?;
    let p = j.get("predecessor")?;
    Some(Predecessor {
        object_id: hex::decode(p.get("object_id")?.as_str()?).ok()?.try_into().ok()?,
        version: p.get("version")?.as_u64()?,
        serve_nodes: p.get("serve_nodes")?.as_array()?.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect(),
    })
}

/// What a holder's voice over a later trust root says (CC 2.6.1.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVoice {
    /// The holder key that is to sign (`kid`).
    pub kid: Digest32,
    /// The holder (`iss`).
    pub iss: String,
    /// The lineage (`sub` = the payload's `family_key_id`).
    pub family: String,
    /// The successor's object id: the digest the holder compares.
    pub object_id: Digest32,
    /// Its version.
    pub version: u64,
    /// The bundle it extends (`refs.prev`).
    pub prev: Digest32,
    /// Its `asserted_at`, POSIX ms.
    pub asserted_at: u64,
    /// Its holders.
    pub holders: Vec<String>,
    /// Its serve nodes.
    pub serve_nodes: Vec<String>,
}

impl BundleVoice {
    /// The header the token check reads (the key and the reference only).
    #[must_use]
    pub fn header(&self) -> Header {
        Header {
            kid: self.kid,
            iss: self.iss.clone(),
            sub: self.family.clone(),
            typ: ciris_verify_core::edition2::genesis::GENESIS_BUNDLE_TYP.into(),
            row_type: String::new(),
            family: String::new(),
        }
    }
}

/// Is `d` the draft of a voice over a trust-root bundle (`typ`
/// `ceg-genesis-bundle/2`), not of a row?
#[must_use]
pub fn is_bundle_voice_draft(d: &Draft) -> bool {
    cde::decode(&d.protected)
        .ok()
        .and_then(|h| h.get_int(H_TYP).and_then(Value::as_text).map(str::to_owned))
        .is_some_and(|t| t == ciris_verify_core::edition2::genesis::GENESIS_BUNDLE_TYP)
}

/// The texts of a payload member (a CBOR set is a tagged array).
fn texts(v: Option<&Value>) -> Vec<String> {
    let mut v = v;
    while let Some(Value::Tag(_, inner)) = v {
        v = Some(inner.as_ref());
    }
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_text).map(str::to_owned).collect()).unwrap_or_default()
}

/// Check a voice draft over a LATER trust root and read it: its
/// `Sig_structure` is its own, both parts are in the deterministic encoding,
/// `typ` is the bundle's, `sub` is the payload's lineage, and the payload names
/// a predecessor (a first genesis is never signed through this path: its
/// holders sign with `dry-run`'s ceremony, under custody evidence).
///
/// # Errors
/// Any of those that does not hold.
pub fn check_bundle_voice_draft(d: &Draft) -> Result<BundleVoice, String> {
    if d.sig_structure != sig_structure(&d.protected, &d.payload) {
        return Err("the draft's sig_structure is not the Sig_structure of its own protected header and payload: \
                    refusing to sign bytes other than the ones shown"
            .into());
    }
    let h = cde::decode(&d.protected).map_err(|e| format!("the protected header does not decode: {e:?}"))?;
    if cde::encode(&h) != d.protected {
        return Err("the protected header is not in the deterministic encoding".into());
    }
    let p = cde::decode(&d.payload).map_err(|e| format!("the payload does not decode: {e:?}"))?;
    if cde::encode(&p) != d.payload {
        return Err("the payload is not in the deterministic encoding".into());
    }
    if !is_bundle_voice_draft(d) {
        return Err("the draft is not a voice over a trust-root bundle".into());
    }
    let cwt = h.get_int(H_CWT).ok_or("the header has no CWT claims")?;
    let kid: Digest32 = h
        .get_int(H_KID)
        .and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or("the header's kid is not 32 bytes")?;
    let iss = cwt.get_int(C_ISS).and_then(Value::as_text).ok_or("the header has no iss")?.to_owned();
    let family = p.get_text("family_key_id").and_then(Value::as_text).ok_or("the payload names no family_key_id")?.to_owned();
    if cwt.get_int(C_SUB).and_then(Value::as_text) != Some(family.as_str()) {
        return Err("the header's sub is not the payload's family_key_id".into());
    }
    let prev = ciris_persist::federation::edition2::names::names_of(&p)
        .ok()
        .and_then(|n| ciris_persist::federation::edition2::names::single(&n, "prev"))
        .map(|r| r.0)
        .ok_or("the payload names no predecessor (refs.prev): this path signs a LATER trust root only")?;
    Ok(BundleVoice {
        kid,
        iss,
        family,
        object_id: ciris_verify_core::edition2::object_id(ciris_verify_core::edition2::genesis::GENESIS_BUNDLE_TYP, None, &d.payload),
        version: p.get_text("version").and_then(Value::as_u64).ok_or("the payload has no version")?,
        prev,
        asserted_at: p.get_text("asserted_at").and_then(Value::as_u64).ok_or("the payload has no asserted_at")?,
        holders: texts(p.get_text("holders")),
        serve_nodes: texts(p.get_text("serve_nodes")),
    })
}

/// The later trust root as a holder reads it before the PIN: the digest to
/// compare, the predecessor, the seats added and dropped (against the
/// predecessor the node named, which must be the payload's own `prev`), and
/// every seat and holder it lists.
///
/// # Errors
/// A predecessor named by the node that is not the payload's `refs.prev`.
pub fn bundle_voice_summary(v: &BundleVoice, pred: Option<&Predecessor>) -> Result<String, String> {
    let mut s = String::new();
    let mut line = |k: &str, x: String| s.push_str(&format!("  {k:<16}{x}\n"));
    line("signer (iss)", v.iss.clone());
    line("signer kid", hex::encode(v.kid));
    line("trust root", v.family.clone());
    line("SUCCESSOR", format!("{} (version {})", hex::encode(v.object_id), v.version));
    line("predecessor", hex::encode(v.prev));
    line("asserted_at", format!("{} ({})", v.asserted_at, utc(v.asserted_at)));
    match pred {
        Some(pr) => {
            if pr.object_id != v.prev {
                return Err(format!(
                    "the node names {} as the predecessor, and the payload extends {}: nothing signed",
                    hex::encode(pr.object_id),
                    hex::encode(v.prev)
                ));
            }
            let added: Vec<&String> = v.serve_nodes.iter().filter(|x| !pr.serve_nodes.contains(x)).collect();
            let dropped: Vec<&String> = pr.serve_nodes.iter().filter(|x| !v.serve_nodes.contains(x)).collect();
            line("seats ADDED", if added.is_empty() { "none".into() } else { added.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ") });
            line("seats DROPPED", if dropped.is_empty() { "none".into() } else { dropped.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ") });
        },
        None => line("seats ADDED", "not known: the draft came with no predecessor; every seat is listed below".into()),
    }
    line("serve nodes", v.serve_nodes.join(", "));
    line("holders", v.holders.join(", "));
    Ok(s)
}

/// Sign a later trust root's voice draft as `signer`. Refused BEFORE the
/// signer is asked when the draft names another key, and AFTER when the
/// composite signature does not verify over the draft's `Sig_structure`
/// under the signer's key. The statement is persist's `Draft::assemble`.
///
/// # Errors
/// As [`check_bundle_voice_draft`]; a draft for another key; the signer's
/// error; a signature that does not verify.
pub fn sign_bundle_voice(d: &Draft, signer: &dyn CeremonySigner) -> Result<Vec<u8>, String> {
    let v = check_bundle_voice_draft(d)?;
    if v.kid != signer.kid() || v.iss != signer.identity_ref() {
        return Err(format!(
            "this voice is for {} (kid {}); the key presented is {} (kid {}): nothing signed",
            v.iss,
            hex::encode(v.kid),
            signer.identity_ref(),
            hex::encode(signer.kid())
        ));
    }
    let sig = signer.sign(&d.sig_structure).map_err(|e| format!("signing failed: {e}"))?;
    signer
        .public_key()
        .verify(&d.sig_structure, &sig)
        .map_err(|e| format!("the signature does not verify under the signer's key: {e}: not written"))?;
    Ok(d.assemble(sig))
}

#[cfg(test)]
mod tests {
    use super::utc;

    /// A route's whole answer and the bare draft read as the same bytes.
    #[test]
    fn a_draft_reads_bare_or_inside_a_routes_answer() {
        let bare = r#"{"protected":"a1","payload":"a0","sig_structure":"84"}"#;
        let wrapped = format!(r#"{{"draft":{bare},"bundle":"00","plan_digest":"ff"}}"#);
        let a = super::draft_of_json(bare).unwrap();
        let b = super::draft_of_json(&wrapped).unwrap();
        assert_eq!((a.protected, a.payload, a.sig_structure), (b.protected, b.payload, b.sig_structure));
        assert!(super::draft_of_json(r#"{"draft":{"payload":"a0"}}"#).unwrap_err().contains("protected"));
    }

    #[test]
    fn utc_reads_known_instants() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_765_670_400_000), "2025-12-14 00:00:00 UTC");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00:00 UTC");
    }
}
