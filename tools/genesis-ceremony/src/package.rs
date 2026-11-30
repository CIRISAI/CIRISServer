//! The package: the same file layout as the 21-Nov record,
//! `CIRISConstitution/genesis/humanity-accord-v1/package/`.
//!
//! ```text
//! <out>/package/holder-record-<i>.cose   step 1, one per holder
//! <out>/package/seat-record-<i>.cose     step 2, one per seat
//! <out>/package/seat-binding-<i>.cose    step 2, one per seat
//! <out>/package/voice-<i>.cose           step 4, one per holder, one payload
//! <out>/package/terms.json               the agreed terms and the bundle's object id
//! <out>/package/ceremony.json            the ceremony's parameters
//! <out>/package/key_material.json        recovery and signing-key commitments
//! <out>/package/<seat>.transport.json    each seat's public transport keys
//! <out>/package/trace.json               every statement decoded, in order (check_trace.py's input)
//! <out>/package/WITHHELD.txt             what the package does not carry
//! <out>/package/SHA256SUMS               every file above
//! <out>/sealed/halt-SEALED-<i>.cose      step 3: each holder's pre-signed halt, NOT published
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::ceremony::{Ceremony, Statement};
use crate::check::Checked;
use ciris_verify_core::cde::{self, Value};
use serde_json::{json, Map, Value as J};
use sha2::{Digest, Sha256};

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// The trace's JSON form of a decoded CBOR value: bytes as `{"hex": ...}`,
/// integer map keys as their decimal text, map order as encoded.
#[must_use]
pub fn json_of(v: &Value) -> J {
    match v {
        Value::Uint(n) => json!(n),
        Value::Nint(_) => json!(v.as_i64().expect("small negative")),
        Value::Bytes(b) => json!({ "hex": hex::encode(b) }),
        Value::Text(t) => json!(t),
        Value::Array(a) => J::Array(a.iter().map(json_of).collect()),
        Value::Map(m) => {
            let mut o = Map::new();
            for (k, x) in m {
                let key = match k {
                    Value::Text(t) => t.clone(),
                    k => k.as_i64().map_or_else(|| format!("{k:?}"), |n| n.to_string()),
                };
                o.insert(key, json_of(x));
            }
            J::Object(o)
        },
        Value::Bool(b) => json!(b),
        Value::Null => J::Null,
        other => json!(format!("{other:?}")),
    }
}

fn protected_json(prot: &Value) -> J {
    let mut o = Map::new();
    for (k, x) in prot.as_map().expect("map") {
        let name = match k.as_i64() {
            Some(1) => "alg".to_owned(),
            Some(3) => "content_type".to_owned(),
            Some(4) => "kid".to_owned(),
            Some(15) => "cwt_claims".to_owned(),
            Some(16) => "typ".to_owned(),
            Some(n) => n.to_string(),
            None => format!("{k:?}"),
        };
        let val = if k.as_i64() == Some(15) {
            let mut c = Map::new();
            for (ck, cx) in x.as_map().expect("claims") {
                let cn = match ck.as_i64() {
                    Some(1) => "iss".to_owned(),
                    Some(2) => "sub".to_owned(),
                    Some(4) => "exp".to_owned(),
                    Some(5) => "nbf".to_owned(),
                    Some(6) => "iat".to_owned(),
                    Some(n) => n.to_string(),
                    None => format!("{ck:?}"),
                };
                c.insert(cn, json_of(cx));
            }
            J::Object(c)
        } else {
            json_of(x)
        };
        o.insert(name, val);
    }
    J::Object(o)
}

fn trace_entry(s: &Statement) -> J {
    let Ok(Value::Tag(18, inner)) = cde::decode(&s.bytes) else {
        panic!("minted statements are COSE_Sign1")
    };
    let a = inner.as_array().expect("array");
    let prot = cde::decode(a[0].as_bytes().expect("protected")).expect("protected decodes");
    let payload = cde::decode(a[2].as_bytes().expect("payload")).expect("payload decodes");
    json!({
        "step": s.step,
        "kind": s.kind,
        "index": s.index,
        "file": s.file,
        "sha256": sha_hex(&s.bytes),
        "cose_hex": if s.withheld { J::Null } else { json!(hex::encode(&s.bytes)) },
        "cose_sign1_tagged": true,
        "protected": protected_json(&prot),
        "unprotected": json_of(&a[1]),
        "payload_form": "cbor",
        "payload": json_of(&payload),
        "signature_len": a[3].as_bytes().map_or(0, <[u8]>::len),
    })
}

fn write_json(path: &Path, v: &J) -> std::io::Result<()> {
    let mut s = serde_json::to_string_pretty(v).expect("json");
    s.push('\n');
    fs::write(path, s)
}

/// Write the package and the sealed halts under `out`.
///
/// # Errors
/// I/O.
pub fn write(out: &Path, c: &Ceremony, checked: &Checked, dry_run: bool) -> std::io::Result<()> {
    let pkg = out.join("package");
    let sealed = out.join("sealed");
    fs::create_dir_all(&pkg)?;
    fs::create_dir_all(&sealed)?;
    let t = c.terms();
    let oid = hex::encode(c.bundle_object_id().expect("step 4 ran"));

    for s in c.statements() {
        let dir = if s.withheld { &sealed } else { &pkg };
        fs::write(dir.join(&s.file), &s.bytes)?;
    }

    write_json(
        &pkg.join("ceremony.json"),
        &json!({
            "version": 1,
            "family_key_id": t.family_key_id,
            "t0_ms": t.t0_ms,
            "scope": t.scope,
            "halt_fuse_secs": t.halt_fuse_secs,
            "halt_validity_ms": t.halt_validity_ms,
        }),
    )?;

    let mut cites: Vec<String> = c.holders().iter().map(|h| hex::encode(h.record)).collect();
    for s in c.seats() {
        cites.push(hex::encode(s.record));
        cites.push(hex::encode(s.binding));
    }
    write_json(
        &pkg.join("terms.json"),
        &json!({
            "asserted_at_ms": t.t0_ms,
            "bundle_object_id": oid,
            "cites": cites,
            "family_key_id": t.family_key_id,
            "halt_fuse_secs": t.halt_fuse_secs,
            "holders": c.holders().iter().map(|h| json!({"identity_ref": h.identity_ref, "name": h.name})).collect::<Vec<_>>(),
            "scope": t.scope,
            "seats": c.seats().iter().map(|s| json!({"identity_ref": s.identity_ref, "name": s.name})).collect::<Vec<_>>(),
            "version": 1,
        }),
    )?;

    let signing: Vec<J> = c
        .holders()
        .iter()
        .map(|h| json!({"commitment": hex::encode(h.signing_key_commitment), "identity_ref": h.identity_ref}))
        .chain(
            c.seats()
                .iter()
                .map(|s| json!({"commitment": hex::encode(s.signing_key_commitment), "identity_ref": s.identity_ref})),
        )
        .collect();
    write_json(
        &pkg.join("key_material.json"),
        &json!({
            "holders": c.holders().iter().map(|h| json!({"identity_ref": h.identity_ref, "recovery_commitment": hex::encode(h.recovery_commitment)})).collect::<Vec<_>>(),
            "signing_key_commitments": signing,
        }),
    )?;

    for s in c.seats() {
        let tr = &s.transport;
        write_json(
            &pkg.join(format!("{}.transport.json", s.name)),
            &json!({
                "app_name": tr.app_name,
                "aspects": tr.aspects,
                "onion_hop_xwing_pubkey": hex::encode(&tr.onion_hop_xwing_pubkey),
                "reticulum_ed25519_pubkey": hex::encode(tr.reticulum_ed25519_pubkey),
                "reticulum_x25519_pubkey": hex::encode(tr.reticulum_x25519_pubkey),
                "transit_xwing_pubkey": hex::encode(&tr.transit_xwing_pubkey),
            }),
        )?;
    }

    let holders: Vec<J> = c
        .holders()
        .iter()
        .map(|h| {
            let serial = checked.device_serials.get(&h.identity_ref).copied().flatten();
            json!({
                "identity_ref": h.identity_ref,
                "device_serial": serial,
                "device_serial_absent_reason": if serial.is_some() { J::Null } else {
                    json!(if dry_run { "the custody leaf names no device (dry run: mock attestation)" } else { "the custody leaf names no device" })
                },
                "recovery_commitment": hex::encode(h.recovery_commitment),
            })
        })
        .collect();
    write_json(
        &pkg.join("trace.json"),
        &json!({
            "source": "signed bytes",
            "run_dir": "../sealed",
            "statements": c.statements().iter().map(trace_entry).collect::<Vec<_>>(),
            "signing_key_commitments": signing,
            "holders": holders,
        }),
    )?;

    let mut withheld = String::from(if dry_run {
        "DRY RUN under software test keys and a MOCK attestation root: nothing here seats anyone.\n"
    } else {
        ""
    });
    withheld.push_str(
        "Withheld from this package: each of the pre-signed halts' signatures, and so each halt's full signed bytes \
         (trace.json: cose_hex = null). Each halt's decoded protected header, decoded payload and sha256 are published. \
         Nothing else is withheld.\n",
    );
    fs::write(pkg.join("WITHHELD.txt"), withheld)?;

    let mut sums: BTreeMap<String, String> = BTreeMap::new();
    for e in fs::read_dir(&pkg)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name != "SHA256SUMS" {
            sums.insert(name, sha_hex(&fs::read(e.path())?));
        }
    }
    let mut s = String::new();
    for (name, h) in sums {
        s.push_str(&format!("{h}  {name}\n"));
    }
    fs::write(pkg.join("SHA256SUMS"), s)
}

/// A package as a reader holds it: the bundle's statements, the rows it
/// names (by their own row ids), and its `terms.json`.
pub struct Loaded {
    /// `voice-<i>.cose`, in file order.
    pub voices: Vec<Vec<u8>>,
    /// `holder-record-*`, `seat-record-*`, `seat-binding-*`, by row id.
    pub rows: BTreeMap<ciris_verify_core::edition2::Digest32, Vec<u8>>,
    /// `terms.json`.
    pub terms: J,
}

/// The row id of a row statement, from its own bytes.
///
/// # Errors
/// Bytes that are not a row statement.
pub fn row_id_of(bytes: &[u8]) -> Result<ciris_verify_core::edition2::Digest32, String> {
    let Ok(Value::Tag(18, inner)) = cde::decode(bytes) else { return Err("not COSE_Sign1".into()) };
    let a = inner.as_array().ok_or("not an array")?;
    let prot = cde::decode(a[0].as_bytes().ok_or("protected")?).map_err(|e| format!("{e:?}"))?;
    let payload_b = a[2].as_bytes().ok_or("payload")?;
    let payload = cde::decode(payload_b).map_err(|e| format!("{e:?}"))?;
    let t = |v: Option<&Value>| v.and_then(Value::as_text).map(str::to_owned).ok_or("header");
    Ok(ciris_verify_core::edition2::row_id(
        &t(prot.get_int(-70001))?,
        &t(prot.get_int(-70002))?,
        &t(prot.get_int(15).and_then(|c| c.get_int(2)))?,
        payload.get_text("author").and_then(Value::as_text),
        payload_b,
    ))
}

fn files_with(dir: &Path, prefix: &str) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(prefix)) {
            v.push(p);
        }
    }
    v.sort();
    Ok(v)
}

/// Load a package directory (read only).
///
/// # Errors
/// I/O, or a file that is not a row statement.
pub fn load(dir: &Path) -> Result<Loaded, String> {
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    let mut rows = BTreeMap::new();
    for prefix in ["holder-record-", "seat-record-", "seat-binding-"] {
        for f in files_with(dir, prefix).map_err(io)? {
            let b = fs::read(&f).map_err(io)?;
            rows.insert(row_id_of(&b)?, b);
        }
    }
    let voices = files_with(dir, "voice-").map_err(io)?.iter().map(fs::read).collect::<Result<_, _>>().map_err(io)?;
    let terms = serde_json::from_slice(&fs::read(dir.join("terms.json")).map_err(io)?).map_err(|e| e.to_string())?;
    Ok(Loaded { voices, rows, terms })
}
