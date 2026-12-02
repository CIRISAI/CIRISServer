//! **Sign any bytes with this node's key, and check such a signature**
//! (0.6 rev 20, CIRISServer#912; 0.5's `sign_object`).
//!
//! For the research harness: a trace dump that is deliberately NOT a CEG row
//! (it carries material a reviewer needs and a subject may not want federated)
//! is made attestable without replicating it. The signature covers a small
//! MANIFEST, never the artifact: the artifact's SHA-256 and length, a `label`
//! (inside the signed bytes, so a dump cannot be relabelled after the fact),
//! the signer's identity-ref and the instant. It claims only that this key saw
//! exactly these bytes at this instant: provenance, not warrant.
//!
//! Nothing is written to the graph: signing a dump must not publish that the
//! research happened.
//!
//! The signature is the bound hybrid the node's other signatures use
//! (`ciris_server.sign`): Ed25519 over the manifest's canonical bytes, then
//! ML-DSA-65 over those bytes followed by the Ed25519 signature. The
//! canonical bytes are the manifest's members in key order, compact JSON
//! ([`canonical`]). The Python door (`ciris_server.sign_object` /
//! `verify_object`, `src/python.rs`) reads the file and the key.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The manifest's `kind`.
pub const KIND: &str = "ciris:signed-object:v1";

/// The manifest over `bytes`.
#[must_use]
pub fn manifest(bytes: &[u8], label: &str, signer_key_id: &str, signed_at: &str) -> Value {
    json!({
        "kind": KIND,
        "sha256": hex::encode(Sha256::digest(bytes)),
        "byte_len": bytes.len(),
        "label": label,
        "signer_key_id": signer_key_id,
        "signed_at": signed_at,
    })
}

/// The bytes a signature covers: the manifest's members sorted by key,
/// compact JSON. `None` for a manifest that is not an object.
#[must_use]
pub fn canonical(manifest: &Value) -> Option<Vec<u8>> {
    let obj = manifest.as_object()?;
    let sorted: BTreeMap<&String, &Value> = obj.iter().collect();
    serde_json::to_vec(&sorted).ok()
}

/// The signature document: the manifest and the two signatures, base64.
#[must_use]
pub fn document(manifest: Value, classical: &[u8], pqc: &[u8]) -> Value {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    json!({
        "manifest": manifest,
        "scrub_signature_classical": b64.encode(classical),
        "scrub_signature_pqc": b64.encode(pqc),
    })
}

/// What a signature document claims, read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The signer's identity-ref.
    pub signer_key_id: String,
    /// The manifest's canonical bytes (what the signatures cover).
    pub canonical: Vec<u8>,
    /// Ed25519 signature.
    pub classical: Vec<u8>,
    /// ML-DSA-65 signature over `canonical || classical`.
    pub pqc: Vec<u8>,
}

/// Read a signature document against `bytes`. `Ok(None)`: the manifest does
/// not cover these bytes (digest or length differ), an honest mismatch.
///
/// # Errors
/// The document is malformed (the check could not be performed), by name.
pub fn claim_over(bytes: &[u8], doc: &Value) -> Result<Option<Claim>, String> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let m = doc.get("manifest").ok_or("sign_object.no_manifest")?;
    if m.get("kind").and_then(Value::as_str) != Some(KIND) {
        return Err("sign_object.unknown_kind".into());
    }
    let digest = m.get("sha256").and_then(Value::as_str).ok_or("sign_object.no_digest")?;
    let len = m.get("byte_len").and_then(Value::as_u64).ok_or("sign_object.no_length")?;
    if digest != hex::encode(Sha256::digest(bytes)) || len != bytes.len() as u64 {
        return Ok(None);
    }
    let signer = m
        .get("signer_key_id")
        .and_then(Value::as_str)
        .ok_or("sign_object.no_signer")?
        .to_owned();
    let sig = |k: &str| -> Result<Vec<u8>, String> {
        let s = doc.get(k).and_then(Value::as_str).ok_or(format!("sign_object.no_{k}"))?;
        b64.decode(s).map_err(|e| format!("sign_object.bad_{k}: {e}"))
    };
    Ok(Some(Claim {
        signer_key_id: signer,
        canonical: canonical(m).ok_or("sign_object.manifest_not_an_object")?,
        classical: sig("scrub_signature_classical")?,
        pqc: sig("scrub_signature_pqc")?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_binds_the_bytes_and_the_label() {
        let m = manifest(b"dump", "arm-d/hidden/run-7", "urn:x", "2026-12-01T00:00:00Z");
        for f in ["kind", "sha256", "byte_len", "label", "signer_key_id", "signed_at"] {
            assert!(m.get(f).is_some(), "the manifest carries {f}");
        }
        let doc = document(m.clone(), &[1; 64], &[2; 10]);
        let c = claim_over(b"dump", &doc).unwrap().expect("covers its own bytes");
        assert_eq!(c.signer_key_id, "urn:x");
        assert_eq!(c.canonical, canonical(&m).unwrap());
        assert!(claim_over(b"dump!", &doc).unwrap().is_none(), "other bytes: an honest mismatch");
        // Relabelling changes the signed bytes.
        let mut relabelled = doc.clone();
        relabelled["manifest"]["label"] = json!("arm-a/visible");
        assert_ne!(claim_over(b"dump", &relabelled).unwrap().unwrap().canonical, c.canonical);
    }

    #[test]
    fn canonical_bytes_do_not_depend_on_member_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":"x"}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":"x","b":1}"#).unwrap();
        assert_eq!(canonical(&a), canonical(&b));
        assert_eq!(canonical(&a).unwrap(), br#"{"a":"x","b":1}"#.to_vec());
    }

    #[test]
    fn signing_writes_nothing_to_the_graph() {
        let src = include_str!("sign_object.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        for w in ["put_edition2_statement", "emit_attestation", "federation_directory"] {
            assert!(!code.contains(w), "`{w}` would land a row");
        }
    }
}
