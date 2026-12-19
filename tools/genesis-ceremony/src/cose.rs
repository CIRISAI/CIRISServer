//! The two statement forms the ceremony mints (CC 2.6.1.1, CC 2.6.1.11), each
//! one tagged `COSE_Sign1` in the deterministic encoding, signed over the
//! RFC 9052 Sig_structure with empty external_aad. Verify gives the reader;
//! the host builds and signs, so these mirror
//! `ciris_verify_core::edition2::sign_row_statement` and its object reader's
//! header rule exactly, generic over [`CeremonySigner`].

use crate::signer::{CeremonySigner, SignError};
use ciris_crypto::composite::COSE_ALG;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{sig_structure, EDITION, ROW_CTY, ROW_TYP};

const H_ALG: i64 = 1;
const H_CTY: i64 = 3;
const H_KID: i64 = 4;
const H_CWT: i64 = 15;
const H_TYP: i64 = 16;
const H_ROW_TYPE: i64 = -70001;
const H_FAMILY: i64 = -70002;
const C_ISS: i64 = 1;
const C_SUB: i64 = 2;
const C_EXP: i64 = 4;
const C_NBF: i64 = 5;
const C_IAT: i64 = 6;
const C_EDITION: i64 = -70003;
const TAG_COSE_SIGN1: u64 = 18;

fn ms(payload: &Value, k: &str) -> Option<u64> {
    payload.get_text(k).and_then(Value::as_u64)
}

fn sign1(signer: &dyn CeremonySigner, protected: Vec<u8>, payload: &Value) -> Result<Vec<u8>, SignError> {
    let payload_bytes = cde::encode(payload);
    let sig = signer.sign(&sig_structure(&protected, &payload_bytes))?;
    Ok(cde::encode(&Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload_bytes),
            Value::Bytes(sig),
        ])),
    )))
}

/// A row statement (`typ` `ceg-row/2`): protected exactly `{1, 3, 4, 15, 16,
/// -70001, -70002}`; CWT `iss` (the signer's identity reference), `sub`, `iat`
/// (= ⌊asserted_at / 1000⌋), `exp` / `nbf` from `valid_until` / `valid_from`,
/// edition 2. The `refs` it carries pass Verify's own producer check first.
///
/// # Errors
/// A payload with no `asserted_at` or refs Verify refuses; the signer's error.
pub fn sign_row(
    signer: &dyn CeremonySigner,
    sub: &str,
    row_type: &str,
    family: &str,
    payload: &Value,
) -> Result<Vec<u8>, SignError> {
    let asserted_at = ms(payload, "asserted_at").ok_or_else(|| SignError("payload has no asserted_at".into()))?;
    if let Some(r) = payload.get_text("refs") {
        ciris_verify_core::edition2::check_refs(r).map_err(|e| SignError(format!("refs refused: {e:?}")))?;
    }
    let mut claims = vec![
        (Value::int(C_ISS), Value::Text(signer.identity_ref())),
        (Value::int(C_SUB), Value::Text(sub.into())),
        (Value::int(C_IAT), Value::Uint(asserted_at / 1000)),
        (Value::int(C_EDITION), Value::Uint(EDITION)),
    ];
    if let Some(v) = ms(payload, "valid_from") {
        claims.push((Value::int(C_NBF), Value::Uint(v / 1000)));
    }
    if let Some(v) = ms(payload, "valid_until") {
        claims.push((Value::int(C_EXP), Value::Uint(v / 1000)));
    }
    let protected = cde::encode(&Value::Map(vec![
        (Value::int(H_ALG), Value::int(COSE_ALG)),
        (Value::int(H_CTY), Value::Text(ROW_CTY.into())),
        (Value::int(H_KID), Value::Bytes(signer.kid().to_vec())),
        (Value::int(H_CWT), Value::Map(claims)),
        (Value::int(H_TYP), Value::Text(ROW_TYP.into())),
        (Value::int(H_ROW_TYPE), Value::Text(row_type.into())),
        (Value::int(H_FAMILY), Value::Text(family.into())),
    ]));
    sign1(signer, protected, payload)
}

/// A statement over a signed object that is not a row (CC 2.6.1.11): protected
/// exactly `{1: alg, 4: kid, 15: {1: iss, 2: sub, 6: iat, -70003: 2}, 16: typ}`,
/// no `cty`. For a genesis bundle `sub` is the payload's `family_key_id` and
/// `iat` is ⌊asserted_at / 1000⌋.
///
/// # Errors
/// The signer's error.
pub fn sign_object(
    signer: &dyn CeremonySigner,
    typ: &str,
    sub: &str,
    iat: u64,
    payload: &Value,
) -> Result<Vec<u8>, SignError> {
    let claims = vec![
        (Value::int(C_ISS), Value::Text(signer.identity_ref())),
        (Value::int(C_SUB), Value::Text(sub.into())),
        (Value::int(C_IAT), Value::Uint(iat)),
        (Value::int(C_EDITION), Value::Uint(EDITION)),
    ];
    let protected = cde::encode(&Value::Map(vec![
        (Value::int(H_ALG), Value::int(COSE_ALG)),
        (Value::int(H_KID), Value::Bytes(signer.kid().to_vec())),
        (Value::int(H_CWT), Value::Map(claims)),
        (Value::int(H_TYP), Value::Text(typ.into())),
    ]));
    sign1(signer, protected, payload)
}

/// The parts of a minted statement: protected header bytes, payload bytes,
/// signature length.
///
/// # Panics
/// On bytes this module did not mint.
#[must_use]
pub fn parts(statement: &[u8]) -> (Vec<u8>, Vec<u8>, usize) {
    let Ok(Value::Tag(18, inner)) = cde::decode(statement) else {
        panic!("not a COSE_Sign1")
    };
    let a = inner.as_array().expect("array");
    (
        a[0].as_bytes().expect("protected").to_vec(),
        a[2].as_bytes().expect("payload").to_vec(),
        a[3].as_bytes().expect("signature").len(),
    )
}
