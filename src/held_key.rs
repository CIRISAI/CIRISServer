//! 0.6 rev 5: "this key id's key record" from the held statements.
//!
//! persist's new door (v62/present) writes no derived tables, so
//! `FederationDirectory::lookup_public_key` finds nothing for a key whose
//! record came through it. The record is read from the held `key:record`
//! statements about the key (`edition2_statements_about`, the statement
//! store's own index) and checked by Verify (`check_key_record`); the newest
//! by `asserted_at` is the answer. (FSD/SERVER_0_6_DIRECTORY_CALLS.md
//! question 1.)

use ciris_persist::federation::{Error, FederationDirectory};
use ciris_verify_core::edition2::keys::{check_key_record, KEY_RECORD_FAMILY};

/// A held key record's public halves and roles.
#[derive(Debug, Clone)]
pub struct HeldKey {
    /// The Ed25519 half (32 bytes).
    pub ed25519: Vec<u8>,
    /// The ML-DSA-65 half (1952 bytes).
    pub ml_dsa_65: Vec<u8>,
    /// The record's roles (`identity_type`).
    pub identity_type: Vec<String>,
    /// The record's `asserted_at`, POSIX ms.
    pub asserted_at: u64,
    /// The record's `valid_until`, POSIX ms, if it ends.
    pub valid_until: Option<u64>,
    /// The statement, as held.
    pub statement: Vec<u8>,
}

/// The newest held `key:record` about `key_id`, or `None` when none is held.
/// A held statement that does not decode or whose payload Verify refuses is
/// skipped (the door kept it; the reader does not guess).
///
/// # Errors
/// The directory read.
pub async fn held<D>(dir: &D, key_id: &str) -> Result<Option<HeldKey>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut best: Option<HeldKey> = None;
    for st in dir.edition2_statements_about(KEY_RECORD_FAMILY, key_id).await? {
        let Ok(row) = ciris_persist::ask::rows::decode_statement(&st) else {
            continue;
        };
        let Ok(rec) = check_key_record(&row.payload) else {
            continue;
        };
        if best.as_ref().is_some_and(|b| b.asserted_at >= rec.asserted_at) {
            continue;
        }
        best = Some(HeldKey {
            ed25519: rec.key.ed25519_half().to_vec(),
            ml_dsa_65: rec.key.mldsa65_half().to_vec(),
            identity_type: rec.identity_type.clone(),
            asserted_at: rec.asserted_at,
            valid_until: rec.valid_until,
            statement: st,
        });
    }
    Ok(best)
}
